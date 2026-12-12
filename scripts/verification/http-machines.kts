import java.nio.file.Files
import java.nio.file.Path
import java.nio.file.StandardOpenOption
import kotlin.system.exitProcess

val root = Path.of("").toAbsolutePath().normalize()

class CommandFailure(val status: Int) : RuntimeException()

fun run(command: List<String>, cwd: Path = root, env: Map<String, String> = emptyMap()): Int {
    val process = ProcessBuilder(command)
        .directory(cwd.toFile())
        .inheritIO()
    process.environment().putAll(env)
    return process.start().waitFor()
}

fun requireSuccess(command: List<String>, cwd: Path = root, env: Map<String, String> = emptyMap()) {
    val status = run(command, cwd, env)
    if (status != 0) throw CommandFailure(status)
}

fun findExecutable(name: String): Path? {
    val path = System.getenv("PATH").orEmpty()
    for (directory in path.split(System.getProperty("path.separator"))) {
        val candidate = Path.of(directory).resolve(name)
        if (Files.isRegularFile(candidate) && Files.isExecutable(candidate)) return candidate
    }
    return null
}

val libsaul = Path.of(System.getenv("SAUL_DIR") ?: "../libsaul").toAbsolutePath().normalize()
val zigStatus = run(listOf("zig", "build"), libsaul)
if (zigStatus != 0) exitProcess(zigStatus)
val lib = libsaul.resolve("zig-out/lib").toRealPath().toString()
val libraryEnvironment = listOf("LIBRARY_PATH", "LD_LIBRARY_PATH", "DYLD_LIBRARY_PATH")
    .associateWith { key ->
        val previous = System.getenv(key).orEmpty()
        if (previous.isEmpty()) lib else "$lib:$previous"
    }

val build = Files.createTempDirectory("silly-http-machines-")
var finalStatus = 0
try {
    val runner = build.resolve("http-framing")
    requireSuccess(listOf("goose", "build", "tests/saul/suites/http-framing/runner.goose", "--debug", "-o", runner.toString()), env = libraryEnvironment)
    requireSuccess(listOf(runner.toString()), env = libraryEnvironment)

    val partitions = build.resolve("partitions")
    requireSuccess(listOf("goose", "build", "tests/saul/suites/http-framing/partitions.goose", "--debug", "-o", partitions.toString()), env = libraryEnvironment)
    requireSuccess(listOf(partitions.toString()), env = libraryEnvironment)

    val cbmcEnvironment = System.getenv("CBMC")
    val cbmcPath = if (cbmcEnvironment == null || cbmcEnvironment == "cbmc") {
        findExecutable("cbmc")?.toString()
            ?: "../saul.goose/test/build/proof-probe/cbmc/6.11.0/bin/cbmc"
    } else {
        cbmcEnvironment
    }

    val proof = build.resolve("proof.c")
    requireSuccess(listOf("goose", "tests/saul/suites/http-framing/proof.goose", "-O2", "-o", proof.toString()))
    Files.write(proof, Files.readAllBytes(root.resolve("tests/saul/suites/http-framing/driver.c")), StandardOpenOption.APPEND)

    val result = build.resolve("result")
    val cbmcProcess = ProcessBuilder(
        cbmcPath,
        proof.toString(),
        "--function", "proof",
        "--unwind", "1",
        "--unwindset", "head_terminator_g.0:18,silly_read_body_g5.8:2,silly_scan_head_g5.0:2",
        "--unwinding-assertions",
        "--bounds-check",
        "--pointer-check",
        "--signed-overflow-check",
        "--slice-formula",
    )
        .directory(root.toFile())
        .redirectError(ProcessBuilder.Redirect.INHERIT)
        .redirectOutput(result.toFile())
        .start()
    if (cbmcProcess.waitFor() != 0) {
        Files.readAllLines(result).forEach(::println)
        throw CommandFailure(1)
    }
    Files.readAllLines(result).takeLast(2).forEach(::println)
} catch (failure: CommandFailure) {
    finalStatus = failure.status
} finally {
    Files.walk(build).use { paths ->
        paths.sorted(Comparator.reverseOrder()).forEach(Files::deleteIfExists)
    }
}
if (finalStatus != 0) exitProcess(finalStatus)
