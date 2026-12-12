import java.nio.file.Files
import java.nio.file.Path

val root = Path.of("").toAbsolutePath().normalize()
fun run(command: List<String>, cwd: Path = root, env: Map<String, String> = emptyMap()) {
    val process = ProcessBuilder(command).directory(cwd.toFile()).inheritIO()
    process.environment().putAll(env)
    val status = process.start().waitFor()
    if (status != 0) System.exit(status)
}

val libsaul = Path.of(System.getenv("SAUL_DIR") ?: "../libsaul").toAbsolutePath().normalize()
run(listOf("zig", "build"), libsaul)
run(listOf(libsaul.resolve("zig-out/bin/saul").toString(), "check", "laws/http/fixed-body/FixedBody.laws.saul", "proofs/http/fixed-body/FixedBody.proof.saul"))
val cbmcEnv = System.getenv("CBMC") ?: "cbmc"
val hasCbmc = System.getenv("PATH").orEmpty().split(java.io.File.pathSeparator)
    .map { Path.of(it).resolve(cbmcEnv) }
    .any { Files.isExecutable(it) }
val cbmc = if (cbmcEnv == "cbmc" && !hasCbmc)
    "../saul.goose/test/build/proof-probe/cbmc/6.11.0/bin/cbmc" else cbmcEnv
val build = Files.createTempDirectory("silly-fixed-body-proof-")
val source = build.resolve("reader.c")
run(listOf("goose", "tests/saul/http/fixed-body/proof.goose", "-O2", "-o", source.toString()))
Files.write(source, Files.readAllBytes(root.resolve("tests/saul/http/fixed-body/driver.c")), java.nio.file.StandardOpenOption.APPEND)
val result = build.resolve("result")
val command = listOf(cbmc, source.toString(), "--function", "proof", "--unwind", "1",
    "--unwindset", "fixed_step_g.0:9,fixed_step_g.1:9,silly_read_body_g5.0:9,silly_read_body_g5.8:2",
    "--unwinding-assertions", "--bounds-check", "--pointer-check", "--signed-overflow-check",
    "--slice-formula")
val cbmcProcess = ProcessBuilder(command)
    .directory(root.toFile())
    .redirectInput(ProcessBuilder.Redirect.INHERIT)
    .redirectError(ProcessBuilder.Redirect.INHERIT)
    .redirectOutput(result.toFile())
    .start()
if (cbmcProcess.waitFor() != 0) System.exit(1)
Files.readAllLines(result).takeLast(2).forEach(::println)
