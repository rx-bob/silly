import java.nio.file.Files
import java.nio.file.Path
import java.nio.file.StandardCopyOption
import java.nio.file.StandardOpenOption
import kotlin.system.exitProcess

val root = Path.of("").toAbsolutePath().normalize()
val saulDir = Path.of(System.getenv("SAUL_DIR") ?: "../libsaul").toAbsolutePath().normalize()

class CommandFailure(val status: Int) : RuntimeException()

fun run(
    command: List<String>,
    cwd: Path = root,
    env: Map<String, String> = emptyMap(),
    output: Path? = null,
): Int {
    val process = ProcessBuilder(command)
        .directory(cwd.toFile())
        .redirectErrorStream(true)
    if (output == null) process.inheritIO() else process.redirectOutput(output.toFile())
    process.environment().putAll(env)
    return process.start().waitFor()
}

fun requireSuccess(command: List<String>, cwd: Path = root, env: Map<String, String> = emptyMap()) {
    val status = run(command, cwd, env)
    if (status != 0) throw CommandFailure(status)
}

fun removeTree(path: Path) {
    if (!Files.exists(path)) return
    Files.walk(path).use { paths ->
        paths.sorted(Comparator.reverseOrder()).forEach(Files::deleteIfExists)
    }
}

fun copyTree(source: Path, destination: Path) {
    Files.walk(source).use { paths ->
        paths.forEach { path ->
            val target = destination.resolve(source.relativize(path).toString())
            if (Files.isDirectory(path)) Files.createDirectories(target)
            else Files.copy(path, target, StandardCopyOption.REPLACE_EXISTING)
        }
    }
}

fun failWithOutput(message: String, output: Path) {
    if (Files.exists(output)) Files.readAllLines(output).forEach(::println)
    System.err.println(message)
    throw CommandFailure(1)
}

val zigStatus = run(listOf("zig", "build"), saulDir)
if (zigStatus != 0) exitProcess(zigStatus)
val saul = saulDir.resolve("zig-out/bin/saul")
val laws = root.resolve("laws/tls/retry/TlsRetry.laws.saul")
val proof = root.resolve("proofs/tls/retry/TlsRetry.proof.saul")
val saulCheckStatus = run(listOf(saul.toString(), "check", laws.toString(), proof.toString()))
if (saulCheckStatus != 0) exitProcess(saulCheckStatus)

val work = Files.createTempDirectory("silly-tls-retry-")
var finalStatus = 0
try {
    val gooseHome = work.resolve("goose")
    Files.createDirectories(gooseHome)
    val brokenProof = work.resolve("broken.saul")
    val proofSource = Files.readString(proof)
    val proofMutation = "self.with(phase: 2, direction: direction, ended: false)"
    val brokenProofSource = proofSource.replace(
        proofMutation,
        "self.with(phase: 2, direction: direction, ended: false, cursor: self.cursor + 1)",
    )
    check(brokenProofSource != proofSource)
    Files.writeString(brokenProof, brokenProofSource)
    val negativeResult = work.resolve("result")
    val proofStatus = run(
        listOf(saul.toString(), "check", laws.toString(), brokenProof.toString()),
        env = mapOf("GOOSE_HOME" to gooseHome.toString()),
        output = negativeResult,
    )
    if (proofStatus == 0) failWithOutput("negative control unexpectedly passed", negativeResult)
    if (!Files.readString(negativeResult).contains("want_preserves_offer")) {
        failWithOutput("negative control did not fail want_preserves_offer", negativeResult)
    }
    println("negative control rejected by want_preserves_offer")

    val lib = saulDir.resolve("zig-out/lib").toRealPath().toString()
    val libraryEnvironment = listOf("LIBRARY_PATH", "LD_LIBRARY_PATH", "DYLD_LIBRARY_PATH")
        .associateWith { key ->
            val previous = System.getenv(key).orEmpty()
            if (previous.isEmpty()) lib else "$lib:$previous"
        }
    val saulGoose = Path.of(System.getenv("SAUL_GOOSE_DIR") ?: "../saul.goose").toAbsolutePath().normalize()
    Files.createSymbolicLink(work.resolve("saul.goose"), saulGoose)
    Files.createSymbolicLink(work.resolve("libsaul"), saulDir)

    val subject = work.resolve("subject")
    Files.createDirectories(subject)
    listOf("src", "native", "vendors").forEach { copyTree(root.resolve(it), subject.resolve(it)) }
    listOf("silly.goose", "silly.build").forEach { file ->
        Files.copy(root.resolve(file), subject.resolve(file), StandardCopyOption.REPLACE_EXISTING)
    }
    val subjectTests = subject.resolve("tests/saul/tls/retry")
    Files.createDirectories(subjectTests)
    copyTree(root.resolve("tests/saul/tls/retry"), subjectTests)
    copyTree(root.resolve("laws/tls/retry"), subject.resolve("laws/tls/retry"))
    copyTree(root.resolve("proofs/tls/retry"), subject.resolve("proofs/tls/retry"))

    val retryBinary = work.resolve("tls-retry-test")
    requireSuccess(
        listOf("goose", "build", "tests/saul/tls/retry/replay.goose", "--offline", "--debug", "-o", retryBinary.toString()),
        cwd = subject,
        env = libraryEnvironment + ("GOOSE_HOME" to gooseHome.toString()),
    )
    requireSuccess(listOf(retryBinary.toString()), cwd = subject, env = libraryEnvironment)

    val transferFile = subject.resolve("src/http/response/wire_transfer.goose")
    val transferSource = Files.readString(transferFile)
    val transferMutation = "cursor.payload_sent += payload;"
    val brokenTransferSource = transferSource.replace(transferMutation, "cursor.payload_sent += payload + 1;")
    check(brokenTransferSource != transferSource)
    Files.writeString(transferFile, brokenTransferSource)

    val brokenBinary = work.resolve("broken-subject")
    requireSuccess(
        listOf("goose", "build", "tests/saul/tls/retry/replay.goose", "--offline", "--debug", "-o", brokenBinary.toString()),
        cwd = subject,
        env = libraryEnvironment + ("GOOSE_HOME" to gooseHome.toString()),
    )
    val replayResult = work.resolve("replay-result")
    val replayStatus = run(
        listOf(brokenBinary.toString()),
        cwd = subject,
        env = libraryEnvironment + mapOf("TLS_RETRY_TRACE" to ""),
        output = replayResult,
    )
    if (replayStatus == 0) failWithOutput("production negative control unexpectedly passed", replayResult)
    if (!Files.readString(replayResult).contains("cursor")) {
        failWithOutput("production negative control did not report cursor mismatch", replayResult)
    }
    println("production negative control rejected by cursor mismatch")
} catch (failure: CommandFailure) {
    finalStatus = failure.status
} finally {
    removeTree(work)
}
if (finalStatus != 0) exitProcess(finalStatus)
