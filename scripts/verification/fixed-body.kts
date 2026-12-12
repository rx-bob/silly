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
val lib = libsaul.resolve("zig-out/lib").toRealPath().toString()
val env = listOf("LIBRARY_PATH", "LD_LIBRARY_PATH", "DYLD_LIBRARY_PATH").associateWith { key ->
    val previous = System.getenv(key).orEmpty()
    if (previous.isEmpty()) lib else "$lib:$previous"
}
val build = Files.createTempDirectory("silly-fixed-body-")
val binary = build.resolve("fixed_body")
run(listOf("goose", "build", "tests/saul/http/fixed-body/subject.goose", "--debug", "-o", binary.toString()), env = env)
run(listOf(binary.toString()), env = env)
