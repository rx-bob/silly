import java.nio.file.Path
import java.nio.file.Files

val root = Path.of("").toAbsolutePath().normalize()
val directory = Files.createTempDirectory("silly-check-kts-")
val output = directory.resolve("check")
val build = listOf(
    "goose", "build", "tests/support/goose_check/check.goose", "--offline",
    "-o", output.toString()
)
val status = try {
    val compile = ProcessBuilder(build).directory(root.toFile()).inheritIO().start()
    val compileStatus = compile.waitFor()
    if (compileStatus != 0) {
        compileStatus
    } else {
        ProcessBuilder(listOf(output.toString()) + args)
            .directory(root.toFile())
            .inheritIO()
            .start()
            .waitFor()
    }
} finally {
    Files.deleteIfExists(output)
    Files.deleteIfExists(directory)
}
System.exit(status)
