import java.nio.file.Path

val root = Path.of("").toAbsolutePath().normalize()
val output = Path.of(System.getProperty("java.io.tmpdir"), "silly-check-kts")
val build = listOf(
    "goose", "build", "support/goose_check/check.goose", "--offline",
    "-o", output.toString()
)
val compile = ProcessBuilder(build).directory(root.toFile()).inheritIO().start()
val compileStatus = compile.waitFor()
if (compileStatus != 0) System.exit(compileStatus)

val run = ProcessBuilder(listOf(output.toString()) + args)
    .directory(root.toFile())
    .inheritIO()
    .start()
System.exit(run.waitFor())
