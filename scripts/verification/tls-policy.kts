import java.nio.file.Files
import java.nio.file.Path
import java.nio.file.StandardCopyOption
import java.util.Comparator
import java.util.concurrent.TimeUnit

val root = Path.of("").toAbsolutePath().normalize()
val laws = root.resolve("laws/tls/policy/TlsPolicy.laws.saul")
val proof = root.resolve("proofs/tls/policy/TlsPolicy.proof.saul")
val policyTests = root.resolve("tests/saul/tls/policy")
val env = System.getenv()

data class Result(val status: Int, val output: String)

fun run(cwd: Path, vararg args: String, extraEnv: Map<String, String> = emptyMap()): Result {
    val process = ProcessBuilder(args.toList())
        .directory(cwd.toFile())
        .redirectErrorStream(true)
    process.environment().putAll(extraEnv)
    val child = process.start()
    val output = child.inputStream.bufferedReader().use { it.readText() }
    return Result(child.waitFor(), output)
}

fun requireRun(cwd: Path, vararg args: String, extraEnv: Map<String, String> = emptyMap()) {
    val result = run(cwd, *args, extraEnv = extraEnv)
    if (result.status != 0) {
        System.err.print(result.output)
        error("command failed (${result.status}): ${args.joinToString(" ")}")
    }
}

fun requireOutput(result: Result, pattern: String, label: String) {
    if (!Regex(pattern, RegexOption.MULTILINE).containsMatchIn(result.output)) {
        System.err.print(result.output)
        error("$label did not report $pattern")
    }
}

fun copyTree(source: Path, target: Path) {
    Files.walk(source).use { paths ->
        paths.forEach { path ->
            val destination = target.resolve(source.relativize(path).toString())
            if (Files.isDirectory(path)) Files.createDirectories(destination)
            else Files.copy(path, destination, StandardCopyOption.REPLACE_EXISTING)
        }
    }
}

fun removeTree(path: Path) {
    if (!Files.exists(path)) return
    Files.walk(path).use { paths ->
        paths.sorted(Comparator.reverseOrder()).forEach { Files.deleteIfExists(it) }
    }
}

fun findExecutable(name: String): Path? = System.getenv("PATH").orEmpty()
    .split(java.io.File.pathSeparator)
    .map { Path.of(it).resolve(name) }
    .firstOrNull { Files.isExecutable(it) }

val work = Files.createTempDirectory("tls-policy-")
try {
    val suppliedPrefix = env["OPENSSL_PREFIX"].orEmpty()
    val opensslPrefix = if (suppliedPrefix.isNotEmpty()) {
        val prefix = Path.of(suppliedPrefix).toAbsolutePath().normalize()
        require(Files.isDirectory(prefix)) { "OPENSSL_PREFIX is not a directory: $prefix" }
        require(Files.isDirectory(prefix.resolve("include"))) { "OPENSSL_PREFIX has no include directory: $prefix" }
        prefix
    } else {
        val beforeBrew = listOf("/opt/homebrew/opt/openssl@3.6", "/opt/homebrew/opt/openssl@3")
            .map(Path::of).firstOrNull { Files.isDirectory(it) }
        val brew = findExecutable("brew")
        val brewPrefix = if (beforeBrew == null && brew != null) {
            run(root, brew.toString(), "--prefix", "openssl").takeIf { it.status == 0 }
                ?.output?.trim()?.takeIf(String::isNotEmpty)?.let(Path::of)?.takeIf { Files.isDirectory(it) }
        } else null
        beforeBrew ?: brewPrefix ?: listOf(
            "/usr/local/opt/openssl@3.6",
            "/usr/local/opt/openssl@3",
            "/opt/homebrew/opt/openssl",
            "/usr/local/opt/openssl",
        ).map(Path::of).firstOrNull { Files.isDirectory(it) }
    }
    val opensslBinary = env["OPENSSL"]?.takeIf(String::isNotEmpty)
        ?: opensslPrefix?.resolve("bin/openssl")?.takeIf { Files.isExecutable(it) }?.toString()
        ?: "openssl"
    val opensslEnv = buildMap {
        if (opensslPrefix != null) {
            put("CPATH", opensslPrefix.resolve("include").toString() + (env["CPATH"]?.let { ":$it" } ?: ""))
            put("LIBRARY_PATH", opensslPrefix.resolve("lib").toString() + (env["LIBRARY_PATH"]?.let { ":$it" } ?: ""))
            put("PKG_CONFIG_PATH", opensslPrefix.resolve("lib/pkgconfig").toString() + (env["PKG_CONFIG_PATH"]?.let { ":$it" } ?: ""))
        }
        put("GOOSE_HOME", work.resolve("goose").toString())
    }
    val opensslVersion = run(root, opensslBinary, "version", extraEnv = opensslEnv)
    if (opensslVersion.status != 0) error("openssl CLI failed: $opensslBinary\n${opensslVersion.output}")
    println("openssl prefix ${opensslPrefix ?: "(toolchain)"}")
    println("openssl version ${opensslVersion.output.trim()} ($opensslBinary)")

    val saulDirectory = Path.of(env["SAUL_DIR"] ?: "../libsaul").toAbsolutePath().normalize()
    requireRun(saulDirectory, "zig", "build")
    val saul = saulDirectory.resolve("zig-out/bin/saul")
    val saulEnv = mapOf("GOOSE_HOME" to work.resolve("goose").toString())
    requireRun(root, saul.toString(), "check", laws.toString(), proof.toString(), extraEnv = saulEnv)
    println("TLS policy laws verified")

    val certs = Files.createDirectories(work.resolve("certs"))
    Files.writeString(certs.resolve("extensions"), "subjectAltName=DNS:localhost\nextendedKeyUsage=serverAuth\n")
    fun runOpenssl(vararg args: String) {
        val result = run(root, opensslBinary, *args, extraEnv = opensslEnv)
        if (result.status != 0) error("openssl command failed: ${args.joinToString(" ")}\n${result.output}")
    }
    runOpenssl("req", "-x509", "-newkey", "rsa:2048", "-nodes", "-keyout", certs.resolve("ca.key").toString(), "-out", certs.resolve("ca.pem").toString(), "-days", "1", "-subj", "/CN=silly-disposable-test-ca")
    runOpenssl("req", "-newkey", "rsa:2048", "-nodes", "-keyout", certs.resolve("server.key").toString(), "-out", certs.resolve("server.csr").toString(), "-subj", "/CN=localhost")
    runOpenssl("x509", "-req", "-in", certs.resolve("server.csr").toString(), "-CA", certs.resolve("ca.pem").toString(), "-CAkey", certs.resolve("ca.key").toString(), "-CAcreateserial", "-out", certs.resolve("server.pem").toString(), "-days", "1", "-extfile", certs.resolve("extensions").toString())

    val saulGoose = Path.of(env["SAUL_GOOSE_DIR"] ?: "../saul.goose").toAbsolutePath().normalize()
    Files.createSymbolicLink(work.resolve("saul.goose"), saulGoose)
    Files.createSymbolicLink(work.resolve("libsaul"), saulDirectory)
    val base = work.resolve("subject")
    Files.createDirectories(base.resolve("tests/saul/tls"))
    for (name in listOf("src", "native", "packages/tls", "vendors")) copyTree(root.resolve(name), base.resolve(name))
    for (name in listOf("silly.goose", "silly.build")) Files.copy(root.resolve(name), base.resolve(name))
    copyTree(policyTests, base.resolve("tests/saul/tls/policy"))
    Files.createDirectories(base.resolve("tests/saul"))
    Files.createDirectories(base.resolve("laws/tls/policy"))
    Files.copy(laws, base.resolve("laws/tls/policy/TlsPolicy.laws.saul"), StandardCopyOption.REPLACE_EXISTING)
    Files.createDirectories(base.resolve("proofs/tls/policy"))
    Files.copy(proof, base.resolve("proofs/tls/policy/TlsPolicy.proof.saul"))
    val subjectEnv = opensslEnv + mapOf(
        "LIBRARY_PATH" to (saulDirectory.resolve("zig-out/lib").toString() + (opensslEnv["LIBRARY_PATH"]?.let { ":$it" } ?: "")),
        "LD_LIBRARY_PATH" to (saulDirectory.resolve("zig-out/lib").toString() + (env["LD_LIBRARY_PATH"]?.let { ":$it" } ?: "")),
        "DYLD_LIBRARY_PATH" to (saulDirectory.resolve("zig-out/lib").toString() + (env["DYLD_LIBRARY_PATH"]?.let { ":$it" } ?: "")),
    )
    val baseline = work.resolve("tls-policy-test")
    requireRun(base, "goose", "build", "tests/saul/tls/policy/subject.goose", "--offline", "--debug", "-o", baseline.toString(), extraEnv = subjectEnv)
    val replay = run(base, baseline.toString(), certs.toString(), extraEnv = subjectEnv)
    if (replay.status != 0) error("TLS policy replay failed:\n${replay.output}")
    print(replay.output)
    val observedCases = Regex("^case ([0-9]+) ", RegexOption.MULTILINE)
        .findAll(replay.output).map { it.groupValues[1].toInt() }.toList()
    require(observedCases.size == 55 && observedCases.sorted() == (0..54).toList()) {
        "TLS policy replay case inventory differs: $observedCases"
    }
    requireOutput(replay, "^replay rejected synthetic index mismatch$", "replay mismatch check")
    requireOutput(replay, "tls policy replay passed on provider [^:]+: 54 cases", "TLS policy replay")
    listOf("1 accepted", "2 refused", "3 refused", "4 refused").forEach {
        requireOutput(replay, "^reference offer $it$", "reference negotiation replay")
    }

    val fixtureSource = Files.readString(root.resolve("tests/integration/general_web/tls/tls_reference.goose"))
    fun pinnedFunction(source: String): String {
        val lines = source.lines()
        val start = lines.indexOfFirst { it == "fn pinned() -> silly_tls::Policy {" }
        if (start < 0) return ""
        val end = (start + 1 until lines.size).firstOrNull { lines[it] == "}" } ?: return ""
        return lines.subList(start, end + 1)
            .map { it.substringBefore("//") }
            .map { it.replace(Regex("\\s+"), " ").trim() }
            .filter(String::isNotEmpty)
            .joinToString("\n")
    }
    val documentedPinned = pinnedFunction(Files.readString(root.resolve("docs/connections.md")))
    val fixturePinned = pinnedFunction(fixtureSource)
    if (documentedPinned.isEmpty() || fixturePinned.isEmpty()) error("documented or compiled pinned() was not found")
    if (documentedPinned != fixturePinned) error("documented pinned() differs from the compiled reference fixture")
    val driftPinned = Regex("^.*$", RegexOption.MULTILINE).replaceFirst(documentedPinned, "x")
    if (driftPinned == documentedPinned || driftPinned == fixturePinned) error("documentation drift control did not detect a change")
    println("documented pinned() matches the reference fixture and rejects drift")

    val docsDirectory = Files.createDirectories(base.resolve("docs"))
    val docsText = Files.readString(root.resolve("docs/connections.md"))
    val gooseBlocks = Regex("(?ms)^```goose\\n(.*?)^```$").findAll(docsText).map { it.groupValues[1] }.toList()
    gooseBlocks.forEachIndexed { index, block -> Files.writeString(docsDirectory.resolve("block${index + 1}.goose"), block) }
    val exampleBlock = gooseBlocks.firstOrNull { it.contains("fn pinned()") } ?: error("documented policy block was not extracted")
    val handler = """

type DocDemo = silly::Context<silly::NoState, silly::NoStream>;

fn doc_handler(ctx: DocDemo&) {
    if silly::begin_response(ctx.response, 204) != silly::ResponseError.None {
        return;
    }
    silly::prepare_response(ctx.response);
}

fn::main() {
    let policy = doc_example::pinned();
    print(policy.groups, " ", policy.ciphers13);
}
""".trimIndent()
    val genericExample = "namespace doc_example;\n$exampleBlock$handler\n"
    val concreteExample = genericExample
        .replace("fn serve_pinned<H>() -> silly::ServerResult {", "fn serve_pinned() -> silly::ServerResult {")
        .replace("silly::serve_buffered(options, H)", "silly::serve_buffered(options, doc_example::doc_handler)")
    if (genericExample == concreteExample || concreteExample.contains(Regex("fn serve_pinned[^ ]*<H>")) ||
        !concreteExample.contains("fn serve_pinned() -> silly::ServerResult {") ||
        !concreteExample.contains("silly::serve_buffered(options, doc_example::doc_handler)")) {
        error("documented serve_pinned substitution did not apply")
    }
    val concretePath = docsDirectory.resolve("doc_example.goose")
    Files.writeString(concretePath, concreteExample)
    val docBinary = work.resolve("doc-example")
    requireRun(base, "goose", "build", "docs/doc_example.goose", "--offline", "--debug", "-o", docBinary.toString(), extraEnv = subjectEnv)
    val docOutput = run(base, docBinary.toString(), extraEnv = subjectEnv)
    if (docOutput.status != 0 || docOutput.output.trim() != "X25519 TLS_AES_128_GCM_SHA256") {
        error("documented policy example failed: ${docOutput.output}")
    }
    println("documented policy block compiles and prints the pinned tuple")

    val provider = Regex("^provider max=(1\\.[23])$", RegexOption.MULTILINE).find(replay.output)?.groupValues?.get(1)
        ?: error("TLS policy replay did not report provider max")
    val linker = findExecutable("otool") ?: findExecutable("ldd")
    val linked = when {
        linker == null -> "unknown"
        linker.fileName.toString() == "otool" -> run(root, linker.toString(), "-L", baseline.toString()).output.lines()
            .filter { it.contains("libssl") || it.contains("libcrypto") }.joinToString(" ") { it.trim().substringBefore(' ') }
        else -> run(root, linker.toString(), baseline.toString()).output.lines()
            .filter { it.contains("libssl") || it.contains("libcrypto") }.joinToString(" ") { it.trim() }
    }
    println("linked ${linked.ifEmpty { "unknown" }}")
    val providerFixture = work.resolve("probe-fx")
    val providerClient = work.resolve("probe-cl")
    requireRun(
        root,
        "cc",
        "-std=c11",
        "-O2",
        "-Wall",
        "-Wextra",
        "-Werror",
        "tests/transport/tls_provider_fixture.c",
        "packages/tls/native/server_tls.c",
        "packages/tls/native/ocsp/identity.c",
        "packages/tls/native/ocsp/verification.c",
        "packages/tls/native/ocsp/publication.c",
        "packages/tls/native/ocsp/callback.c",
        "packages/tls/native/ticket/owner.c",
        "packages/tls/native/ticket/shared.c", "packages/tls/native/ticket/wire.c",
        "packages/tls/native/ticket/identity.c", "packages/tls/native/ticket/clock.c",
        "packages/tls/native/ticket/request.c",
        "packages/tls/native/test_accessors.c",
        "-lssl",
        "-lcrypto",
        "-o",
        providerFixture.toString(),
        extraEnv = subjectEnv,
    )
    requireRun(
        root,
        "cc",
        "-std=c11",
        "-O2",
        "-Wall",
        "-Wextra",
        "-Werror",
        "tests/transport/tls_policy_client.c",
        "-lssl",
        "-lcrypto",
        "-o",
        providerClient.toString(),
        extraEnv = subjectEnv,
    )

    fun startFixture(minimum: String, maximum: String, ciphers: String, suites: String, groups: String, mode: String): Pair<Process, String> {
        val stdout = work.resolve("probe-fx.out")
        val stderr = work.resolve("probe-fx.err")
        val process = ProcessBuilder(
            providerFixture.toString(),
            certs.resolve("server.pem").toString(),
            certs.resolve("server.key").toString(),
            minimum,
            maximum,
            ciphers,
            suites,
            groups,
            mode,
        )
            .directory(root.toFile())
            .redirectOutput(stdout.toFile())
            .redirectError(stderr.toFile())
            .apply { environment().putAll(subjectEnv) }
            .start()
        var port = ""
        for (attempt in 0 until 100) {
            port = Files.readAllLines(stdout).firstOrNull().orEmpty()
            if (port.matches(Regex("[0-9]+"))) break
            port = ""
            Thread.sleep(100)
        }
        if (port.isEmpty()) {
            process.destroyForcibly()
            error("probe fixture did not start:\n${Files.readString(stdout)}\n${Files.readString(stderr)}")
        }
        return process to port
    }

    fun finishFixture(server: Process, label: String) {
        if (!server.waitFor(15, TimeUnit.SECONDS)) {
            server.destroyForcibly()
            server.waitFor()
            error("$label provider fixture timed out")
        }
        if (server.exitValue() != 0) {
            error("$label provider fixture exited ${server.exitValue()}:\n${Files.readString(work.resolve("probe-fx.err"))}")
        }
    }

    fun client(port: String, minimum: String, maximum: String, vararg flags: String): Result = run(
        root,
        providerClient.toString(),
        port,
        "localhost",
        certs.resolve("ca.pem").toString(),
        "--min",
        minimum,
        "--max",
        maximum,
        *flags,
        extraEnv = subjectEnv,
    )

    fun checkOrdering(label: String, expected: String, minimum: String, maximum: String, ciphers: String, suites: String, groups: String, mode: String, vararg flags: String) {
        val (server, port) = startFixture(minimum, maximum, ciphers, suites, groups, mode)
        val result = client(port, minimum, maximum, *flags)
        finishFixture(server, label)
        val negotiated = Regex("^ok \\S+ (\\S+) .*$", RegexOption.MULTILINE).find(result.output)?.groupValues?.get(1)
        if (result.status != 0 || negotiated != expected) {
            error("ordering mismatch $label expected $expected negotiated ${negotiated ?: "none"}:\n${result.output}")
        }
        println("ordering $label negotiated $negotiated (model and provider agree)")
    }

    fun replayValue(pattern: String, label: String): String = Regex(pattern, RegexOption.MULTILINE)
        .find(replay.output)?.groupValues?.get(1) ?: error("replay did not report $label")

    val orderServer12 = replayValue("^ordering server tls12 expected (.+)$", "TLS 1.2 server tuple")
    val orderClient12 = replayValue("^ordering client tls12 expected (.+)$", "TLS 1.2 client tuple")
    val orderServer13 = Regex("^ordering server tls13 expected (.+)$", RegexOption.MULTILINE).find(replay.output)?.groupValues?.get(1).orEmpty()
    val orderClient13 = Regex("^ordering client tls13 expected (.+)$", RegexOption.MULTILINE).find(replay.output)?.groupValues?.get(1).orEmpty()
    val inheritedWide = when {
        Regex("^provider default order wide=true", RegexOption.MULTILINE).containsMatchIn(replay.output) -> true
        Regex("^provider default order wide=false", RegexOption.MULTILINE).containsMatchIn(replay.output) -> false
        else -> error("replay did not report provider default order")
    }
    val inherited12 = if (inheritedWide) "ECDHE-RSA-AES256-GCM-SHA384" else "ECDHE-RSA-AES128-GCM-SHA256"
    val inherited13 = if (inheritedWide) "TLS_AES_256_GCM_SHA384" else "TLS_AES_128_GCM_SHA256"
    val ciphers12 = "ECDHE-RSA-AES128-GCM-SHA256:ECDHE-RSA-AES256-GCM-SHA384"
    val reversedCiphers12 = "ECDHE-RSA-AES256-GCM-SHA384:ECDHE-RSA-AES128-GCM-SHA256"
    checkOrdering("server tls12", orderServer12, "1.2", "1.2", ciphers12, "omit", "omit", "server", "--ciphers", reversedCiphers12)
    checkOrdering("client tls12", orderClient12, "1.2", "1.2", ciphers12, "omit", "omit", "client", "--ciphers", reversedCiphers12)
    checkOrdering("inherited server tls12", inherited12, "1.2", "1.2", "omit", "omit", "omit", "server", "--ciphers", ciphers12)

    if (provider == "1.3") {
        if (orderServer13.isEmpty() || orderClient13.isEmpty()) error("replay did not report TLS 1.3 ordering tuples")
        val suites13 = "TLS_AES_128_GCM_SHA256:TLS_AES_256_GCM_SHA384"
        val reversedSuites13 = "TLS_AES_256_GCM_SHA384:TLS_AES_128_GCM_SHA256"
        checkOrdering("server tls13", orderServer13, "1.3", "1.3", "omit", suites13, "omit", "server", "--suites", reversedSuites13)
        checkOrdering("client tls13", orderClient13, "1.3", "1.3", "omit", suites13, "omit", "client", "--suites", reversedSuites13)
        checkOrdering("inherited server tls13", inherited13, "1.3", "1.3", "omit", "omit", "omit", "server", "--suites", suites13)
    } else {
        println("ordering tls13 probes skipped: provider $provider has no TLS 1.3 setter")
    }

    if (provider == "1.3") {
        val offers = listOf(
            listOf("1", "accepted", "ok TLSv1.3 TLS_AES_128_GCM_SHA256 x25519", "--min", "1.3", "--max", "1.3", "--suites", "TLS_AES_128_GCM_SHA256", "--groups", "X25519", "--path", "/"),
            listOf("2", "refused", "fail tlsv1 alert protocol version", "--min", "1.2", "--max", "1.2", "--ciphers", "ECDHE-RSA-AES128-GCM-SHA256", "--groups", "X25519", "--path", "/"),
            listOf("3", "refused", "fail ssl/tls alert handshake failure", "--min", "1.3", "--max", "1.3", "--suites", "TLS_AES_256_GCM_SHA384", "--groups", "X25519", "--path", "/"),
            listOf("4", "refused", "fail ssl/tls alert handshake failure", "--min", "1.3", "--max", "1.3", "--suites", "TLS_AES_128_GCM_SHA256", "--groups", "secp256r1", "--path", "/"),
        )
        for (offer in offers) {
            val (server, port) = startFixture("1.3", "1.3", "omit", "TLS_AES_128_GCM_SHA256", "X25519", "server")
            val result = run(
                root,
                providerClient.toString(),
                port,
                "localhost",
                certs.resolve("ca.pem").toString(),
                *offer.drop(3).toTypedArray(),
                extraEnv = subjectEnv,
            )
            finishFixture(server, "reference offer ${offer[0]}")
            val observed = result.output.lineSequence().firstOrNull().orEmpty()
            if (observed != offer[2]) error("reference offer ${offer[0]} observed ${observed.ifEmpty { "nothing" }}, expected ${offer[2]}: ${result.output}")
            requireOutput(replay, "^reference offer ${offer[0]} ${offer[1]}$", "reference negotiation replay")
            println("reference offer ${offer[0]} ${offer[1]} (model and provider agree)")
        }
    } else {
        println("reference negotiation handshakes skipped: provider $provider cannot serve the pinned policy")
    }

    val referenceBinary = work.resolve("tls-reference")
    requireRun(root, "goose", "build", "tests/integration/general_web/tls/tls_reference.goose",
        "--offline", "--debug", "-o", referenceBinary.toString(), extraEnv = subjectEnv)
    if (provider == "1.3") {
        val credentialResult = run(root, referenceBinary.toString(),
            certs.resolve("missing-chain.pem").toString(), certs.resolve("server.key").toString(),
            "not-a-descriptor", "not-a-descriptor", "policy", extraEnv = subjectEnv)
        val outcome = credentialResult.output.lines().filter(String::isNotBlank)
        check(credentialResult.status == 1 && outcome == listOf("policy-error 1 -1", "policy not served")) {
            "reference policy credential check failed (${credentialResult.status}):\n${credentialResult.output}"
        }
        println("reference policy refused missing credentials without reporting unsupported TLS")
    } else {
        println("reference policy credential classification skipped: provider $provider cannot serve TLS 1.3")
    }
    val referenceResult = run(root, "python3",
        "tests/integration/general_web/tls/tls_reference.py",
        referenceBinary.toString(), certs.toString(), providerClient.toString(), extraEnv = subjectEnv)
    if (referenceResult.status != 0) error("reference fixture failed:\n${referenceResult.output}")
    requireOutput(referenceResult, "^verified reference page and download over one session during stalled handshake$",
        "reference fixture")
    requireOutput(referenceResult, "^invalid policy reported version field 2 index -1 and exited without serving$",
        "reference fixture")
    if (provider == "1.3") {
        requireOutput(referenceResult, "^pinned tls1.3 suite and group served and the route answered; disjoint version, suite and group refused$",
            "reference fixture")
        requireOutput(referenceResult, "^default policy accepted the changed version, suite and group offers$",
            "reference fixture")
    } else {
        requireOutput(referenceResult, "^provider cannot serve a TLS 1.3-only context; pinned handshake cases skipped$",
            "reference fixture")
    }
    print(referenceResult.output)
} finally {
    removeTree(work)
}
