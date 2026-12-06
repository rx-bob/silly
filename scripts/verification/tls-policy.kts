import java.nio.file.Files
import java.nio.file.Path
import java.nio.file.StandardCopyOption
import java.util.Comparator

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

fun replaceOnce(path: Path, before: String, after: String, label: String) {
    val source = Files.readString(path)
    val at = source.indexOf(before)
    if (at < 0 || source.indexOf(before, at + before.length) >= 0) error("$label mutation target is not unique")
    Files.writeString(path, source.replaceRange(at, at + before.length, after))
}

fun replaceAll(path: Path, before: String, after: String, label: String) {
    val source = Files.readString(path)
    if (!source.contains(before)) error("$label mutation target not found")
    Files.writeString(path, source.replace(before, after))
}

fun findExecutable(name: String): Path? = System.getenv("PATH").orEmpty()
    .split(java.io.File.pathSeparator)
    .map { Path.of(it).resolve(name) }
    .firstOrNull { Files.isExecutable(it) }

fun expectMismatch(subject: Path, binaryName: String, resultName: String, pattern: String, label: String, work: Path, certs: Path, processEnv: Map<String, String>): Result {
    val binary = work.resolve(binaryName)
    requireRun(subject, "goose", "build", "tests/saul/tls/policy/subject.goose", "--offline", "--debug", "-o", binary.toString(), extraEnv = processEnv)
    val result = run(subject, binary.toString(), certs.toString(), extraEnv = processEnv)
    Files.writeString(work.resolve(resultName), result.output)
    if (result.status == 0) error("$label negative control unexpectedly passed")
    requireOutput(result, pattern, "$label negative control")
    return result
}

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
    val lawControls = listOf(
        Triple("publication", "resolved_min: Option.some(resolve_min(self.min_code, self.provider_max))", "resolved_min: Option.some(TlsVersion.v13)"),
        Triple("strict-suite", "self.configured and (cipher_syntax(self.cipher12, self.cipher13) or (bound_error(self.min_code, self.max_code, self.provider_max) == 0 and cipher_field(self.cipher12, self.cipher13, self.min_code, self.max_code, self.provider_max) != 0 and not group_syntax_bad(self.groups)))", "self.configured and cipher_syntax(self.cipher12, self.cipher13)"),
        Triple("reference-negotiation", "guard admits(self.min, self.max, version) and list_offers(self.suites, suite) and list_contains(self.groups, group, true), :coordinates_not_admissible", "guard true, :coordinates_not_admissible"),
    )
    for ((name, before, after) in lawControls) {
        val mutated = work.resolve("$name.saul")
        val source = Files.readString(proof)
        if (!source.contains(before)) error("$name law mutation target not found")
        Files.writeString(mutated, source.replaceFirst(Regex(Regex.escape(before)), after))
        if (Files.mismatch(proof, mutated) < 0) error("$name law mutation did not apply")
        val result = run(root, saul.toString(), "check", laws.toString(), mutated.toString(), extraEnv = saulEnv)
        if (result.status == 0) error("$name law negative control unexpectedly passed")
        val expected = when (name) {
            "publication" -> "publication_requires_valid_setup"
            "strict-suite" -> "strict_suite_lists_report_ciphers|trace_mixed_suite_list_reports_index"
            else -> "offer_is_accepted_exactly_when_all_three_coordinates_hold"
        }
        if (name == "strict-suite") {
            requireOutput(result, "strict_suite_lists_report_ciphers", "$name law negative control")
            requireOutput(result, "trace_mixed_suite_list_reports_index", "$name law negative control")
        } else {
            requireOutput(result, expected, "$name law negative control")
        }
        println("$name law negative control rejected")
    }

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
    for (name in listOf("src", "native", "tls", "vendors")) copyTree(root.resolve(name), base.resolve(name))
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
    Files.writeString(work.resolve("replay-result"), replay.output)
    print(replay.output)
    for (id in 49..54) requireOutput(replay, "^case $id ", "reference replay")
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
    val cSource = base.resolve("tls/native/server_tls.c")
    val sourceText = Files.readString(cSource)
    val precedenceSubject = work.resolve("precedence-subject")
    copyTree(base, precedenceSubject)
    val precedenceInsert = """    char *precedence_chain = path_copy(chain);
    char *precedence_key = path_copy(key);
    if (!precedence_chain || !precedence_key) {
        free(precedence_chain); free(precedence_key);
        field = POLICY_FIELD_CREDENTIAL; goto fail;
    }
    free(precedence_chain); free(precedence_key);
"""
    replaceOnce(
        precedenceSubject.resolve("tls/native/server_tls.c"),
        "    if (!policy_lists_valid(policy)) {",
        "$precedenceInsert    if (!policy_lists_valid(policy)) {",
        "credential-precedence",
    )
    expectMismatch(
        precedenceSubject,
        "tls-policy-precedence-broken",
        "precedence-result",
        "production mismatch case 53 field expected 3 actual 1",
        "credential-precedence",
        work,
        certs,
        subjectEnv,
    )
    val controls = listOf(
        Triple("index", "if (error) { error->field = POLICY_FIELD_NONE; error->index = -1; }", "if (error) { error->field = POLICY_FIELD_NONE; error->index = 0; }"),
        Triple("strict-suites", "if (missing >= 0) {", "if (missing >= 0 && 0) {"),
        Triple("tls12-applied", "if (policy && policy->ciphers12_supplied &&\n", "if (policy && policy->ciphers12_supplied && 0 &&\n"),
        Triple("tls13-applied", "if (policy && policy->ciphers13_supplied &&\n", "if (policy && policy->ciphers13_supplied && 0 &&\n"),
        Triple("groups", "if (group_missing >= 0) {", "if (group_missing >= 0 && 0) {"),
        Triple("preference", "SSL_CTX_set_options(ctx, SSL_OP_CIPHER_SERVER_PREFERENCE);", "SSL_CTX_clear_options(ctx, SSL_OP_CIPHER_SERVER_PREFERENCE);"),
    )
    val expectedControls = mapOf(
        "index" to "production mismatch",
        "strict-suites" to "production mismatch case 11",
        "groups" to "production mismatch case 35 index expected 1",
        "tls12-applied" to "production mismatch applied suites count .*requested ECDHE-RSA-AES128-GCM-SHA256$",
        "preference" to "production mismatch case (45|48) preference bit expected 1 actual 0",
    )
    for ((name, before, after) in controls) {
        if (name == "tls13-applied" && provider != "1.3") continue
        if (!sourceText.contains(before)) error("$name production mutation target not found")
        val subject = work.resolve("$name-subject")
        copyTree(base, subject)
        if (name == "strict-suites" || name == "groups") {
            replaceAll(subject.resolve("tls/native/server_tls.c"), before, after, name)
        } else {
            replaceOnce(subject.resolve("tls/native/server_tls.c"), before, after, name)
        }
        val pattern = expectedControls[name] ?: "production mismatch applied suites count .*requested TLS_AES_128_GCM_SHA256$"
        val result = expectMismatch(subject, "tls-policy-$name", "$name-result", pattern, name, work, certs, subjectEnv)
        if (name == "strict-suites") {
            requireOutput(result, "publication expected false actual true", name)
        }
        if (name == "tls12-applied" && Regex("requested TLS_AES_128_GCM_SHA256$", RegexOption.MULTILINE).containsMatchIn(result.output)) {
            error("TLS 1.2 applied-suite control failed a TLS 1.3 case")
        }
        if (name == "tls13-applied" && Regex("requested ECDHE-RSA-AES128-GCM-SHA256$", RegexOption.MULTILINE).containsMatchIn(result.output)) {
            error("TLS 1.3 applied-suite control failed a TLS 1.2 case")
        }
        println("$name production negative control rejected")
    }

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
        "tls/native/server_tls.c",
        "tls/native/test_accessors.c",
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
        server.waitFor()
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
            server.waitFor()
            val observed = result.output.lineSequence().firstOrNull().orEmpty()
            if (observed != offer[2]) error("reference offer ${offer[0]} observed ${observed.ifEmpty { "nothing" }}, expected ${offer[2]}: ${result.output}")
            requireOutput(replay, "^reference offer ${offer[0]} ${offer[1]}$", "reference negotiation replay")
            println("reference offer ${offer[0]} ${offer[1]} (model and provider agree)")
        }
    } else {
        println("reference negotiation handshakes skipped: provider $provider cannot serve the pinned policy")
    }

    if (provider == "1.3") {
        val integration = base.resolve("tests/integration/general_web")
        copyTree(root.resolve("tests/integration/general_web"), integration)
        val maskedBuild = integration.resolve("tls/tls_reference_masked.build")
        Files.copy(integration.resolve("tls/tls_reference.build"), maskedBuild)
        val source = Files.readString(integration.resolve("tls/tls_reference.goose"))
        var masked = source
            .replace("namespace tls_reference;", "namespace tls_reference_masked;")
            .replace("tls_reference::", "tls_reference_masked::")
            .replace(
                "let probe, probe_error = silly_tls::prepare_with_policy(chain, key, tls_reference_masked::tls13_bounds());",
                "let probe, probe_error = silly_tls::prepare_with_policy(\"missing-chain.pem\", key, tls_reference_masked::tls13_bounds());",
            )
        if (masked == source) error("capability-probe mutation did not apply")
        Files.writeString(integration.resolve("tls/tls_reference_masked.goose"), masked)
        val maskedBinary = work.resolve("probe-masked")
        requireRun(base, "goose", "build", "tests/integration/general_web/tls/tls_reference_masked.goose", "--offline", "--debug", "-o", maskedBinary.toString(), extraEnv = subjectEnv)
        val maskedResult = run(
            base,
            "python3",
            "tests/integration/general_web/tls/tls_reference.py",
            maskedBinary.toString(),
            certs.toString(),
            providerClient.toString(),
            extraEnv = subjectEnv,
        )
        if (maskedResult.status == 0) error("capability-probe negative control unexpectedly passed:\n${maskedResult.output}")
        requireOutput(maskedResult, "policy-error 1 -1", "capability-probe negative control")
        requireOutput(maskedResult, "pinned policy rejected on a capable provider", "capability-probe negative control")
        println("capability-probe negative control rejected by the credential field and failing harness")
    } else {
        println("capability-probe negative control skipped: provider $provider cannot serve TLS 1.3")
    }

    val modelProof = base.resolve("proofs/tls/policy/TlsPolicy.proof.saul")
    replaceOnce(modelProof, "min_code: BoundCode.omitted, max_code: BoundCode.omitted, cipher12: SuiteList.inherited_default", "min_code: BoundCode.tls12, max_code: BoundCode.omitted, cipher12: SuiteList.inherited_default", "model-init")
    val model = run(base, baseline.toString(), certs.toString(), extraEnv = subjectEnv)
    if (model.status == 0) error("model-init negative control unexpectedly passed")
    requireOutput(model, "model mismatch", "model-init negative control")
    println("model-init negative control rejected")
} finally {
    removeTree(work)
}
