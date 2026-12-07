import java.nio.file.Files
import java.nio.file.Path
import java.nio.file.StandardCopyOption
import java.nio.file.StandardOpenOption
import kotlin.system.exitProcess

val root = Path.of("").toAbsolutePath().normalize()
val saulDir = Path.of(System.getenv("SAUL_DIR") ?: "../libsaul").toAbsolutePath().normalize()

class CommandFailure(val status: Int) : RuntimeException()

fun run(command: List<String>, cwd: Path = root, env: Map<String, String> = emptyMap(), output: Path? = null): Int {
    val process = ProcessBuilder(command).directory(cwd.toFile()).redirectErrorStream(true)
    if (output == null) process.inheritIO() else process.redirectOutput(output.toFile())
    process.environment().putAll(env)
    return process.start().waitFor()
}

fun requireSuccess(command: List<String>, cwd: Path = root, env: Map<String, String> = emptyMap()) {
    val status = run(command, cwd, env)
    if (status != 0) throw CommandFailure(status)
}

fun capture(command: List<String>, cwd: Path = root, env: Map<String, String> = emptyMap()): Pair<Int, String> {
    val output = Files.createTempFile("silly-command-output-", ".txt")
    return try {
        val status = run(command, cwd, env, output)
        status to Files.readString(output)
    } finally {
        Files.deleteIfExists(output)
    }
}

fun removeTree(path: Path) {
    if (!Files.exists(path)) return
    Files.walk(path).use { paths -> paths.sorted(Comparator.reverseOrder<Path>()).forEach(Files::deleteIfExists) }
}

fun copyTree(source: Path, destination: Path) {
    Files.walk(source).use { paths ->
        paths.forEach { path ->
            val target = destination.resolve(source.relativize(path).toString())
            when {
                Files.isSymbolicLink(path) -> {
                    Files.createDirectories(target.parent)
                    Files.createSymbolicLink(target, Files.readSymbolicLink(path))
                }
                Files.isDirectory(path) -> Files.createDirectories(target)
                else -> Files.copy(path, target, StandardCopyOption.REPLACE_EXISTING)
            }
        }
    }
}

fun replaceText(input: Path, output: Path, replacements: List<Pair<String, String>>, label: String) {
    var text = Files.readString(input)
    val original = text
    replacements.forEach { (before, after) ->
        check(text.contains(before)) { "$label mutation target was not found" }
        text = text.replaceFirst(before, after)
    }
    check(text != original) { "$label mutation did not apply" }
    Files.writeString(output, text)
}

fun replaceRegex(input: Path, output: Path, replacements: List<Pair<Regex, String>>, label: String) {
    var text = Files.readString(input)
    val original = text
    replacements.forEach { (pattern, replacement) ->
        check(pattern.containsMatchIn(text)) { "$label mutation target was not found" }
        text = pattern.replaceFirst(text, replacement)
    }
    check(text != original) { "$label mutation did not apply" }
    Files.writeString(output, text)
}

fun expectFailure(
    command: List<String>,
    cwd: Path,
    env: Map<String, String>,
    output: Path,
    markers: List<String>,
    message: String,
) {
    val status = run(command, cwd, env, output)
    val text = Files.readString(output)
    if (status == 0 || markers.any { !text.contains(it) }) {
        text.lineSequence().forEach(System.err::println)
        System.err.println(message)
        throw CommandFailure(1)
    }
}

fun missingMarkers(lines: List<String>, markers: List<String>, prefixes: List<String>): List<String> {
    val exact = markers.filterNot(lines.toSet()::contains)
    val prefixed = prefixes.filterNot { prefix ->
        lines.any { it.startsWith(prefix) && it.length > prefix.length }
    }
    return exact + prefixed
}

fun verifyMarkerMatcher() {
    val markers = listOf("case passed: alpha", "case passed: beta")
    val prefixes = listOf("version: ")
    val complete = listOf("case passed: alpha", "case passed: beta", "version: 1.0")
    check(missingMarkers(complete, markers, prefixes).isEmpty())
    check(missingMarkers(complete.drop(1), markers, prefixes) == listOf("case passed: alpha"))
    val misleading = listOf("case passed: alpha-extra", "error: case passed: beta", "version: ")
    check(missingMarkers(misleading, markers, prefixes) == markers + prefixes)
}

fun expectSuccessWithMarkers(
    command: List<String>,
    cwd: Path,
    env: Map<String, String>,
    output: Path,
    markers: List<String>,
    message: String,
    prefixes: List<String> = listOf("linked OpenSSL: OpenSSL "),
) {
    val status = run(command, cwd, env, output)
    val lines = Files.readAllLines(output)
    val missing = missingMarkers(lines, markers, prefixes)
    if (status != 0 || missing.isNotEmpty()) {
        lines.forEach(System.err::println)
        missing.forEach { System.err.println("missing replay observation: $it") }
        System.err.println(message)
        throw CommandFailure(1)
    }
}

fun report(path: Path) {
    if (Files.exists(path)) Files.readAllLines(path).forEach(::println)
}

fun findExecutable(name: String): Path? {
    System.getenv("PATH").orEmpty().split(System.getProperty("path.separator")).forEach { directory ->
        val candidate = Path.of(directory).resolve(name)
        if (Files.isRegularFile(candidate) && Files.isExecutable(candidate)) return candidate
    }
    return null
}

fun replaceProof(
    saul: Path,
    laws: Path,
    proof: Path,
    work: Path,
    name: String,
    replacements: List<Pair<String, String>>,
    marker: String,
    label: String,
) {
    val mutated = work.resolve(name)
    replaceText(proof, mutated, replacements, label)
    val result = work.resolve("$name.result")
    expectFailure(
        listOf(saul.toString(), "check", laws.toString(), mutated.toString()),
        root,
        emptyMap(),
        result,
        listOf(marker),
        "$label did not fail $marker",
    )
    println("$label rejected by $marker")
}

fun replaceProofRegex(
    saul: Path,
    laws: Path,
    proof: Path,
    work: Path,
    name: String,
    replacements: List<Pair<Regex, String>>,
    marker: String,
    label: String,
) {
    val mutated = work.resolve(name)
    replaceRegex(proof, mutated, replacements, label)
    val result = work.resolve("$name.result")
    expectFailure(
        listOf(saul.toString(), "check", laws.toString(), mutated.toString()),
        root,
        emptyMap(),
        result,
        listOf(marker),
        "$label did not fail $marker",
    )
    println("$label rejected by $marker")
}

verifyMarkerMatcher()

val zigStatus = run(listOf("zig", "build"), saulDir)
if (zigStatus != 0) exitProcess(zigStatus)
val saul = saulDir.resolve("zig-out/bin/saul")
val vhostLaws = root.resolve("laws/routing/virtual-host/VirtualHost.laws.saul")
val vhostProof = root.resolve("proofs/routing/virtual-host/VirtualHost.proof.saul")
val sniLaws = root.resolve("laws/tls/sni-selection/SniSelection.laws.saul")
val sniProof = root.resolve("proofs/tls/sni-selection/SniSelection.proof.saul")
val identityLaws = root.resolve("laws/tls/identity-set/TlsIdentitySet.laws.saul")
val identityProof = root.resolve("proofs/tls/identity-set/TlsIdentitySet.proof.saul")
val rpkLaws = root.resolve("laws/tls/raw-public-key/TlsRawPublicKey.laws.saul")
val rpkProof = root.resolve("proofs/tls/raw-public-key/TlsRawPublicKey.proof.saul")
val mixedLaws = root.resolve("laws/tls/mixed-rpk/TlsMixedRpk.laws.saul")
val mixedProof = root.resolve("proofs/tls/mixed-rpk/TlsMixedRpk.proof.saul")
listOf(
    listOf(saul.toString(), "check", vhostLaws.toString(), vhostProof.toString()),
    listOf(saul.toString(), "check", sniLaws.toString(), sniProof.toString()),
    listOf(saul.toString(), "check", identityLaws.toString(), identityProof.toString()),
    listOf(saul.toString(), "check", rpkLaws.toString(), rpkProof.toString()),
    listOf(saul.toString(), "check", mixedLaws.toString(), mixedProof.toString()),
).forEach { command ->
    val status = run(command)
    if (status != 0) exitProcess(status)
}

val work = Files.createTempDirectory("silly-virtual-hosts-")
var finalStatus = 0
try {
    replaceProof(
        saul, vhostLaws, vhostProof, work, "broken_vhost.saul",
        listOf(
            "outranks_patterns(binding_pattern(a), binding_port(a), binding_pattern(b), binding_port(b))" to
                "if not is_exact_pattern(binding_pattern(a)) and not is_exact_pattern(binding_pattern(b)) and suffix_depth(binding_pattern(a)) != suffix_depth(binding_pattern(b)) then suffix_depth(binding_pattern(a)) < suffix_depth(binding_pattern(b)) else outranks_patterns(binding_pattern(a), binding_port(a), binding_pattern(b), binding_port(b)) end",
        ),
        "selector_exact_and_longest_suffix_precedence",
        "virtual-host negative control",
    )
    replaceProof(
        saul, sniLaws, sniProof, work, "broken_sni.saul",
        listOf(
            "  default_cred\n" to "  if default_cred != Option.none then default_cred else _first_cred end\n",
            "  if default_cred != Option.none then Option.some(accepting_listener) else Option.none end" to
                "  if default_cred != Option.none or _first_cred != Option.none then Option.some(accepting_listener) else Option.none end",
            "  default_cred != Option.none\n" to "  default_cred != Option.none or _first_cred != Option.none\n",
        ),
        "sni_unknown_without_default_fails",
        "sni negative control",
    )
    replaceProof(
        saul, sniLaws, sniProof, work, "broken_sni_projection.proof.saul",
        listOf(
            "if decl_listener == self.accepting_listener and identity_listener == self.accepting_listener" to
                "if true and identity_listener == self.accepting_listener",
        ),
        "projection_action_excludes_foreign_listener",
        "sni projection model negative control",
    )
    replaceProof(
        saul, identityLaws, identityProof, work, "broken_identity_choice.saul",
        listOf(
            "guard has_family(self.selected_set, 2) and has_family(self.peer_families, 2) and has_family(self.listener_families, 2), :ec_incompatible" to
                "guard has_family(self.peer_families, 2) and has_family(self.listener_families, 2), :ec_incompatible",
        ),
        "ec_choice_only_from_ec_intersection",
        "identity-set negative control",
    )
    replaceProofRegex(
        saul, mixedLaws, mixedProof, work, "broken_mixed_pin.saul",
        listOf(
            Regex("guard not app_data or .*?, :mixed_a_unauthenticated_application_data") to "guard true, :mixed_a_unauthenticated_application_data",
            Regex("guard not app_data or .*?, :mixed_b_unauthenticated_application_data") to "guard true, :mixed_b_unauthenticated_application_data",
        ),
        "wrong_pin_is_not_authenticated_as_rpk_data",
        "mixed wrong-pin model negative control",
    )

    val opensslPrefixOverride = System.getenv("OPENSSL_PREFIX")
    val opensslCandidates = listOf(
        "/opt/homebrew/opt/openssl@3.6",
        "/opt/homebrew/opt/openssl@3",
        "/usr/local/opt/openssl@3.6",
        "/usr/local/opt/openssl@3",
        "/opt/homebrew/opt/openssl",
        "/usr/local/opt/openssl",
    ).map { Path.of(it) }
    val opensslPrefix = when {
        !opensslPrefixOverride.isNullOrEmpty() -> Path.of(opensslPrefixOverride)
        else -> {
            var selected = opensslCandidates.firstOrNull { Files.isDirectory(it) }
            if (selected == null && findExecutable("brew") != null) {
                val (status, output) = capture(listOf("brew", "--prefix", "openssl"))
                if (status == 0) {
                    val candidate = output.trim().lineSequence().firstOrNull()?.let { Path.of(it) }
                    if (candidate != null && Files.isDirectory(candidate)) selected = candidate
                }
            }
            selected ?: opensslCandidates.firstOrNull { Files.isDirectory(it) }
        }
    }
    val openssl = System.getenv("OPENSSL") ?: opensslPrefix?.resolve("bin/openssl")
        ?.takeIf { Files.isExecutable(it) }?.toString() ?: "openssl"
    val opensslEnvironment = buildMap {
        if (opensslPrefix != null) {
            put("CPATH", listOf(opensslPrefix.resolve("include").toString(), System.getenv("CPATH").orEmpty()).filter(String::isNotEmpty).joinToString(":"))
            put("LIBRARY_PATH", listOf(opensslPrefix.resolve("lib").toString(), System.getenv("LIBRARY_PATH").orEmpty()).filter(String::isNotEmpty).joinToString(":"))
            put("PKG_CONFIG_PATH", listOf(opensslPrefix.resolve("lib/pkgconfig").toString(), System.getenv("PKG_CONFIG_PATH").orEmpty()).filter(String::isNotEmpty).joinToString(":"))
        }
    }
    val providerLabel = opensslPrefix?.toString() ?: "system"
    println("testing capable OpenSSL provider: prefix=$providerLabel")
    val (opensslStatus, opensslVersion) = capture(listOf(openssl, "version"), env = opensslEnvironment)
    if (opensslStatus != 0) {
        System.err.println("openssl CLI failed: $openssl version")
        System.err.println(opensslVersion.lineSequence().joinToString("\n") { " $it" })
        throw CommandFailure(opensslStatus)
    }
    println("openssl prefix ${opensslPrefix ?: "(toolchain)"}")
    println("openssl version ${opensslVersion.trim()} ($openssl)")

    val gooseHome = work.resolve("goose")
    Files.createDirectories(gooseHome)
    val libsaul = saulDir.resolve("zig-out/lib").toRealPath().toString()
    val libraryEnvironment = buildMap {
        putAll(opensslEnvironment)
        put("GOOSE_HOME", gooseHome.toString())
        listOf("LIBRARY_PATH", "LD_LIBRARY_PATH", "DYLD_LIBRARY_PATH").forEach { key ->
            val previous = get(key) ?: System.getenv(key).orEmpty()
            put(key, if (previous.isEmpty()) libsaul else "$libsaul:$previous")
        }
    }
    val saulGoose = Path.of(System.getenv("SAUL_GOOSE_DIR") ?: "../saul.goose").toAbsolutePath().normalize()
    val certs = work.resolve("certs")
    val subject = work.resolve("subject")
    Files.createDirectories(certs)
    Files.createDirectories(subject.resolve("tests/saul"))

    fun opensslRun(vararg args: String) {
        val (status, output) = capture(listOf(openssl) + args, env = opensslEnvironment)
        if (status != 0) {
            System.err.println("openssl command failed: $openssl ${args.joinToString(" ")}")
            System.err.println(output.lineSequence().joinToString("\n") { "  $it" })
            throw CommandFailure(status)
        }
    }

    Files.writeString(certs.resolve("extensions"), "subjectAltName=DNS:localhost\nextendedKeyUsage=serverAuth\n")
    opensslRun("req", "-x509", "-newkey", "rsa:2048", "-nodes", "-keyout", certs.resolve("ca.key").toString(),
        "-out", certs.resolve("ca.pem").toString(), "-days", "1", "-subj", "/CN=silly-disposable-vhost-ca")

    fun makeCert(name: String, commonName: String, extraSans: String = "") {
        Files.writeString(certs.resolve("$name.ext"), "subjectAltName=DNS:$commonName$extraSans\nextendedKeyUsage=serverAuth\n")
        opensslRun("req", "-newkey", "rsa:2048", "-nodes", "-keyout", certs.resolve("$name.key").toString(),
            "-out", certs.resolve("$name.csr").toString(), "-subj", "/CN=$commonName")
        opensslRun("x509", "-req", "-in", certs.resolve("$name.csr").toString(), "-CA", certs.resolve("ca.pem").toString(),
            "-CAkey", certs.resolve("ca.key").toString(), "-CAcreateserial", "-out", certs.resolve("$name.pem").toString(),
            "-days", "1", "-extfile", certs.resolve("$name.ext").toString())
    }
    makeCert("api", "api.example.com", ",DNS:port.example.com,DNS:other.example.com")
    makeCert("web", "web.example.com")
    makeCert("admin", "admin.internal")
    opensslRun("genpkey", "-algorithm", "EC", "-pkeyopt", "ec_paramgen_curve:P-256", "-out", certs.resolve("rpk.key").toString())
    opensslRun("pkey", "-in", certs.resolve("rpk.key").toString(), "-pubout", "-out", certs.resolve("rpk.pub").toString())
    opensslRun("genpkey", "-algorithm", "EC", "-pkeyopt", "ec_paramgen_curve:P-256", "-out", certs.resolve("wrong.key").toString())
    opensslRun("pkey", "-in", certs.resolve("wrong.key").toString(), "-pubout", "-out", certs.resolve("wrong.pub").toString())

    fun makeIdentityChain(name: String, keyType: String) {
        Files.writeString(certs.resolve("$name-issuer.ext"), "basicConstraints=critical,CA:TRUE\nkeyUsage=critical,keyCertSign,cRLSign\n")
        opensslRun("req", "-newkey", "rsa:2048", "-nodes", "-keyout", certs.resolve("$name-issuer.key").toString(),
            "-out", certs.resolve("$name-issuer.csr").toString(), "-subj", "/CN=$name intermediate")
        opensslRun("x509", "-req", "-in", certs.resolve("$name-issuer.csr").toString(), "-CA", certs.resolve("ca.pem").toString(),
            "-CAkey", certs.resolve("ca.key").toString(), "-CAcreateserial", "-out", certs.resolve("$name-issuer.pem").toString(),
            "-days", "1", "-extfile", certs.resolve("$name-issuer.ext").toString())
        Files.writeString(certs.resolve("$name.ext"), "basicConstraints=critical,CA:FALSE\nkeyUsage=critical,digitalSignature,keyEncipherment\nextendedKeyUsage=serverAuth\nsubjectAltName=DNS:identity.example.com\n")
        val identityKey = certs.resolve("identity-$name.key")
        val csr = certs.resolve("$name.csr")
        if (keyType == "ec") {
            opensslRun("req", "-newkey", "ec", "-pkeyopt", "ec_paramgen_curve:P-256", "-nodes", "-keyout", identityKey.toString(),
                "-out", csr.toString(), "-subj", "/CN=identity.example.com")
        } else {
            opensslRun("req", "-newkey", "rsa:2048", "-nodes", "-keyout", identityKey.toString(),
                "-out", csr.toString(), "-subj", "/CN=identity.example.com")
        }
        opensslRun("x509", "-req", "-in", csr.toString(), "-CA", certs.resolve("$name-issuer.pem").toString(),
            "-CAkey", certs.resolve("$name-issuer.key").toString(), "-CAcreateserial", "-out", certs.resolve("identity-$name.pem").toString(),
            "-days", "1", "-extfile", certs.resolve("$name.ext").toString())
        Files.writeString(certs.resolve("identity-$name-chain.pem"),
            Files.readString(certs.resolve("identity-$name.pem")) + Files.readString(certs.resolve("$name-issuer.pem")))
    }
    makeIdentityChain("rsa", "rsa")
    makeIdentityChain("ec", "ec")

    fun makeRoutedIdentityChain(name: String, keyType: String, sans: String) {
        Files.writeString(certs.resolve("e2-$name-issuer.ext"), "basicConstraints=critical,CA:TRUE\nkeyUsage=critical,keyCertSign,cRLSign\n")
        opensslRun("req", "-newkey", "rsa:2048", "-nodes", "-keyout", certs.resolve("e2-$name-issuer.key").toString(),
            "-out", certs.resolve("e2-$name-issuer.csr").toString(), "-subj", "/CN=e2 $name intermediate")
        opensslRun("x509", "-req", "-in", certs.resolve("e2-$name-issuer.csr").toString(), "-CA", certs.resolve("ca.pem").toString(),
            "-CAkey", certs.resolve("ca.key").toString(), "-CAcreateserial", "-out", certs.resolve("e2-$name-issuer.pem").toString(),
            "-days", "1", "-extfile", certs.resolve("e2-$name-issuer.ext").toString())
        Files.writeString(certs.resolve("e2-$name.ext"), "basicConstraints=critical,CA:FALSE\nkeyUsage=critical,digitalSignature,keyEncipherment\nextendedKeyUsage=serverAuth\nsubjectAltName=$sans\n")
        val key = certs.resolve("e2-$name.key")
        val csr = certs.resolve("e2-$name.csr")
        if (keyType == "ec") {
            opensslRun("genpkey", "-algorithm", "EC", "-pkeyopt", "ec_paramgen_curve:prime256v1", "-pkeyopt", "ec_param_enc:named_curve", "-out", key.toString())
            opensslRun("req", "-new", "-key", key.toString(), "-out", csr.toString(), "-subj", "/CN=api.silly.test")
        } else {
            opensslRun("req", "-newkey", "rsa:2048", "-nodes", "-keyout", key.toString(), "-out", csr.toString(), "-subj", "/CN=$name.silly.test")
        }
        opensslRun("x509", "-req", "-in", csr.toString(), "-CA", certs.resolve("e2-$name-issuer.pem").toString(),
            "-CAkey", certs.resolve("e2-$name-issuer.key").toString(), "-CAcreateserial", "-out", certs.resolve("e2-$name.pem").toString(),
            "-days", "1", "-extfile", certs.resolve("e2-$name.ext").toString())
        Files.writeString(certs.resolve("e2-$name-chain.pem"), Files.readString(certs.resolve("e2-$name.pem")) + Files.readString(certs.resolve("e2-$name-issuer.pem")))
        opensslRun("x509", "-in", certs.resolve("e2-$name.pem").toString(), "-outform", "DER", "-out", certs.resolve("e2-$name.der").toString())
        opensslRun("x509", "-in", certs.resolve("e2-$name-issuer.pem").toString(), "-outform", "DER", "-out", certs.resolve("e2-$name-issuer.der").toString())
        val (leafStatus, leafHash) = capture(listOf(openssl, "dgst", "-sha256", certs.resolve("e2-$name.der").toString()), env = opensslEnvironment)
        val (issuerStatus, issuerHash) = capture(listOf(openssl, "dgst", "-sha256", certs.resolve("e2-$name-issuer.der").toString()), env = opensslEnvironment)
        if (leafStatus != 0 || issuerStatus != 0) throw CommandFailure(1)
        Files.writeString(certs.resolve("e2-$name.sha256"), leafHash.trim().substringAfterLast(' ') + "\n")
        Files.writeString(certs.resolve("e2-$name-issuer.sha256"), issuerHash.trim().substringAfterLast(' ') + "\n")
    }
    makeRoutedIdentityChain("api-rsa", "rsa", "DNS:api.silly.test,DNS:alt.silly.test,DNS:switched.silly.test")
    makeRoutedIdentityChain("api-ec", "ec", "DNS:api.silly.test,DNS:alt.silly.test,DNS:switched.silly.test")
    makeRoutedIdentityChain("web-rsa", "rsa", "DNS:web.silly.test")

    Files.createSymbolicLink(work.resolve("saul.goose"), saulGoose)
    Files.createSymbolicLink(work.resolve("libsaul"), saulDir)
    listOf("src", "native", "packages/tls", "vendors").forEach { copyTree(root.resolve(it), subject.resolve(it)) }
    listOf("silly.goose", "silly.build").forEach { file ->
        Files.copy(root.resolve(file), subject.resolve(file), StandardCopyOption.REPLACE_EXISTING)
    }
    listOf(
        "laws/routing/virtual-host",
        "laws/tls/sni-selection",
        "laws/tls/identity-set",
        "laws/tls/raw-public-key",
        "laws/tls/mixed-rpk",
        "proofs/routing/virtual-host",
        "proofs/tls/sni-selection",
        "proofs/tls/identity-set",
        "proofs/tls/raw-public-key",
        "proofs/tls/mixed-rpk",
    ).forEach { path -> copyTree(root.resolve(path), subject.resolve(path)) }
    listOf(
        "tests/saul/suites/virtual-host",
        "tests/saul/tls",
        "tests/saul/routing",
    ).forEach { path -> copyTree(root.resolve(path), subject.resolve(path)) }

    val replayBinary = work.resolve("virtual-host-test")
    requireSuccess(
        listOf("goose", "build", "tests/saul/suites/virtual-host/runner.goose", "--offline", "--debug", "-o", replayBinary.toString()),
        cwd = subject,
        env = libraryEnvironment,
    )
    println("running capable replay binary=$replayBinary provider_prefix=$providerLabel")
    val replayResult = work.resolve("replay-result")
    val replayMarkers = listOf(
        "plan case passed: valid_plan",
        "plan case passed: conflict_plan",
        "selector case passed: exact_alias_8080_fwd scope=10",
        "selector case passed: nested_wildcard_8443_fwd scope=11",
        "selector case passed: listener1_admin scope=30",
        "selector case passed: listener0_admin_isolated scope=-1",
        "selector case passed: exact_portless_beats_wildcard scope=10",
        "selector case passed: ineligible_port_falls_to_broad_wildcard scope=20",
        "selector case passed: ipv6_loopback_8443 scope=40",
        "virtual host request replay passed",
        "sni plan case passed: sni_valid_plan",
        "identity set case passed: identity_rsa_ec_valid",
        "identity set case passed: identity_duplicate_family",
        "identity set case passed: identity_bad_alternate",
        "identity set case passed: identity_bad_primary",
        "identity choice replay passed: web_rsa_order0 family=1",
        "identity choice replay passed: web_rsa_order1 family=1",
        "identity wire matrix passed: member_order=0",
        "identity wire matrix passed: member_order=1",
        "identity choice replay passed: web_no_cross_set_order0 family=0",
        "identity choice replay passed: web_no_cross_set_order1 family=0",
        "sni selection case passed: sni_def_known_api cred=10",
        "sni selection case passed: sni_declared_alias_projects_to_api_leaf cred=10",
        "sni selection case passed: sni_nodef_absent_fails cred=0",
        "sni selection case passed: sni_projected_other_listener_excluded cred=0",
        "rpk pinned application-data exchange passed for TLS 1.2 and TLS 1.3",
        "mixed map X.509 neighbor served TLS 1.2: raw_first=true",
        "mixed map X.509 neighbor served TLS 1.2: raw_first=false",
        "interleaved mixed RPK/X.509 passed: raw_first=true TLS=12 ALPN=http/1.1 RPK Host=api.example.com X.509 Host=rpk.example.com",
        "interleaved mixed RPK/X.509 passed: raw_first=true TLS=13 ALPN=http/1.1 RPK Host=api.example.com X.509 Host=rpk.example.com",
        "interleaved mixed RPK/X.509 passed: raw_first=false TLS=12 ALPN=http/1.1 RPK Host=api.example.com X.509 Host=rpk.example.com",
        "interleaved mixed RPK/X.509 passed: raw_first=false TLS=13 ALPN=http/1.1 RPK Host=api.example.com X.509 Host=rpk.example.com",
        "mixed RPK default passed: missing/unknown SNI and wrong-pin rejection",
        "mixed X.509 default passed: unknown/absent SNI and RPK-offer rejection",
        "mixed no-default missing SNI rejected with unrecognized_name",
        "rpk wrong-pin rejection observed: peer_rpk=1 verify_ok=0 key_match=0",
        "rpk pinned handshake and negative cases passed",
        "virtual host, sni and tls identity replay passed",
    )
    expectSuccessWithMarkers(listOf(replayBinary.toString(), certs.toString()), subject, libraryEnvironment, replayResult,
        replayMarkers, "capable replay did not report all expected markers",
        listOf("linked OpenSSL: OpenSSL ", "rpk incompatible-offer rejection observed: ",
            "rpk unrelated TLS failure classified separately: failure_class=6 "))
    report(replayResult)

    val rpkFixture = work.resolve("virtual-hosts-rpk-fixture")
    requireSuccess(
        listOf("goose", "build", "tests/integration/general_web/virtual_hosts/virtual_hosts_fixture.goose",
            "--offline", "--debug", "-o", rpkFixture.toString()),
        root,
        libraryEnvironment,
    )
    requireSuccess(
        listOf("python3", "tests/integration/general_web/virtual_hosts/virtual_hosts_rpk_test.py",
            rpkFixture.toString(), certs.toString(), openssl),
        root,
        libraryEnvironment,
    )

    val suiteEntry = "tests/saul/suites/virtual-host/runner.goose"
    val noRpkSubject = work.resolve("no-rpk-sim-subject")
    copyTree(subject, noRpkSubject)
    val noRpkManifest = noRpkSubject.resolve("packages/tls/tls.build")
    Files.writeString(noRpkManifest, "\nc_defines = [\"OPENSSL_NO_RPK\"];\n", StandardOpenOption.APPEND)
    val noRpkBinary = work.resolve("vhost-no-rpk-sim")
    requireSuccess(listOf("goose", "build", suiteEntry, "--offline", "--debug", "-o", noRpkBinary.toString()), noRpkSubject, libraryEnvironment)
    println("running SIMULATED no-RPK capability replay with capable provider_prefix=$providerLabel")
    val noRpkResult = work.resolve("no-rpk-sim-result")
    val noRpkMarkers = listOf(
        "rpk unsupported provider rejected explicit configuration",
        "identity wire matrix passed: member_order=0",
        "identity wire matrix passed: member_order=1",
        "virtual host, sni and tls identity replay passed",
    )
    expectSuccessWithMarkers(listOf(noRpkBinary.toString(), certs.toString()), noRpkSubject, libraryEnvironment, noRpkResult,
        noRpkMarkers, "simulated no-RPK replay did not prove unsupported preparation and retained X.509 identities")
    report(noRpkResult)
    println("SIMULATED no-RPK capability case passed: explicit startup rejected; X.509 identities replayed")

    requireSuccess(listOf("python3", "tests/integration/general_web/virtual_hosts/public_virtual_hosts_rpk_test.py", ".", openssl), root, libraryEnvironment)

    val unsupportedPrefix = System.getenv("RPK_UNSUPPORTED_OPENSSL_PREFIX")
    if (!unsupportedPrefix.isNullOrEmpty()) {
        println("testing API-absent OpenSSL provider: prefix=$unsupportedPrefix")
        requireSuccess(listOf("cc", "-std=c11", "-Wall", "-Wextra", "-Werror", "-I$unsupportedPrefix/include", "-fsyntax-only", "packages/tls/native/server_tls.c"))
        println("API-absent provider strict native compile passed")

        val unsupportedSubject = work.resolve("unsupported-subject")
        copyTree(subject, unsupportedSubject)
        val unsupportedEnvironment = libraryEnvironment + mapOf(
            "CPATH" to "$unsupportedPrefix/include",
            "LIBRARY_PATH" to "$unsupportedPrefix/lib:$libsaul",
            "PKG_CONFIG_PATH" to "$unsupportedPrefix/lib/pkgconfig",
            "LD_LIBRARY_PATH" to "$libsaul:$unsupportedPrefix/lib",
            "DYLD_LIBRARY_PATH" to "$libsaul:$unsupportedPrefix/lib",
        )
        val unsupportedBinary = work.resolve("vhost-rpk-unsupported")
        requireSuccess(listOf("goose", "build", suiteEntry, "--offline", "--debug", "-o", unsupportedBinary.toString()),
            unsupportedSubject, unsupportedEnvironment)
        println("running API-absent replay binary=$unsupportedBinary provider_prefix=$unsupportedPrefix")
        val unsupportedResult = work.resolve("unsupported-result")
        expectSuccessWithMarkers(
            listOf(unsupportedBinary.toString(), certs.toString()),
            unsupportedSubject,
            unsupportedEnvironment,
            unsupportedResult,
            listOf(
                "rpk unsupported provider rejected explicit configuration",
                "identity wire matrix passed: member_order=0",
                "identity wire matrix passed: member_order=1",
                "virtual host, sni and tls identity replay passed",
            ),
            "API-absent provider did not reject RPK while retaining X.509 replay",
        )
        report(unsupportedResult)
        println("ACTUAL API-absent provider build rejected RPK and retained X.509 behavior")
    }
} catch (failure: CommandFailure) {
    finalStatus = failure.status
} finally {
    removeTree(work)
}
if (finalStatus != 0) exitProcess(finalStatus)


