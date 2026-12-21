namespace silly_check;

import json;
import os;
import std;

import build;
import config;
import process;

fn tls_files(config: Config&, directory: u8[:], mode: u8[:]) -> bool {
    if !make_dir(directory) {
        report(config, "tls-directory", false);
        return false;
    }
    let ca_key = str(directory, "/ca.key");
    let ca = str(directory, "/ca.pem");
    let ca_config = str(directory, "/ca.cnf");
    let key = str(directory, "/server.key");
    let request = str(directory, "/server.csr");
    let certificate = str(directory, "/server.pem");
    let extensions = str(directory, "/extensions");
    let ca_extensions = """
        [req]
        distinguished_name=dn
        [dn]
        [ca_cert]
        basicConstraints=critical,CA:TRUE
        keyUsage=critical,keyCertSign,cRLSign
        subjectKeyIdentifier=hash
        """;
    let leaf_extensions = """
        basicConstraints=critical,CA:FALSE
        keyUsage=critical,digitalSignature,keyEncipherment
        subjectKeyIdentifier=hash
        authorityKeyIdentifier=keyid:always
        subjectAltName=DNS:localhost
        extendedKeyUsage=serverAuth
        """;
    if !write_file(ca_config, ca_extensions) || !write_file(extensions, leaf_extensions) {
        report(config, str("tls-extensions-", mode), false);
        return false;
    }
    return command(config, str("tls-ca-", mode), ["openssl", "req", "-x509", "-newkey", "rsa:2048", "-nodes",
        "-keyout", ca_key, "-out", ca, "-days", "1", "-subj", "/CN=silly-disposable-test-ca",
        "-config", ca_config, "-extensions", "ca_cert"])
        && command(config, str("tls-request-", mode), ["openssl", "req", "-newkey", "rsa:2048", "-nodes",
        "-keyout", key, "-out", request, "-subj", "/CN=localhost"])
        && command(config, str("tls-certificate-", mode), ["openssl", "x509", "-req", "-in", request,
        "-CA", ca, "-CAkey", ca_key, "-CAcreateserial", "-out", certificate,
        "-days", "1", "-extfile", extensions]);
}

fn ready_port(path: u8[:], key: u8[:]) -> u8[>..] {
    var text: u8[>..] = [];
    if !read_file(path, text) {
        return [];
    }
    var nodes: json::Node[>..] = [];
    var scratch: u8[>..] = [];
    let root, error = json::parse(text, nodes, scratch);
    let value = json::member(root, key);
    guard value else {
        return [];
    }
    var output: u8[>..] = [];
    if error.len == 0 {
        match value.val {
            Int number => {
                if number.v > 0 && number.v <= 65535 {
                    output.append(str(number.v));
                }
            },
            _ => {
            },
        }
    }
    return output;
}

fn wait_fixture(process: check_process::Result&, ready: u8[:]) -> bool {
    let deadline = clock_ns() + 10000000000;
    while clock_ns() < deadline {
        check_cancelled();
        check_process::poll(process);
        if process.state != 0 {
            return false;
        }
        if ready_port(ready, "http").len > 0 {
            return true;
        }
        sleep_ms(20);
    }
    return false;
}

fn client_fixture(config: Config&, mode: u8[:], tls: bool, directory: u8[:]) {
    let source = if tls {
        "tests/client/transport/client_transport_test.goose"
    } else {
        "tests/client/http/client_http_test.goose"
    };
    if !compile(config, source, mode) {
        return;
    }
    let ready = str(config.output, "/ready-", mode, if tls {
        "-transport.json"
    } else {
        "-http.json"
    });
    if file_exists(ready) {
        delete_file(ready);
    }
    var fixture = check_process::Result {
    };
    if tls {
        fixture = check_process::spawn([argument(config.ruby[..]), "tests/client/shared/client_fixture.rb", ready,
            str(directory, "/server.pem"), str(directory, "/server.key")],
            config.root, logfile(config, str("fixture-transport-", mode)));
    } else {
        fixture = check_process::spawn([argument(config.ruby[..]),
            "tests/client/http/client_http_fixture.rb", ready],
            config.root, logfile(config, str("fixture-http-", mode)));
    }
    if wait_fixture(fixture, ready) {
        run_client(config, source, mode, ready, directory);
    } else {
        report(config, str("fixture-ready-", source, "-", mode), false);
    }
    check_process::stop(fixture);
}

fn run_client(config: Config&, source: u8[:], mode: u8[:], ready: u8[:], directory: u8[:]) {
    let http = str("SILLY_CLIENT_HTTP=", ready_port(ready, "http"));
    let https = str("SILLY_CLIENT_HTTPS=", ready_port(ready, "https"));
    let refused = str("SILLY_CLIENT_REFUSED=", ready_port(ready, "refused"));
    let stall = str("SILLY_CLIENT_STALL=", ready_port(ready, "stall"));
    let ca = str("SILLY_CLIENT_CA=", directory, "/ca.pem");
    let executable = binary(config, source, mode);
    command(config, str("run-", source, "-", mode), ["env", http, https, refused, stall, ca, executable]);
}

fn proxy_fixture(config: Config&, mode: u8[:], consumer: bool, directory: u8[:]) {
    let source = if consumer {
        "tests/integration/promptnook/proxy/promptnook_proxy_test.goose"
    } else {
        "tests/client/proxy/proxy_test.goose"
    };
    if !compile(config, source, mode) {
        return;
    }
    let executable = binary(config, source, mode);
    if consumer {
        command(config, str("run-", source, "-", mode),
            [argument(config.ruby[..]),
            "tests/integration/promptnook/proxy/promptnook_proxy_fixture.rb", executable, directory]);
    } else {
        command(config, str("run-", source, "-", mode),
            [argument(config.ruby[..]), "tests/client/proxy/proxy_fixture.rb", executable]);
    }
}

fn backend_pool_fixture(config: Config&, mode: u8[:]) {
    let source = "tests/client/proxy/backend_pool/wire.goose";
    if compile(config, source, mode) {
        command(config, str("run-backend-pool-", mode), [argument(config.ruby[..]),
            "tests/client/proxy/backend_pool/wire.rb", binary(config, source, mode)]);
    }
}

fn tls_client_order_fixture(config: Config&, mode: u8[:], directory: u8[:]) {
    let source = "tests/client/shared/tls_client_order_fixture.goose";
    if compile(config, source, mode) {
        let executable = binary(config, source, mode);
        for order in["tls-first", "client-first", "validate-first"] {
            command(config, str("run-tls-client-order-", order, "-", mode),
                [argument(executable[..]), order, str(directory, "/server.pem"), str(directory, "/server.key")]);
        }
    }
}

fn tls_client_order_shared_fixture(config: Config&, mode: u8[:], directory: u8[:]) {
    let cache = str("GOOSE_HOME=", config.output, "/cache-", mode);
    let library = str(config.output, "/libtls-client-order-", mode, ".so");
    let header = str(config.output, "/tls_client_order.h");
    let host = str(config.output, "/tls-client-order-host-", mode);
    let optimization = if mode == "debug" {
        "-O0"
    } else {
        "-O2"
    };
    if command(config, str("build-tls-client-order-shared-", mode),
        ["env", cache, config.goose[..], "build", "tests/client/shared/tls_client_order_fixture.goose",
        "--offline", "--shared", optimization, "--header", header, "-o", library])
        && command(config, str("build-tls-client-order-host-", mode),
        ["cc", "tests/client/shared/tls_client_order_host.c", "-I", config.output,
        library, str("-Wl,-rpath,", config.output), "-o", host]) {
            command(config, str("run-tls-client-order-shared-", mode),
                [argument(host[..]), "client-first", str(directory, "/server.pem"), str(directory, "/server.key")]);
        }
}

fn native_files(config: Config&, mode: u8[:]) {
    let executable = str(config.output, "/native-files-", mode);
    let flag = if mode == "debug" {
        "-O0"
    } else {
        "-O2"
    };
    if command(config, str("build-native-files-", mode),
        ["cc", "-std=c11", "-Wall", "-Wextra", "-Werror", flag,
        "-g", "-pthread", "-DSILLY_FILES_TEST", "tests/files/core/files_native_test.c", "native/files.c", "-o",
        executable]) {
            command(config, str("run-native-files-", mode), [argument(executable[..])]);
        }
}

fn client_receipt_exhaustion(config: Config&, mode: u8[:]) {
    let executable = str(config.output, "/client-receipt-exhaustion-", mode);
    let flag = if mode == "debug" {
        "-O0"
    } else {
        "-O2"
    };
    if command(config, str("build-client-receipt-exhaustion-", mode),
        ["cc", "-std=c11", flag, "-pthread",
        "tests/client/shared/receipt_exhaustion.c", "-lcurl", "-lz", "-ldl", "-o", executable]) {
            command(config, str("run-client-receipt-exhaustion-", mode), [argument(executable[..])]);
        }
}

fn tls_provider_fixture(config: Config&, mode: u8[:], directory: u8[:]) {
    let executable = str(config.output, "/tls-provider-", mode);
    let policy_client = str(config.output, "/tls-policy-client-", mode);
    let flag = if mode == "debug" {
        "-O0"
    } else {
        "-O2"
    };
    let budget = str(config.output, "/tls-budget-", mode);
    if command(config, str("build-tls-budget-", mode), ["cc", "-std=c11", flag,
        "tests/transport/tls_budget_fixture.c", "-lcrypto", "-o", budget]) {
            command(config, str("run-tls-budget-", mode), [argument(budget[..])]);
        }
    if compile(config, "tests/transport/tls_smoke.goose", mode)
        && command(config, str("build-tls-provider-", mode),
        ["cc", "-std=c11", "-Wall", "-Wextra", "-Werror", flag,
        "tests/transport/tls_provider_fixture.c", "packages/tls/native/server_tls.c",
        "packages/tls/native/ocsp/identity.c",
        "packages/tls/native/ocsp/verification.c",
        "packages/tls/native/ocsp/publication.c",
        "packages/tls/native/ocsp/callback.c",
        "packages/tls/native/ticket/owner.c",
        "packages/tls/native/ticket/shared.c", "packages/tls/native/ticket/wire.c",
        "packages/tls/native/ticket/identity.c", "packages/tls/native/ticket/clock.c",
        "packages/tls/native/ticket/request.c",
        "packages/tls/native/telemetry/tls_telemetry.c",
        "packages/tls/native/test_accessors.c",
        "-lssl", "-lcrypto", "-o", executable])
        && command(config, str("build-tls-policy-client-", mode),
        ["cc", "-std=c11", "-Wall", "-Wextra", "-Werror", flag,
        "tests/transport/tls_policy_client.c", "-lssl", "-lcrypto", "-o", policy_client]) {
            command(config, str("run-tls-provider-", mode),
                ["python3", "tests/transport/tls_provider_test.py", executable, directory, policy_client]);
        }
}

fn ocsp_provider_fixture(config: Config&, mode: u8[:]) {
    let source = "tests/standalone/ocsp/provider_fixture.goose";
    if compile(config, source, mode) {
        let python = environment("PYTHON_TLS13", "python3");
        let openssl = environment("OPENSSL", "openssl");
        command(config, str("run-ocsp-provider-", mode), [argument(python[..]),
            "tests/standalone/ocsp/selection/wire_fixture.py", binary(config, source, mode),
            "--openssl", argument(openssl[..])]);
    }
}

fn sni_tls_fixture(config: Config&, mode: u8[:]) {
    let source = "tests/server/policy/tls_sni_fixture.goose";
    if compile(config, source, mode) {
        command(config, str("run-tls-sni-", mode), ["python3", "tests/server/policy/tls_sni_test.py",
            binary(config, source, mode)]);
    }
}

fn buffered_tls_fixture(config: Config&, mode: u8[:], directory: u8[:]) {
    let source = "tests/server/io/tls_buffered_fixture.goose";
    if compile(config, source, mode) {
        command(config, str("run-tls-buffered-", mode), [argument(config.ruby[..]),
            "tests/server/io/tls_buffered_fixture.rb", binary(config, source, mode),
            str(directory, "/server.pem"), str(directory, "/server.key"), str(directory, "/ca.pem")]);
        command(config, str("run-tls-admission-", mode), ["python3", "tests/server/io/tls_admission.py",
            binary(config, source, mode), directory]);
    }
}

fn runtime_tls_fixture(config: Config&, mode: u8[:], directory: u8[:]) {
    let source = "tests/runtime/fixtures/tls/tls_runtime_fixture.goose";
    if compile(config, source, mode) {
        command(config, str("run-tls-runtime-", mode), [argument(config.ruby[..]),
            "tests/runtime/fixtures/tls/tls_runtime_fixture.rb", binary(config, source, mode),
            str(directory, "/server.pem"), str(directory, "/server.key"), str(directory, "/ca.pem")]);
    }
}

fn error_log_fixture(config: Config&, mode: u8[:], directory: u8[:]) {
    let source = "tests/runtime/fixtures/tls/error_log/error_log_routing_fixture.goose";
    if compile(config, source, mode) {
        command(config, str("run-error-log-routing-", mode), ["python3",
            "tests/runtime/fixtures/tls/error_log/error_log_routing.py", binary(config, source, mode),
            str(directory, "/server.pem"), str(directory, "/server.key"), str(directory, "/ca.pem")]);
    }
}

fn pending_tls_fixture(config: Config&, mode: u8[:], directory: u8[:]) {
    let source = "tests/runtime/fixtures/tls/tls_pending_fixture.goose";
    if compile(config, source, mode) {
        command(config, str("run-tls-pending-", mode), [argument(config.ruby[..]),
            "tests/runtime/fixtures/tls/tls_pending_fixture.rb", binary(config, source, mode),
            str(directory, "/server.pem"), str(directory, "/server.key"), str(directory, "/ca.pem")]);
    }
}

fn standalone_fixture(config: Config&, mode: u8[:], directory: u8[:]) {
    let source = "cmd/silly-server/main.goose";
    let helper = str(config.output, "/standalone-provider-groups-", mode);
    let consumer = "tests/support/process_tests/consumer_import.goose";
    if compile(config, source, mode) && compile(config, consumer, mode)
        && command(config, str("build-standalone-provider-", mode),
        ["cc", "-std=c11", "-Wall", "-Wextra", "-Werror", "tests/standalone/provider_groups.c",
        "-lssl", "-lcrypto", "-o", helper]) {
            let python = environment("PYTHON_TLS13", "python3");
            run_binary(config, "tests/standalone/backends/lifecycle_test.goose", mode);
            run_binary(config, "tests/standalone/tickets/config_test.goose", mode);
            run_binary(config, "tests/standalone/ocsp/config_test.goose", mode);
            let cap_fixture = "tests/standalone/ocsp/cap_fixture.goose";
            let provider_fixture = "tests/standalone/ocsp/provider_fixture.goose";
            if compile(config, cap_fixture, mode) && compile(config, provider_fixture, mode) {
                command(config, str("run-ocsp-updater-", mode), ["sh", "tests/standalone/ocsp/verify.sh",
                    binary(config, source, mode), binary(config, cap_fixture, mode),
                    binary(config, provider_fixture, mode)]);
            }
            let private_file = "tests/standalone/tickets/file_preflight.goose";
            if compile(config, private_file, mode) {
                command(config, str("run-ticket-file-preflight-", mode), [argument(python[..]),
                    "tests/standalone/tickets/file_preflight.py", binary(config, private_file, mode)]);
            }
            let wire_client = str(config.output, "/ticket-wire-client-", mode);
            if command(config, str("build-ticket-wire-client-", mode),
                ["cc", "-std=c11", "-Wall", "-Wextra", "-Werror", "tests/standalone/tickets/wire_client.c",
                "-lssl", "-lcrypto", "-o", wire_client]) {
                    command(config, str("run-ticket-provider-policy-", mode), [argument(python[..]),
                        "tests/standalone/tickets/provider_policy.py", binary(config, source, mode), wire_client]);
                }
            command(config, str("run-ticket-managed-policy-", mode), [argument(python[..]),
                "tests/standalone/tickets/managed_policy.py", binary(config, source, mode)]);
            let activity = "tests/standalone/tickets/activity_fixture.goose";
            if compile(config, activity, mode) {
                command(config, str("run-ticket-activity-", mode), [argument(python[..]),
                    "tests/standalone/tickets/activity.py", binary(config, activity, mode)]);
            }
            command(config, str("run-acme-activation-", mode), [argument(python[..]),
                "tests/standalone/acme/activation.py", binary(config, source, mode)]);
            command(config, str("run-managed-reload-", mode), [argument(python[..]),
                "tests/standalone/process/reload.py", binary(config, source, mode)]);
            command(config, str("run-managed-daemon-", mode), [argument(python[..]),
                "tests/standalone/process/daemon.py", binary(config, source, mode)]);
            command(config, str("run-managed-reload-tls-", mode), [argument(python[..]),
                "tests/standalone/process/reload.py", binary(config, source, mode), "--tls"]);
            command(config, str("run-managed-daemon-tls-", mode), [argument(python[..]),
                "tests/standalone/process/daemon.py", binary(config, source, mode), "--tls"]);
            command(config, str("run-backend-pool-standalone-", mode), [argument(python[..]),
                "tests/standalone/backends/worker.py", binary(config, source, mode), directory]);
            command(config, str("run-pid-file-", mode), [argument(python[..]),
                "tests/standalone/process/pid_file.py", binary(config, source, mode)]);
            command(config, str("run-crash-report-", mode), [argument(python[..]),
                "tests/standalone/process/crash_report.py", binary(config, source, mode), config.root]);
            command(config, str("run-process-privileges-", mode), [argument(python[..]),
                "tests/standalone/privilege/process_privileges.py", binary(config, source, mode), directory]);
            if command(config, str("run-standalone-", mode), [argument(python[..]),
                "tests/standalone/worker.py", binary(config, source, mode), directory, helper,
                binary(config, consumer, mode)]) {
                    command(config, str("run-descriptor-standalone-", mode), [argument(python[..]),
                        "tests/standalone/descriptor/descriptor_worker.py", binary(config, source, mode), directory]);
                }
        }
}

fn external_checks(config: Config&, mode: u8[:]) {
    let directory = str(config.output, "/tls-", mode);
    let tls = tls_files(config, directory, mode);
    if tls {
        standalone_fixture(config, mode, directory);
        tls_provider_fixture(config, mode, directory);
        buffered_tls_fixture(config, mode, directory);
        sni_tls_fixture(config, mode);
        ocsp_provider_fixture(config, mode);
        runtime_tls_fixture(config, mode, directory);
        error_log_fixture(config, mode, directory);
        pending_tls_fixture(config, mode, directory);
        let reference = "tests/integration/general_web/tls/tls_reference.goose";
        if compile(config, reference, mode) {
            let phase_python = environment("PYTHON_TLS13", "python3");
            let reference_app = "examples/reference/app.goose";
            command(config, str("run-tls-reference-", mode), ["python3",
                "tests/integration/general_web/tls/tls_reference.py",
                binary(config, reference, mode), directory,
                str(config.output, "/tls-policy-client-", mode)]);
            if compile(config, reference_app, mode) {
                command(config, str("run-client-auth-phase1-", mode), [argument(phase_python[..]),
                    "tests/integration/general_web/tls/client_auth_phase1.py",
                    binary(config, reference, mode), binary(config, reference_app, mode)]);
            }
            command(config, str("run-tls-duplex-", mode), ["python3",
                "tests/integration/general_web/tls/tls_duplex.py",
                binary(config, reference, mode), directory]);
        }
        let pressure = "tests/streaming/tls/pressure.goose";
        if compile(config, pressure, mode) {
            command(config, str("run-tls-pressure-", mode), ["python3", "tests/streaming/tls/pressure.py",
                binary(config, pressure, mode), directory]);
        }
        let close_source = "tests/server/connection/tls_close_fixture.goose";
        if compile(config, close_source, mode) {
            command(config, str("run-tls-close-", mode), ["python3", "tests/server/connection/tls_close_test.py",
                binary(config, close_source, mode), directory]);
        }
        let virtual_hosts = "tests/integration/general_web/virtual_hosts/virtual_hosts_fixture.goose";
        if compile(config, virtual_hosts, mode) {
            command(config, str("run-virtual-hosts-", mode), ["python3",
                "tests/integration/general_web/virtual_hosts/virtual_hosts_test.py",
                binary(config, virtual_hosts, mode)]);
        }
        tls_client_order_fixture(config, mode, directory);
        tls_client_order_shared_fixture(config, mode, directory);
        client_fixture(config, mode, true, directory);
    }
    client_fixture(config, mode, false, directory);
    proxy_fixture(config, mode, false, directory);
    backend_pool_fixture(config, mode);
    if tls {
        proxy_fixture(config, mode, true, directory);
    }
    native_files(config, mode);
    client_receipt_exhaustion(config, mode);
}
