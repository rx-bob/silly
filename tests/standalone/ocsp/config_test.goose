import cli from "../../../cmd/silly-server";
import client from "../../../packages/client";
import quill from "../../../vendors/quill";
import silly from "../../..";

import std;

import cli.config;

const HOSTS = "\nhosts: {one.test: {paths: {/: {file.dir: public}}}}";
const TLS = "listen: {port: 8443, ssl: {certificate-file: cert.pem, key-file: key.pem";

fn::main() {
    var config = standalone::Config {
    };
    assert(standalone::parse_config("site.conf", str(TLS, "}}", HOSTS), config).ok);
    assert(config.ocsp_updaters == 10);
    assert(config.ocsp.interval_seconds == 14400);
    assert(config.ocsp.max_failures == 3);
    assert(standalone::parse_config("site.conf", str("num-ocsp-updaters: 2\n", TLS,
        ", ocsp-update-interval: 0, ocsp-max-failures: 0}}", HOSTS), config).ok);
    assert(config.ocsp_updaters == 2);
    assert(config.ocsp.interval_seconds == 0);
    assert(config.ocsp.max_failures == 0);
    for fields in["ocsp-update-interval: -1", "ocsp-update-interval: 9223372036854776", "ocsp-max-failures: -1",
        "ocsp-update-cmd: ''", "ocsp-update-interval: 1, ocsp-update-interval: 2"] {
        var rejected = standalone::Config {
        };
        let result = standalone::parse_config("site.conf", str(TLS, ", ", fields, "}}", HOSTS), rejected);
        assert(!result.ok);
        assert(result.line == 1);
    }
    for cap in["0", "-1", "2147483648", "text"] {
        var rejected = standalone::Config {
        };
        let result = standalone::parse_config("site.conf",
            str("num-ocsp-updaters: ", cap, "\n", TLS, "}}", HOSTS), rejected);
        assert(!result.ok);
        assert(result.line == 1);
    }
    let included = str("/tmp/silly-ocsp-config-", time_ns(), ".yaml");
    assert(write_file(included, "certificate-file: cert.pem\nkey-file: key.pem\nocsp-update-cmd: ./fetch\n"));
    assert(standalone::parse_config("site.conf",
        str("listen:\n  port: 8443\n  ssl: !file ", included, HOSTS), config).ok);
    assert(config.ocsp.command == "/tmp/./fetch");
    assert(delete_file(included));
}
