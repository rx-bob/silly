import cli from "../../../cmd/silly-server";
import client from "../../../packages/client";
import quill from "../../../vendors/quill";
import silly from "../../..";

import cli.config;
import cli.configuration.types;
import cli.directives;

fn check_paired_tcp_quic() {
    var cfg = standalone::Config {
    };
    let yaml = str(
        "listen:\n",
        "  - type: tcp\n",
        "    host: 0.0.0.0\n",
        "    port: 443\n",
        "    ssl:\n",
        "      certificate-file: server.pem\n",
        "      key-file: server.key\n",
        "  - type: quic\n",
        "    host: 0.0.0.0\n",
        "    port: 443\n",
        "    ssl:\n",
        "      certificate-file: server.pem\n",
        "      key-file: server.key\n",
        "hosts:\n",
        "  example.test:\n",
        "    paths:\n",
        "      /:\n",
        "        file.dir: ./public\n"
    );
    let res = standalone::parse_config("/site/silly.conf", yaml, cfg);
    assert(res.ok);
    assert(cfg.listen_kind == standalone::ListenKind.Tcp);
    assert(cfg.port == 443);
    assert(cfg.tls_enabled);
    assert(cfg.quic_enabled);
    assert(cfg.quic_port == 443);
    assert(cfg.http3.alt_svc);
    assert(cfg.http3.max_field_section_size == 16384);
    assert(cfg.http3.max_streams == 100);
    assert(cfg.http3.idle_timeout_ms == 30000);
    assert(cfg.http3.graceful_shutdown_timeout_ms == 5000);
    assert(!cfg.http3.retry);
    assert(cfg.http3.amp_limit == 3);
    assert(cfg.http3.handshake_timeout_rtt_multiplier == 400);
    assert(cfg.http3.max_initial_handshake_packets == 1000);
    assert(cfg.http3.max_concurrent_handshakes == 64);
    assert(cfg.http3.retry_token_lifetime_ms == 10000);
    assert(cfg.http3.qpack_encoder_table_capacity == 4096);
    assert(cfg.http3.qpack_decoder_table_capacity == 4096);
    assert(cfg.http3.qpack_blocked_streams == 16);
}

fn check_quic_only() {
    var cfg = standalone::Config {
    };
    let yaml = str(
        "listen:\n",
        "  type: quic\n",
        "  host: 127.0.0.1\n",
        "  port: 8443\n",
        "  ssl:\n",
        "    certificate-file: server.pem\n",
        "    key-file: server.key\n",
        "hosts:\n",
        "  example.test:\n",
        "    paths:\n",
        "      /:\n",
        "        file.dir: ./public\n"
    );
    let res = standalone::parse_config("/site/silly.conf", yaml, cfg);
    assert(res.ok);
    assert(cfg.listen_kind == standalone::ListenKind.Quic);
    assert(cfg.quic_enabled);
    assert(cfg.quic_port == 8443);
    assert(!cfg.http3.alt_svc);
}

fn check_quic_errors() {
    var no_ssl = standalone::Config {
    };
    let res1 = standalone::parse_config("/site/silly.conf",
        "listen:\n  type: quic\n  port: 443\nhosts:\n  a:\n    paths:\n      /:\n        file.dir: ./p\n",
        no_ssl);
    assert(!res1.ok);

    var pp_on = standalone::Config {
    };
    let res2 = standalone::parse_config("/site/silly.conf",
        str("listen:\n  type: quic\n  port: 443\n  proxy-protocol: ON\n",
        "  ssl:\n    certificate-file: c.pem\n    key-file: k.key\n",
        "hosts:\n  a:\n    paths:\n      /:\n        file.dir: ./p\n"),
        pp_on);
    assert(!res2.ok);

    var tcp_no_ssl = standalone::Config {
    };
    let res3 = standalone::parse_config("/site/silly.conf",
        str("listen:\n  - type: tcp\n    port: 443\n",
        "  - type: quic\n    port: 443\n    ssl:\n      certificate-file: c.pem\n      key-file: k.key\n",
        "hosts:\n  a:\n    paths:\n      /:\n        file.dir: ./p\n"),
        tcp_no_ssl);
    assert(!res3.ok);
}

fn check_http3_directives() {
    var cfg = standalone::Config {
    };
    let yaml = str(
        "listen: 8080\n",
        "http3-alt-svc: OFF\n",
        "http3-max-field-section-size: 32768\n",
        "http3-max-streams: 200\n",
        "http3-idle-timeout: 60000\n",
        "http3-graceful-shutdown-timeout: 1000\n",
        "http3-retry: ON\n",
        "http3-amp-limit: 2\n",
        "http3-handshake-timeout-rtt-multiplier: 600\n",
        "http3-max-initial-handshake-packets: 2500\n",
        "http3-max-concurrent-handshakes: 128\n",
        "http3-retry-token-lifetime: 30000\n",
        "hosts:\n  a:\n    paths:\n      /:\n        file.dir: ./p\n"
    );
    let res = standalone::parse_config("/site/silly.conf", yaml, cfg);
    assert(res.ok);
    assert(!cfg.http3.alt_svc);
    assert(cfg.http3.max_field_section_size == 32768);
    assert(cfg.http3.max_streams == 100);
    assert(cfg.http3.idle_timeout_ms == 60000);
    assert(cfg.http3.graceful_shutdown_timeout_ms == 1000);
    assert(cfg.http3.retry);
    assert(cfg.http3.amp_limit == 2);
    assert(cfg.http3.handshake_timeout_rtt_multiplier == 600);
    assert(cfg.http3.max_initial_handshake_packets == 2500);
    assert(cfg.http3.max_concurrent_handshakes == 128);
    assert(cfg.http3.retry_token_lifetime_ms == 30000);

    var bad = standalone::Config {
    };
    let res_bad = standalone::parse_config("/site/silly.conf",
        "listen: 8080\nhttp3-max-streams: 0\nhosts:\n  a:\n    paths:\n      /:\n        file.dir: ./p\n",
        bad);
    assert(!res_bad.ok);

    let invalid_cases = [
        "http3-amp-limit: 4",
        "http3-amp-limit: 0",
        "http3-retry: MAYBE",
        "http3-retry: INVALID",
        "http3-handshake-timeout-rtt-multiplier: 0",
        "http3-max-initial-handshake-packets: 0",
        "http3-max-concurrent-handshakes: 0",
        "http3-retry-token-lifetime: 500",
        "http3-retry-token-lifetime: 999",
    ];
    for case_line in invalid_cases {
        var bad_case = standalone::Config {
        };
        let bad_yaml = str("listen: 8080\n", case_line,
            "\nhosts:\n  a:\n    paths:\n      /:\n        file.dir: ./p\n");
        let res_case = standalone::parse_config("/site/silly.conf", bad_yaml, bad_case);
        assert(!res_case.ok);
    }
}

fn check_rank43_directives() {
    var min_cfg = standalone::Config {
    };
    let min_yaml = str(
        "listen: 8080\n",
        "http3-input-window-size: 16384\n",
        "http3-max-concurrent-streaming-requests-per-connection: 1\n",
        "max-quic-connections: 1\n",
        "num-quic-threads: 1\n",
        "http3-max-streams: 1000\n",
        "hosts:\n  a:\n    paths:\n      /:\n        file.dir: ./p\n"
    );
    assert(standalone::parse_config("/site/silly.conf", min_yaml, min_cfg).ok);
    assert(min_cfg.http3.input_window_size == 16384);
    assert(min_cfg.http3.max_concurrent_streaming_requests == 1);
    assert(min_cfg.http3.max_quic_connections == 1);
    assert(min_cfg.http3.num_quic_threads == 1);
    assert(min_cfg.http3.max_streams == 100);

    var max_cfg = standalone::Config {
    };
    let max_yaml = str(
        "listen: 8080\n",
        "http3-input-window-size: 16777216\n",
        "http3-max-concurrent-streaming-requests-per-connection: 100\n",
        "max-quic-connections: 128\n",
        "num-quic-threads: 16\n",
        "hosts:\n  a:\n    paths:\n      /:\n        file.dir: ./p\n"
    );
    assert(standalone::parse_config("/site/silly.conf", max_yaml, max_cfg).ok);
    assert(max_cfg.http3.input_window_size == 16777216);
    assert(max_cfg.http3.max_concurrent_streaming_requests == 100);
    assert(max_cfg.http3.max_quic_connections == 128);
    assert(max_cfg.http3.num_quic_threads == 16);

    let bad_rank43 = [
        "http3-input-window-size: 16383",
        "http3-input-window-size: 16777217",
        "http3-max-concurrent-streaming-requests-per-connection: 0",
        "http3-max-concurrent-streaming-requests-per-connection: 101",
        "max-quic-connections: 0",
        "max-quic-connections: 129",
        "num-quic-threads: 0",
        "num-quic-threads: 17",
    ];
    for case_line in bad_rank43 {
        var bad_cfg = standalone::Config {
        };
        let bad_yaml = str("listen: 8080\n", case_line,
            "\nhosts:\n  a:\n    paths:\n      /:\n        file.dir: ./p\n");
        let res = standalone::parse_config("/site/silly.conf", bad_yaml, bad_cfg);
        assert(!res.ok);
        assert(res.line == 2);
        assert(res.column > 0);
    }
}

fn check_rank44_directives() {
    var min_cfg = standalone::Config {
    };
    let min_yaml = str(
        "listen: 8080\n",
        "http3-qpack-encoder-table-capacity: 0\n",
        "http3-qpack-decoder-table-capacity: 0\n",
        "http3-qpack-blocked-streams: 0\n",
        "hosts:\n  a:\n    paths:\n      /:\n        file.dir: ./p\n"
    );
    assert(standalone::parse_config("/site/silly.conf", min_yaml, min_cfg).ok);
    assert(min_cfg.http3.qpack_encoder_table_capacity == 0);
    assert(min_cfg.http3.qpack_decoder_table_capacity == 0);
    assert(min_cfg.http3.qpack_blocked_streams == 0);

    var max_cfg = standalone::Config {
    };
    let max_yaml = str(
        "listen: 8080\n",
        "http3-qpack-encoder-table-capacity: 65536\n",
        "http3-qpack-decoder-table-capacity: 65536\n",
        "http3-qpack-blocked-streams: 100\n",
        "hosts:\n  a:\n    paths:\n      /:\n        file.dir: ./p\n"
    );
    assert(standalone::parse_config("/site/silly.conf", max_yaml, max_cfg).ok);
    assert(max_cfg.http3.qpack_encoder_table_capacity == 65536);
    assert(max_cfg.http3.qpack_decoder_table_capacity == 65536);
    assert(max_cfg.http3.qpack_blocked_streams == 100);

    let bad_rank44 = [
        "http3-qpack-encoder-table-capacity: -1",
        "http3-qpack-encoder-table-capacity: 65537",
        "http3-qpack-encoder-table-capacity: nope",
        "http3-qpack-decoder-table-capacity: -1",
        "http3-qpack-decoder-table-capacity: 65537",
        "http3-qpack-decoder-table-capacity: nope",
        "http3-qpack-blocked-streams: -1",
        "http3-qpack-blocked-streams: 101",
        "http3-qpack-blocked-streams: nope",
    ];
    for case_line in bad_rank44 {
        var bad_cfg = standalone::Config {
        };
        let bad_yaml = str("listen: 8080\n", case_line,
            "\nhosts:\n  a:\n    paths:\n      /:\n        file.dir: ./p\n");
        let res = standalone::parse_config("/site/silly.conf", bad_yaml, bad_cfg);
        assert(!res.ok);
        assert(res.line == 2);
        assert(res.column > 0);
    }
}

fn::main() {
    check_paired_tcp_quic();
    check_quic_only();
    check_quic_errors();
    check_http3_directives();
    check_rank43_directives();
    check_rank44_directives();
}
