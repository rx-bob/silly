namespace standalone;

import silly from "../../..";

import config;
import configuration.members;
import configuration.types;
import yaml.reader;

struct Http3FlagSpec {
    name: const u8[:],
    msg: const u8[:],
}

fn read_http3_flag(
    doc: YamlDocument&,
    spec: Http3FlagSpec,
    out: bool&,
    explicit: bool&,
    mark: ConfigMark&,
    result: ConfigResult&,
) -> bool {
    let node = member(doc, doc.root, spec.name);
    if node < 0 {
        return true;
    }
    mark = config_mark(doc, node);
    if !is_string(doc, node) {
        return compile_error(result, doc, node, spec.msg);
    }
    let value = yaml_text(doc, node);
    if silly::header_name_equal(value, "ON") {
        out = true;
        explicit = true;
        return true;
    }
    if silly::header_name_equal(value, "OFF") {
        out = false;
        explicit = true;
        return true;
    }
    return compile_error(result, doc, node, spec.msg);
}

struct Http3BoundedSpec {
    name: const u8[:],
    min_val: i64,
    max_val: i64,
    msg: const u8[:],
}

fn read_http3_bounded(doc: YamlDocument&, spec: Http3BoundedSpec, out: i64&, mark: ConfigMark&,
    result: ConfigResult&) -> bool {
        let node = member(doc, doc.root, spec.name);
        if node < 0 {
            return true;
        }
        mark = config_mark(doc, node);
        let value = read_bounded_decimal(doc, node, spec.max_val);
        if value < spec.min_val {
            return compile_error(result, doc, node, spec.msg);
        }
        out = value;
        return true;
    }

fn read_http3_qpack_settings(doc: YamlDocument&, http3: Http3Settings&, result: ConfigResult&) -> bool {
    let enc_cap_spec = Http3BoundedSpec {
        name: "http3-qpack-encoder-table-capacity",
        min_val: 0,
        max_val: 65536,
        msg: "http3-qpack-encoder-table-capacity requires an integer from 0 through 65536",
    };
    if !read_http3_bounded(doc, enc_cap_spec, http3.qpack_encoder_table_capacity,
        http3.qpack_encoder_table_capacity_mark, result) {
            return false;
        }
    let dec_cap_spec = Http3BoundedSpec {
        name: "http3-qpack-decoder-table-capacity",
        min_val: 0,
        max_val: 65536,
        msg: "http3-qpack-decoder-table-capacity requires an integer from 0 through 65536",
    };
    if !read_http3_bounded(doc, dec_cap_spec, http3.qpack_decoder_table_capacity,
        http3.qpack_decoder_table_capacity_mark, result) {
            return false;
        }
    let blocked_spec = Http3BoundedSpec {
        name: "http3-qpack-blocked-streams",
        min_val: 0,
        max_val: 100,
        msg: "http3-qpack-blocked-streams requires an integer from 0 through 100",
    };
    return read_http3_bounded(doc, blocked_spec, http3.qpack_blocked_streams,
        http3.qpack_blocked_streams_mark, result);
}

fn read_http3_settings(doc: YamlDocument&, http3: Http3Settings&, result: ConfigResult&) -> bool {
    let alt_svc_spec = Http3FlagSpec {
        name: "http3-alt-svc",
        msg: "http3-alt-svc requires ON or OFF",
    };
    if !read_http3_flag(doc, alt_svc_spec, http3.alt_svc, http3.alt_svc_explicit,
        http3.alt_svc_mark, result) {
            return false;
        }
    let max_field_spec = Http3BoundedSpec {
        name: "http3-max-field-section-size",
        min_val: 1,
        max_val: 16777216,
        msg: "http3-max-field-section-size requires an integer from 1 through 16777216",
    };
    if !read_http3_bounded(doc, max_field_spec, http3.max_field_section_size,
        http3.max_field_section_size_mark, result) {
            return false;
        }
    let max_streams_spec = Http3BoundedSpec {
        name: "http3-max-streams",
        min_val: 1,
        max_val: 100000,
        msg: "http3-max-streams requires an integer from 1 through 100000",
    };
    if !read_http3_bounded(doc, max_streams_spec, http3.max_streams, http3.max_streams_mark, result) {
        return false;
    }
    if http3.max_streams > http3::H3_MAX_STREAMS {
        http3.max_streams = http3::H3_MAX_STREAMS;
    }
    let idle_spec = Http3BoundedSpec {
        name: "http3-idle-timeout",
        min_val: 1,
        max_val: 3600000,
        msg: "http3-idle-timeout requires an integer from 1 through 3600000",
    };
    if !read_http3_bounded(doc, idle_spec, http3.idle_timeout_ms, http3.idle_timeout_mark, result) {
        return false;
    }
    let shutdown_spec = Http3BoundedSpec {
        name: "http3-graceful-shutdown-timeout",
        min_val: 0,
        max_val: 300000,
        msg: "http3-graceful-shutdown-timeout requires an integer from 0 through 300000",
    };
    if !read_http3_bounded(doc, shutdown_spec, http3.graceful_shutdown_timeout_ms,
        http3.graceful_shutdown_timeout_mark, result) {
            return false;
        }
    if !read_http3_flow_control_settings(doc, http3, result) {
        return false;
    }
    if !read_http3_qpack_settings(doc, http3, result) {
        return false;
    }
    if !read_http3_handshake_settings(doc, http3, result) {
        return false;
    }
    return read_http3_resumption_migration_settings(doc, http3, result);
}

fn read_http3_flow_control_settings(doc: YamlDocument&, http3: Http3Settings&,
    result: ConfigResult&) -> bool {
        let input_win_spec = Http3BoundedSpec {
            name: "http3-input-window-size",
            min_val: 16384,
            max_val: 16777216,
            msg: "http3-input-window-size requires an integer from 16384 through 16777216",
        };
        if !read_http3_bounded(doc, input_win_spec, http3.input_window_size,
            http3.input_window_size_mark, result) {
                return false;
            }
        let max_stream_req_spec = Http3BoundedSpec {
            name: "http3-max-concurrent-streaming-requests-per-connection",
            min_val: 1,
            max_val: 100,
            msg: "http3-max-concurrent-streaming-requests-per-connection requires an integer from 1 through 100",
        };
        if !read_http3_bounded(doc, max_stream_req_spec, http3.max_concurrent_streaming_requests,
            http3.max_concurrent_streaming_requests_mark, result) {
                return false;
            }
        let max_quic_conns_spec = Http3BoundedSpec {
            name: "max-quic-connections",
            min_val: 1,
            max_val: 128,
            msg: "max-quic-connections requires an integer from 1 through 128",
        };
        if !read_http3_bounded(doc, max_quic_conns_spec, http3.max_quic_connections,
            http3.max_quic_connections_mark, result) {
                return false;
            }
        let num_threads_spec = Http3BoundedSpec {
            name: "num-quic-threads",
            min_val: 1,
            max_val: 16,
            msg: "num-quic-threads requires an integer from 1 through 16",
        };
        return read_http3_bounded(doc, num_threads_spec, http3.num_quic_threads,
            http3.num_quic_threads_mark, result);
    }

fn read_http3_handshake_settings(doc: YamlDocument&, http3: Http3Settings&,
    result: ConfigResult&) -> bool {
        var retry_explicit = false;
        let retry_spec = Http3FlagSpec {
            name: "http3-retry",
            msg: "http3-retry requires ON or OFF",
        };
        if !read_http3_flag(doc, retry_spec, http3.retry, retry_explicit, http3.retry_mark, result) {
            return false;
        }
        let amp_limit_spec = Http3BoundedSpec {
            name: "http3-amp-limit",
            min_val: 1,
            max_val: 3,
            msg: "http3-amp-limit requires an integer from 1 through 3",
        };
        if !read_http3_bounded(doc, amp_limit_spec, http3.amp_limit, http3.amp_limit_mark, result) {
            return false;
        }
        let rtt_mult_spec = Http3BoundedSpec {
            name: "http3-handshake-timeout-rtt-multiplier",
            min_val: 1,
            max_val: 10000,
            msg: "http3-handshake-timeout-rtt-multiplier requires an integer from 1 through 10000",
        };
        if !read_http3_bounded(doc, rtt_mult_spec, http3.handshake_timeout_rtt_multiplier,
            http3.handshake_timeout_rtt_multiplier_mark, result) {
                return false;
            }
        let max_initial_spec = Http3BoundedSpec {
            name: "http3-max-initial-handshake-packets",
            min_val: 1,
            max_val: 100000,
            msg: "http3-max-initial-handshake-packets requires an integer from 1 through 100000",
        };
        if !read_http3_bounded(doc, max_initial_spec, http3.max_initial_handshake_packets,
            http3.max_initial_handshake_packets_mark, result) {
                return false;
            }
        let max_concurrent_spec = Http3BoundedSpec {
            name: "http3-max-concurrent-handshakes",
            min_val: 1,
            max_val: 10000,
            msg: "http3-max-concurrent-handshakes requires an integer from 1 through 10000",
        };
        if !read_http3_bounded(doc, max_concurrent_spec, http3.max_concurrent_handshakes,
            http3.max_concurrent_handshakes_mark, result) {
                return false;
            }
        let retry_lifetime_spec = Http3BoundedSpec {
            name: "http3-retry-token-lifetime",
            min_val: 1000,
            max_val: 600000,
            msg: "http3-retry-token-lifetime requires an integer from 1000 through 600000",
        };
        return read_http3_bounded(doc, retry_lifetime_spec, http3.retry_token_lifetime_ms,
            http3.retry_token_lifetime_mark, result);
    }

fn read_http3_resumption_migration_settings(doc: YamlDocument&, http3: Http3Settings&,
    result: ConfigResult&) -> bool {
        let unused_explicit: bool = false;
        let early_data_spec = Http3FlagSpec {
            name: "http3-allow-early-data",
            msg: "http3-allow-early-data requires ON or OFF",
        };
        if !read_http3_flag(doc, early_data_spec, http3.allow_early_data, unused_explicit,
            http3.allow_early_data_mark, result) {
                return false;
            }
        let migration_spec = Http3FlagSpec {
            name: "http3-active-migration",
            msg: "http3-active-migration requires ON or OFF",
        };
        if !read_http3_flag(doc, migration_spec, http3.active_migration, unused_explicit,
            http3.active_migration_mark, result) {
                return false;
            }
        let key_update_spec = Http3BoundedSpec {
            name: "http3-key-update-packets",
            min_val: 0,
            max_val: 100000000,
            msg: "http3-key-update-packets requires an integer from 0 through 100000000",
        };
        return read_http3_bounded(doc, key_update_spec, http3.key_update_packets,
            http3.key_update_packets_mark, result);
    }

fn h3_capture_docroot(dst: u8[..256]&, src: const u8[:]) {
    if dst.len != 0 {
        return;
    }
    let dlen = min(src.len, 256);
    for di in dlen {
        dst.push(src[di]);
    }
}
