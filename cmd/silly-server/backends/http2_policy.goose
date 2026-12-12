namespace standalone;

import client from "../../../packages/client";

import client.http2_policy;
import configuration.members;
import configuration.types;
import yaml.reader;

fn read_http2_max_streams_key(doc: YamlDocument&, id: i64, settings: Settings&,
    result: ConfigResult&) -> bool {
        let hyphen = member(doc, id, "proxy.http2.max-concurrent-streams");
        let under = member(doc, id, "proxy.http2.max-concurrent_streams");
        if hyphen >= 0 && under >= 0 {
            return compile_error(result, doc, under,
                "proxy.http2.max-concurrent-streams and proxy.http2.max-concurrent_streams cannot both be set");
        }
        let node = if hyphen >= 0 {
            hyphen
        } else {
            under
        };
        if node < 0 {
            return true;
        }
        let value = read_bounded_decimal(doc, node,
            silly_client::MAX_UPSTREAM_HTTP2_CONCURRENT_STREAMS);
        if value < 1 {
            return compile_error(result, doc, node,
                "proxy.http2.max-concurrent-streams requires an integer from 1 through 2147483647");
        }
        settings.http2_max_concurrent_streams = value;
        return true;
    }

fn read_upstream_http2_policy(doc: YamlDocument&, id: i64, settings: Settings&,
    result: ConfigResult&) -> bool {
        let ratio_node = member(doc, id, "proxy.http2.ratio");
        if ratio_node >= 0 {
            let ratio = read_bounded_decimal(doc, ratio_node, 100);
            if ratio < 0 {
                return compile_error(result, doc, ratio_node,
                    "proxy.http2.ratio requires an integer from 0 through 100");
            }
            settings.http2_ratio = ratio;
        }
        if !read_on_off_flag(doc, id, "proxy.http2.force-cleartext",
            "proxy.http2.force-cleartext requires ON or OFF", result,
            settings.http2_force_cleartext) {
                return false;
            }
        return read_http2_max_streams_key(doc, id, settings, result);
    }
