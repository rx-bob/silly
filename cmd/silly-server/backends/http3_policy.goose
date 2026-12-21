namespace standalone;

import client from "../../../packages/client";

import client.http3_policy;
import configuration.members;
import configuration.types;
import yaml.reader;

fn read_upstream_http3_policy(doc: YamlDocument&, id: i64, settings: Settings&,
    result: ConfigResult&) -> bool {
        let ratio_node = member(doc, id, "proxy.http3.ratio");
        if ratio_node >= 0 {
            let ratio = read_bounded_decimal(doc, ratio_node, 100);
            if ratio < 0 {
                return compile_error(result, doc, ratio_node,
                    "proxy.http3.ratio requires an integer from 0 through 100");
            }
            settings.http3_ratio = ratio;
        }
        if !read_on_off_flag(doc, id, "proxy.http3.ecn",
            "proxy.http3.ecn requires ON or OFF", result, settings.http3_ecn) {
                return false;
            }
        let max_streams_node = member(doc, id, "proxy.http3.max-concurrent-streams");
        if max_streams_node >= 0 {
            let value = read_bounded_decimal(doc, max_streams_node,
                silly_client::MAX_UPSTREAM_HTTP3_CONCURRENT_STREAMS);
            if value < 1 {
                return compile_error(result, doc, max_streams_node,
                    "proxy.http3.max-concurrent-streams requires an integer from 1 through 2147483647");
            }
            settings.http3_max_concurrent_streams = value;
        }
        return true;
    }
