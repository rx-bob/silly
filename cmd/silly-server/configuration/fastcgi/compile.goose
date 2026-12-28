namespace standalone;

import config;
import configuration.fastcgi.parse;
import configuration.members;
import configuration.types;
import yaml.reader;

fn register_fastcgi_endpoint(config: Config&, endpoint: FastCgiEndpointConfig) -> i64 {
    let idx = config.fastcgi_endpoints.len;
    config.fastcgi_endpoints.push(endpoint);
    return idx;
}

fn compile_fastcgi_action(doc: YamlDocument&, id: i64, fcgi_node: i64, settings: Settings&,
    config: Config&, result: ConfigResult&) -> bool {
        if member(doc, id, "file.dir") >= 0 || member(doc, id, "proxy.reverse.url") >= 0
            || member(doc, id, "redirect") >= 0 || member(doc, id, "status") >= 0
            || member(doc, id, "prometheus") >= 0 {
                return compile_error(result, doc, fcgi_node,
                    "fastcgi.connect cannot be combined with another handler in the same action");
        }
        if config.actions.len >= CONFIG_ACTIONS_MAX {
            return compile_error(result, doc, fcgi_node, "action limit exceeded");
        }
        var endpoint = FastCgiEndpointConfig {
        };
        if !parse_fastcgi_connect(doc, fcgi_node, settings.fastcgi_timeout_io_ms,
            settings.fastcgi_timeout_keepalive_ms, endpoint, result) {
                return false;
            }
        let endpoint_id = register_fastcgi_endpoint(config, endpoint);
        config.actions.push(ActionConfig {
            mark: config_mark(doc, fcgi_node),
            kind: ActionKind.FastCgi,
            fastcgi_endpoint: endpoint_id,
        });
        config.proxy_actions += 1;
        return true;
    }
