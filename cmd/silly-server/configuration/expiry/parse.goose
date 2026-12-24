namespace standalone;

import silly from "../../../..";

import config;
import configuration.members;
import configuration.types;
import yaml.nodes;
import yaml.reader;

struct ExpiryScopeState {
    policy: silly::ExpiryPolicy = silly::ExpiryPolicy {
    },
    declared: bool = false,
    mark: ConfigMark = ConfigMark {
    },
}

fn read_expiry_directive(
    doc: YamlDocument&,
    id: i64,
    state: ExpiryScopeState&,
    result: ConfigResult&,
) -> bool {
    let node = member(doc, id, "expires");
    if node < 0 {
        return true;
    }
    if !is_string(doc, node) {
        return compile_error(result, doc, node, "expires requires a duration string or OFF");
    }
    let policy, ok = silly::parse_expiry_spec(yaml_text(doc, node));
    if !ok {
        return compile_error(result, doc, node, "expires requires OFF or '<number> <unit>'");
    }
    state.policy = policy;
    state.declared = true;
    state.mark = config_mark(doc, node);
    return true;
}
