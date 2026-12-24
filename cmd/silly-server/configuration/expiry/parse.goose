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

fn apply_path_expiry(
    doc: YamlDocument&,
    id: i64,
    settings: Settings&,
    path: PathConfig&,
    result: ConfigResult&,
) -> bool {
    var state = ExpiryScopeState {
    };
    if !read_expiry_directive(doc, id, state, result) {
        return false;
    }
    if state.declared {
        settings.expiry = state.policy;
        path.expiry = state.policy;
        path.expiry_declared = true;
        path.expiry_mark = state.mark;
    }
    return true;
}

fn apply_host_expiry(
    doc: YamlDocument&,
    id: i64,
    settings: Settings&,
    state: ExpiryScopeState&,
    result: ConfigResult&,
) -> bool {
    if !read_expiry_directive(doc, id, state, result) {
        return false;
    }
    if state.declared {
        settings.expiry = state.policy;
    }
    return true;
}

fn apply_global_expiry(
    doc: YamlDocument&,
    global: Settings&,
    config: Config&,
    result: ConfigResult&,
) -> bool {
    var state = ExpiryScopeState {
    };
    if !read_expiry_directive(doc, doc.root, state, result) {
        return false;
    }
    if state.declared {
        global.expiry = state.policy;
        config.expiry = state.policy;
        config.expiry_declared = true;
        config.expiry_mark = state.mark;
    }
    return true;
}

fn clear_expiry_config(config: Config&) {
    config.expiry = silly::ExpiryPolicy {
    };
    config.expiry_declared = false;
    config.expiry_mark = ConfigMark {
    };
}
