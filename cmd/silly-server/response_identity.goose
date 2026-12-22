namespace standalone;

import silly from "../..";

import std;

import config;
import release_identity;

fn prepared_response_identity(config: Config&) -> silly::ResponseIdentityOptions {
    var identity = silly::ResponseIdentityOptions {
        mode: config.response_name_mode,
        emit_missing_proxy_date: config.emit_missing_proxy_date,
        ..
    };
    identity.name.clear();
    if config.response_name_explicit {
        identity.name.append(config.response_name);
    } else {
        identity.name.append(str("silly/", RELEASE_VERSION));
    }
    return identity;
}

fn clear_response_identity_config(config: Config&) {
    config.response_name.clear();
    config.response_name_explicit = false;
    config.response_name_mark = ConfigMark {
    };
    config.response_name_mode = silly::ServerNameMode.On;
    config.response_name_mode_mark = ConfigMark {
    };
    config.emit_missing_proxy_date = true;
    config.emit_missing_proxy_date_mark = ConfigMark {
    };
    config.emit_via_header = true;
    config.emit_x_forwarded_headers = true;
    config.preserve_x_forwarded_proto = false;
    config.duration_stats = false;
    config.status_actions = 0;
}
