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
