namespace silly_client;

import silly from "../..";

import std;

import.errors;
import.native;
import.proxy_target;
import.types;

enum BackendBalancer {
    RoundRobin,
    LeastConn,
}

struct Backend {
    url: const u8[:],
    weight: i64 = 1,
}

struct BackendPool {
    epoch: i64 = 0,
    id: i64 = 0,
}

struct BackendPoolResult {
    ok: bool,
    pool: BackendPool = BackendPool {
    },
    error: ClientError = ClientError.None,
}

fn valid_backend_name(name: u8[:]) -> bool {
    return name.len > 0 && name.len <= 64 && proxy_target_safe(name);
}

fn valid_backend_url(url: u8[:]) -> bool {
    if url.len > 4096 || !proxy_target_safe(url) || find(url, "?") >= 0
        || !backend_escapes_valid(url) {
        return false;
    }
    let parsed = parse_unix_backend_url(url);
    if !parsed.ok {
        return false;
    }
    if parsed.unix {
        return silly_client_validate_backend(url) == 1;
    }
    let scheme: i64 = if parsed.https {
        8
    } else {
        7
    };
    let tail = url[scheme..];
    let slash = find(tail, "/");
    let authority = tail[..if slash < 0 {
            tail.len
        } else {
            slash
        }];
    if authority.len == 0 || find(authority, "@") >= 0 {
        return false;
    }
    var port_start: i64 = -1;
    if authority[0] == '[' {
        let close = find(authority, "]");
        if close < 2 {
            return false;
        }
        if close + 1 < authority.len {
            if authority[close + 1] != ':' {
                return false;
            }
            port_start = close + 2;
        }
    } else {
        let colon = find(authority, ":");
        if colon == 0 {
            return false;
        }
        if colon > 0 {
            port_start = colon + 1;
        }
    }
    if port_start >= 0 {
        if port_start >= authority.len {
            return false;
        }
        var port: i64 = 0;
        for byte in authority[port_start..] {
            if byte < '0' || byte > '9' {
                return false;
            }
            port = port * 10 + byte - '0';
            if port > 65535 {
                return false;
            }
        }
        if port == 0 {
            return false;
        }
    }
    return silly_client_validate_backend(url) == 1;
}

fn backend_escapes_valid(url: u8[:]) -> bool {
    for index in url.len {
        if url[index] == '%' && (url.len - index < 3
            || silly::path_hex(url[index + 1]) < 0 || silly::path_hex(url[index + 2]) < 0) {
            return false;
        }
    }
    return true;
}

fn register_backend_pool(client: Client, name: const u8[:], members: const Backend[:],
    balancer: BackendBalancer = BackendBalancer.RoundRobin) -> BackendPoolResult {
    if !valid_backend_name(name) || members.len == 0 || members.len > 64 {
        return BackendPoolResult {
            ok: false,
            error: ClientError.Invalid,
            ..
        };
    }
    var bytes: u8[>..] = [];
    var fields: i64[>..] = [if balancer == BackendBalancer.RoundRobin {
            0
        } else {
            1
        }];
    for member in members {
        if member.weight < 1 || member.weight > 256 || !valid_backend_url(member.url) {
            return BackendPoolResult {
                ok: false,
                error: ClientError.Invalid,
                ..
            };
        }
        if member.url.len > 262144 - name.len - bytes.len {
            return BackendPoolResult {
                ok: false,
                error: ClientError.Limit,
                ..
            };
        }
        fields.push(member.url.len);
        fields.push(member.weight);
        bytes.append(member.url);
    }
    let id = silly_client_register_pool(client.epoch, name, bytes, fields);
    return BackendPoolResult {
        ok: id > 0,
        pool: BackendPool {
            epoch: client.epoch,
            id: if id > 0 {
                id
            } else {
                0
            }
        },
        error: if id > 0 {
            ClientError.None
        } else {
            client_error(-id)
        },
    };
}
