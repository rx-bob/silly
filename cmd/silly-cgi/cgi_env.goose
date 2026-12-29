namespace standalone;

import quill from "../../vendors/quill";
import silly from "../..";

import os;
import std;

const CGI_ENV_PACKED_MAX: i64 = 32768;
const CGI_ENV_MAX_ENTRIES: i64 = 256;
const CGI_SCRIPT_PATH_MAX: i64 = 512;

struct CgiEnv {
    env_packed: u8[..CGI_ENV_PACKED_MAX] = [],
    entry_count: i64 = 0,
    script_filename: u8[..CGI_SCRIPT_PATH_MAX] = [],
    cwd: u8[..CGI_SCRIPT_PATH_MAX] = [],
    has_gateway_iface: bool = false,
    has_path: bool = false,
    overflow: bool = false,
}

fn cgi_env_ascii_lower(b: u8) -> u8 {
    if b >= 65 && b <= 90 {
        return b + 32;
    }
    return b;
}

fn cgi_env_eq_ci(a: const u8[:], b: const u8[:]) -> bool {
    if a.len != b.len {
        return false;
    }
    var i: i64 = 0;
    while i < a.len {
        if cgi_env_ascii_lower(a[i]) != cgi_env_ascii_lower(b[i]) {
            return false;
        }
        i += 1;
    }
    return true;
}

fn cgi_env_valid_key(key: const u8[:]) -> bool {
    if key.len == 0 {
        return false;
    }
    for b in key {
        if b == 0 || b == 61 {
            return false;
        }
    }
    return true;
}

fn cgi_env_valid_val(val: const u8[:]) -> bool {
    for b in val {
        if b == 0 {
            return false;
        }
    }
    return true;
}

fn cgi_env_append_kv(env: CgiEnv&, key: const u8[:], val: const u8[:]) -> bool {
    if env.entry_count >= CGI_ENV_MAX_ENTRIES {
        env.overflow = true;
        return false;
    }
    let needed = key.len + 1 + val.len + 1;
    if env.env_packed.len + needed > CGI_ENV_PACKED_MAX {
        env.overflow = true;
        return false;
    }
    for b in key {
        env.env_packed.push(b);
    }
    env.env_packed.push(61);
    for b in val {
        env.env_packed.push(b);
    }
    env.env_packed.push(0);
    env.entry_count += 1;
    return true;
}

fn cgi_env_derive_cwd(script: const u8[:], cwd_out: u8[..CGI_SCRIPT_PATH_MAX]&) {
    cwd_out.clear();
    var last_slash: i64 = -1;
    var i: i64 = 0;
    while i < script.len {
        if script[i] == 47 {
            last_slash = i;
        }
        i += 1;
    }
    if last_slash < 0 {
        cwd_out.push(46);
        return;
    }
    if last_slash == 0 {
        cwd_out.push(47);
        return;
    }
    var j: i64 = 0;
    while j < last_slash {
        cwd_out.push(script[j]);
        j += 1;
    }
}

fn cgi_env_build(params: const u8[:], pass_authz: bool) -> CgiEnv {
    var out = CgiEnv {
    };
    var pos: i64 = 0;
    var nvp = silly::FcgiNvp {
    };
    while pos < params.len {
        let st = silly::fcgi_decode_nvp(params, pos, nvp);
        if st == silly::FcgiNvpStatus.Eof {
            break;
        }
        if st == silly::FcgiNvpStatus.Invalid {
            out.overflow = true;
            break;
        }
        let key = params[nvp.name_start..nvp.name_start + nvp.name_len];
        let val = params[nvp.val_start..nvp.val_start + nvp.val_len];
        if !cgi_env_valid_key(key) || !cgi_env_valid_val(val) {
            continue;
        }
        if !pass_authz && cgi_env_eq_ci(key, "HTTP_AUTHORIZATION") {
            continue;
        }
        if key == "SCRIPT_FILENAME" && val.len <= CGI_SCRIPT_PATH_MAX {
            out.script_filename.clear();
            for b in val {
                out.script_filename.push(b);
            }
            cgi_env_derive_cwd(val, out.cwd);
        } else if key == "GATEWAY_INTERFACE" {
            out.has_gateway_iface = true;
        } else if key == "PATH" {
            out.has_path = true;
        }
        let _ = cgi_env_append_kv(out, key, val);
    }
    if !out.has_gateway_iface {
        let _ = cgi_env_append_kv(out, "GATEWAY_INTERFACE", "CGI/1.1");
    }
    if !out.has_path {
        var parent_path: u8[>..] = [];
        if env("PATH", parent_path) && parent_path.len > 0 && cgi_env_valid_val(parent_path[..]) {
            let _ = cgi_env_append_kv(out, "PATH", parent_path[..]);
        } else {
            let _ = cgi_env_append_kv(out, "PATH", "/opt/homebrew/bin:/usr/local/bin:/usr/bin:/bin");
        }
    }
    if out.cwd.len == 0 {
        out.cwd.push(46);
    }
    return out;
}
