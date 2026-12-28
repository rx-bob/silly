namespace fastcgi_params_test;

import quill from "../../vendors/quill";
import silly from "../..";

import std;

fn test_has_param(
    buf: const u8[:],
    target_name: const u8[:],
    expected_val: const u8[:]
) -> i64 {
    var count: i64 = 0;
    var i: i64 = 0;
    while i < buf.len {
        var nlen: i64 = 0;
        if (buf[i] & 0x80) == 0 {
            nlen = buf[i];
            i += 1;
        } else {
            nlen = (((buf[i] & 0x7f) as i64) << 24)
                | ((buf[i + 1] as i64) << 16)
                | ((buf[i + 2] as i64) << 8)
                | buf[i + 3];
            i += 4;
        }
        var vlen: i64 = 0;
        if (buf[i] & 0x80) == 0 {
            vlen = buf[i];
            i += 1;
        } else {
            vlen = (((buf[i] & 0x7f) as i64) << 24)
                | ((buf[i + 1] as i64) << 16)
                | ((buf[i + 2] as i64) << 8)
                | buf[i + 3];
            i += 4;
        }
        let name = buf[i..i + nlen];
        i += nlen;
        let val = buf[i..i + vlen];
        i += vlen;
        if name.len == target_name.len {
            var eq = true;
            for k in 0..name.len {
                if name[k] != target_name[k] {
                    eq = false;
                    break;
                }
            }
            if eq {
                count += 1;
                assert(val == expected_val);
            }
        }
    }
    return count;
}

fn verify_standard_params_slice(slice: const u8[:]) {
    assert(test_has_param(slice, "REQUEST_METHOD", "POST") == 1);
    assert(test_has_param(slice, "QUERY_STRING", "x=1&y=2") == 1);
    assert(test_has_param(slice, "CONTENT_LENGTH", "5") == 1);
    assert(test_has_param(slice, "CONTENT_TYPE", "application/json") == 1);
    assert(test_has_param(slice, "HTTP_CONTENT_TYPE", "") == 0);
    assert(test_has_param(slice, "HTTP_CONTENT_LENGTH", "") == 0);
    assert(test_has_param(slice, "SERVER_PROTOCOL", "HTTP/2.0") == 1);
    assert(test_has_param(slice, "HTTPS", "on") == 1);
    assert(test_has_param(slice, "HTTP_COOKIE", "a=1; b=2") == 1);
    assert(test_has_param(slice, "HTTP_X_CUSTOM", "one, two") == 1);
    assert(test_has_param(slice, "SERVER_SOFTWARE", "custom-fw") == 1);
    assert(test_has_param(slice, "APP_ENV", "prod") == 1);
}

fn make_test_endpoints() -> silly::ForwardingEndpoints {
    var client_text: u8[..46] = [];
    for b in "192.0.2.10" {
        client_text.push(b);
    }
    var dst_text: u8[..46] = [];
    for b in "127.0.0.1" {
        dst_text.push(b);
    }
    return silly::ForwardingEndpoints {
        client_addr: silly::PeerAddress {
            family: silly::PeerFamily.Ipv4,
            origin: silly::PeerOrigin.OsPeer,
            port: 54321,
            text: client_text,
        },
        dst_addr: silly::PeerAddress {
            family: silly::PeerFamily.Ipv4,
            origin: silly::PeerOrigin.OsPeer,
            port: 8443,
            text: dst_text,
        },
    };
}

fn run_params_test_with_hdrs(hdrs: const silly::HeaderView[:]) {
    let req = silly::Request {
        http_version: silly::HttpVersion.Http2,
        tls: true,
        host: "example.com:8443",
        method: "POST",
        target: "/app/index.php/extra?x=1&y=2",
        headers: hdrs,
        body_state: silly::RequestBody.Buffered {
            bytes: "hello",
        },
    };
    let endpoints = make_test_endpoints();
    let cfg = silly::FcgiParamsConfig {
        script_name: "/app/index.php",
        path_info: "/extra",
        script_filename: "/var/www/app/index.php",
        document_root: "/var/www",
        server_software: "silly/1.0",
    };

    var env_bytes: u8[..128] = [];
    for b in "SERVER_SOFTWAREcustom-fwAPP_ENVprod" {
        env_bytes.push(b);
    }
    let env_cmds: silly::HeaderRewriteCommand[2] = [
        silly::HeaderRewriteCommand {
            operation: silly::HeaderRewrite.EnvSet,
            name_start: 0,
            name_bytes: 15,
            value_start: 15,
            value_bytes: 9,
        },
        silly::HeaderRewriteCommand {
            operation: silly::HeaderRewrite.EnvSet,
            name_start: 24,
            name_bytes: 7,
            value_start: 31,
            value_bytes: 4,
        },
    ];
    let env = silly::RequestEnvView {
        commands: env_cmds,
        bytes: env_bytes[0..env_bytes.len],
    };

    var out: u8[..silly::FCGI_PARAMS_BUF_MAX] = [];
    let err = silly::fcgi_build_params(out, req, endpoints, cfg, env);
    assert(err == silly::FcgiError.None);
    verify_standard_params_slice(out[0..out.len]);
}

fn test_standard_params_and_headers() {
    let hdrs: silly::HeaderView[5] = [
        silly::HeaderView {
            name: "Content-Type",
            value: "application/json",
        },
        silly::HeaderView {
            name: "Cookie",
            value: "a=1",
        },
        silly::HeaderView {
            name: "Cookie",
            value: "b=2",
        },
        silly::HeaderView {
            name: "X-Custom",
            value: "one",
        },
        silly::HeaderView {
            name: "X-Custom",
            value: "two",
        },
    ];
    run_params_test_with_hdrs(hdrs);
}

fn test_params_overflow() {
    var big_val: u8[..8000] = [];
    for _ in 0..8000 {
        big_val.push('a');
    }
    let big_slice = big_val[0..big_val.len];
    let hdrs: silly::HeaderView[9] = [
        silly::HeaderView {
            name: "X-Big-1",
            value: big_slice,
        },
        silly::HeaderView {
            name: "X-Big-2",
            value: big_slice,
        },
        silly::HeaderView {
            name: "X-Big-3",
            value: big_slice,
        },
        silly::HeaderView {
            name: "X-Big-4",
            value: big_slice,
        },
        silly::HeaderView {
            name: "X-Big-5",
            value: big_slice,
        },
        silly::HeaderView {
            name: "X-Big-6",
            value: big_slice,
        },
        silly::HeaderView {
            name: "X-Big-7",
            value: big_slice,
        },
        silly::HeaderView {
            name: "X-Big-8",
            value: big_slice,
        },
        silly::HeaderView {
            name: "X-Big-9",
            value: big_slice,
        },
    ];
    let req = silly::Request {
        method: "GET",
        target: "/",
        headers: hdrs,
    };
    let endpoints = silly::ForwardingEndpoints {
    };
    let cfg = silly::FcgiParamsConfig {
    };
    let env = silly::RequestEnvView {
    };
    var out: u8[..silly::FCGI_PARAMS_BUF_MAX] = [];
    let err = silly::fcgi_build_params(out, req, endpoints, cfg, env);
    assert(err == silly::FcgiError.ParamsLimit);
}

fn test_script_config_from_resolution() {
    var res = silly::ScriptResolution {
        matched: true,
    };
    for b in "/cgi-bin/app.php" {
        res.script_name.push(b);
    }
    for b in "/status" {
        res.path_info.push(b);
    }
    for b in "/srv/www/cgi-bin/app.php" {
        res.local_path.push(b);
    }
    let cfg = silly::fcgi_params_config_from_script(res, "/srv/www", "silly/1.0");
    assert(cfg.script_name == "/cgi-bin/app.php");
    assert(cfg.path_info == "/status");
    assert(cfg.script_filename == "/srv/www/cgi-bin/app.php");
    assert(cfg.document_root == "/srv/www");
    assert(cfg.server_software == "silly/1.0");
}

fn test_delegated_uri_and_host_selection() {
    let hdrs: silly::HeaderView[2] = [
        silly::HeaderView {
            name: "Host",
            value: "internal.scope",
        },
        silly::HeaderView {
            name: "X-Trace",
            value: "abc",
        },
    ];
    let req = silly::Request {
        http_version: silly::HttpVersion.Http11,
        tls: false,
        host: "internal.scope",
        method: "GET",
        target: "/delegated/index.php/extra?d=1",
        headers: hdrs,
    };
    let endpoints = make_test_endpoints();
    let env = silly::RequestEnvView {
    };
    var out: u8[..silly::FCGI_PARAMS_BUF_MAX] = [];

    let cfg_off = silly::FcgiParamsConfig {
        script_name: "/delegated/index.php",
        path_info: "/extra",
        document_root: "/var/www/app",
        send_delegated_uri: false,
        orig_target: "/orig/path?o=2",
        orig_host: "orig.example.com:8080",
        delegated_host: "backend.example.com:9000",
    };
    assert(silly::fcgi_build_params(out, req, endpoints, cfg_off, env) == silly::FcgiError.None);
    let s_off = out[0..out.len];
    assert(test_has_param(s_off, "REQUEST_URI", "/orig/path?o=2") == 1);
    assert(test_has_param(s_off, "QUERY_STRING", "d=1") == 1);
    assert(test_has_param(s_off, "HTTP_HOST", "orig.example.com:8080") == 1);
    assert(test_has_param(s_off, "SERVER_NAME", "orig.example.com") == 1);
    assert(test_has_param(s_off, "SERVER_PORT", "8080") == 1);
    assert(test_has_param(s_off, "DOCUMENT_ROOT", "/var/www/app") == 1);

    let cfg_on = silly::FcgiParamsConfig {
        script_name: "/delegated/index.php",
        path_info: "/extra",
        document_root: "",
        send_delegated_uri: true,
        orig_target: "/orig/path?o=2",
        orig_host: "orig.example.com:8080",
        delegated_host: "backend.example.com:9000",
    };
    assert(silly::fcgi_build_params(out, req, endpoints, cfg_on, env) == silly::FcgiError.None);
    let s_on = out[0..out.len];
    assert(test_has_param(s_on, "REQUEST_URI", "/delegated/index.php/extra?d=1") == 1);
    assert(test_has_param(s_on, "QUERY_STRING", "d=1") == 1);
    assert(test_has_param(s_on, "HTTP_HOST", "backend.example.com:9000") == 1);
    assert(test_has_param(s_on, "SERVER_NAME", "backend.example.com") == 1);
    assert(test_has_param(s_on, "SERVER_PORT", "9000") == 1);
    assert(test_has_param(s_on, "DOCUMENT_ROOT", "") == 0);
}

fn test_setenv_overrides_cgi_env() {
    let req = silly::Request {
        http_version: silly::HttpVersion.Http11,
        host: "orig.example.com",
        method: "GET",
        target: "/delegated?a=1",
    };
    let endpoints = make_test_endpoints();
    let cfg = silly::FcgiParamsConfig {
        document_root: "/var/www/app",
        send_delegated_uri: false,
        orig_target: "/orig?b=2",
        orig_host: "orig.example.com",
        delegated_host: "backend.example.com",
    };
    var env_bytes: u8[..256] = [];
    for b in "DOCUMENT_ROOT/override/rootREQUEST_URI/override/uriHTTP_HOSToverride.hostQUERY_STRINGoverride=1" {
        env_bytes.push(b);
    }
    let cmds: silly::HeaderRewriteCommand[4] = [
        silly::HeaderRewriteCommand {
            operation: silly::HeaderRewrite.EnvSet,
            name_start: 0,
            name_bytes: 13,
            value_start: 13,
            value_bytes: 14,
        },
        silly::HeaderRewriteCommand {
            operation: silly::HeaderRewrite.EnvSet,
            name_start: 27,
            name_bytes: 11,
            value_start: 38,
            value_bytes: 13,
        },
        silly::HeaderRewriteCommand {
            operation: silly::HeaderRewrite.EnvSet,
            name_start: 51,
            name_bytes: 9,
            value_start: 60,
            value_bytes: 13,
        },
        silly::HeaderRewriteCommand {
            operation: silly::HeaderRewrite.EnvSet,
            name_start: 73,
            name_bytes: 12,
            value_start: 85,
            value_bytes: 10,
        },
    ];
    let env = silly::RequestEnvView {
        commands: cmds[0..cmds.len],
        bytes: env_bytes[0..env_bytes.len],
    };
    var out: u8[..silly::FCGI_PARAMS_BUF_MAX] = [];
    assert(silly::fcgi_build_params(out, req, endpoints, cfg, env) == silly::FcgiError.None);
    let slice = out[0..out.len];
    assert(test_has_param(slice, "DOCUMENT_ROOT", "/override/root") == 1);
    assert(test_has_param(slice, "REQUEST_URI", "/override/uri") == 1);
    assert(test_has_param(slice, "HTTP_HOST", "override.host") == 1);
    assert(test_has_param(slice, "QUERY_STRING", "override=1") == 1);
}

fn::main() {
    fastcgi_params_test::test_standard_params_and_headers();
    fastcgi_params_test::test_params_overflow();
    fastcgi_params_test::test_script_config_from_resolution();
    fastcgi_params_test::test_delegated_uri_and_host_selection();
    fastcgi_params_test::test_setenv_overrides_cgi_env();
}
