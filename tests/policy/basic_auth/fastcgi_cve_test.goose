namespace fastcgi_cve_test;

import quill from "../../../vendors/quill";
import silly from "../../..";

import std;

fn has_param(buf: const u8[:], target_name: const u8[:], expected_val: const u8[:]) -> i64 {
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
        if name == target_name && val == expected_val {
            count += 1;
        }
    }
    return count;
}

fn has_param_name(buf: const u8[:], target_name: const u8[:]) -> i64 {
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
        i += nlen + vlen;
        if name == target_name {
            count += 1;
        }
    }
    return count;
}

fn test_remote_user_and_auth_type() {
    var headers = [
        silly::HeaderView {
            name: "Host",
            value: "example.com"
        },
    ];
    let req = silly::Request {
        method: "GET",
        target: "/app",
        headers: headers,
    };
    let ep = silly::ForwardingEndpoints {
    };
    var buf: u8[..silly::FCGI_PARAMS_BUF_MAX] = [];
    let empty_env = silly::RequestEnvView {
    };

    let cfg_auth = silly::FcgiParamsConfig {
        script_name: "/app",
        remote_user: "alice",
        auth_type: "Basic",
    };
    assert(silly::fcgi_build_params(buf, req, ep, cfg_auth, empty_env) == silly::FcgiError.None);
    assert(has_param(buf, "REMOTE_USER", "alice") == 1);
    assert(has_param(buf, "AUTH_TYPE", "Basic") == 1);

    let cfg_anon = silly::FcgiParamsConfig {
        script_name: "/app",
    };
    assert(silly::fcgi_build_params(buf, req, ep, cfg_anon, empty_env) == silly::FcgiError.None);
    assert(has_param_name(buf, "REMOTE_USER") == 0);
    assert(has_param_name(buf, "AUTH_TYPE") == 0);
}

fn test_setenv_precedence() {
    var headers = [
        silly::HeaderView {
            name: "Host",
            value: "example.com"
        },
    ];
    let req = silly::Request {
        method: "GET",
        target: "/app",
        headers: headers,
    };
    let ep = silly::ForwardingEndpoints {
    };
    var buf: u8[..silly::FCGI_PARAMS_BUF_MAX] = [];

    var env_bytes = "REMOTE_USERoverride_bobAUTH_TYPEBearer";
    var cmds = [
        silly::HeaderRewriteCommand {
            operation: silly::HeaderRewrite.EnvSet,
            name_start: 0,
            name_bytes: 11,
            value_start: 11,
            value_bytes: 12,
        },
        silly::HeaderRewriteCommand {
            operation: silly::HeaderRewrite.EnvSet,
            name_start: 23,
            name_bytes: 9,
            value_start: 32,
            value_bytes: 6,
        },
    ];
    let env = silly::RequestEnvView {
        bytes: env_bytes,
        commands: cmds,
    };
    let cfg = silly::FcgiParamsConfig {
        script_name: "/app",
        remote_user: "alice",
        auth_type: "Basic",
    };
    assert(silly::fcgi_build_params(buf, req, ep, cfg, env) == silly::FcgiError.None);
    assert(has_param(buf, "REMOTE_USER", "override_bob") == 1);
    assert(has_param(buf, "REMOTE_USER", "alice") == 0);
    assert(has_param(buf, "AUTH_TYPE", "Bearer") == 1);
    assert(has_param(buf, "AUTH_TYPE", "Basic") == 0);
}

fn test_httpoxy_and_underscore_cves() {
    var headers = [
        silly::HeaderView {
            name: "Host",
            value: "example.com"
        },
        silly::HeaderView {
            name: "Proxy",
            value: "http://evil.invalid:8080"
        },
        silly::HeaderView {
            name: "pRoXy",
            value: "http://evil2.invalid:8080"
        },
        silly::HeaderView {
            name: "X_Remote_User",
            value: "admin"
        },
        silly::HeaderView {
            name: "Prox_y",
            value: "http://evil3.invalid"
        },
        silly::HeaderView {
            name: "Ho_st",
            value: "evil.example"
        },
        silly::HeaderView {
            name: "Authorizatio_n",
            value: "Basic Zm9vOmJhcg=="
        },
        silly::HeaderView {
            name: "X-Request-Id",
            value: "req-42"
        },
    ];
    let req = silly::Request {
        method: "GET",
        target: "/app",
        headers: headers,
    };
    let ep = silly::ForwardingEndpoints {
    };
    var buf: u8[..silly::FCGI_PARAMS_BUF_MAX] = [];

    var env_bytes = "HTTP_PROXYhttp://corp.proxy:3128";
    var cmds = [
        silly::HeaderRewriteCommand {
            operation: silly::HeaderRewrite.EnvSet,
            name_start: 0,
            name_bytes: 10,
            value_start: 10,
            value_bytes: 22,
        },
    ];
    let env = silly::RequestEnvView {
        bytes: env_bytes,
        commands: cmds,
    };
    let cfg = silly::FcgiParamsConfig {
        script_name: "/app",
    };
    assert(silly::fcgi_build_params(buf, req, ep, cfg, env) == silly::FcgiError.None);
    assert(has_param(buf, "HTTP_PROXY", "http://corp.proxy:3128") == 1);
    assert(has_param(buf, "HTTP_PROXY", "http://evil.invalid:8080") == 0);
    assert(has_param(buf, "HTTP_X_REQUEST_ID", "req-42") == 1);
}

fn test_underscore_cves() {
    var headers = [
        silly::HeaderView {
            name: "X_Remote_User",
            value: "admin"
        },
        silly::HeaderView {
            name: "Prox_y",
            value: "http://evil3.invalid"
        },
        silly::HeaderView {
            name: "Ho_st",
            value: "evil.example"
        },
        silly::HeaderView {
            name: "Authorizatio_n",
            value: "Basic Zm9vOmJhcg=="
        },
    ];
    let req = silly::Request {
        method: "GET",
        target: "/app",
        headers: headers,
    };
    var buf: u8[..silly::FCGI_PARAMS_BUF_MAX] = [];
    let cfg = silly::FcgiParamsConfig {
        script_name: "/app",
    };
    assert(silly::fcgi_build_params(buf, req, silly::ForwardingEndpoints {
    }, cfg, silly::RequestEnvView {
    }) == silly::FcgiError.None);
    assert(has_param_name(buf, "HTTP_X_REMOTE_USER") == 0);
    assert(has_param_name(buf, "HTTP_PROX_Y") == 0);
    assert(has_param_name(buf, "HTTP_HO_ST") == 0);
    assert(has_param_name(buf, "HTTP_AUTHORIZATIO_N") == 0);
}

fn::main() {
    fastcgi_cve_test::test_remote_user_and_auth_type();
    fastcgi_cve_test::test_setenv_precedence();
    fastcgi_cve_test::test_httpoxy_and_underscore_cves();
    fastcgi_cve_test::test_underscore_cves();
    print("fastcgi_cve_test passed\n");
}
