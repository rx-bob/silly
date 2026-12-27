import quill from "../../../vendors/quill";
import silly from "../../..";

fn assert_eq_bytes(actual: const u8[:], expected: const u8[:]) {
    assert(actual.len == expected.len);
    for i in 0..actual.len {
        assert(actual[i] == expected[i]);
    }
}

fn test_split_cases() {
    var rel: u8[..4096] = [];
    var has_dbl: bool = false;
    let st1 = silly::normalize_script_request_path("/app.php", "/", rel, has_dbl);
    assert(st1 == silly::ScriptPathStatus.Valid);
    assert(!has_dbl);
    assert_eq_bytes(rel, "/app.php");

    var res = silly::ScriptResolution {
    };
    assert(silly::split_script_path_info("/", rel, 8, "/app.php", res));
    assert_eq_bytes(res.script_name, "/app.php");
    assert_eq_bytes(res.local_path, "app.php");
    assert_eq_bytes(res.path_info, "");
    assert_eq_bytes(res.raw_target, "/app.php");

    let st2 = silly::normalize_script_request_path("/cgi/app.php/", "/cgi", rel, has_dbl);
    assert(st2 == silly::ScriptPathStatus.Valid);
    assert_eq_bytes(rel, "/app.php/");
    assert(silly::split_script_path_info("/cgi", rel, 8, "/cgi/app.php/", res));
    assert_eq_bytes(res.script_name, "/cgi/app.php");
    assert_eq_bytes(res.local_path, "app.php");
    assert_eq_bytes(res.path_info, "/");

    let st3 = silly::normalize_script_request_path(
        "/sub/../app.php/a/./b/../c?k=v",
        "/",
        rel,
        has_dbl
    );
    assert(st3 == silly::ScriptPathStatus.Valid);
    assert_eq_bytes(rel, "/app.php/a/c");
    assert(silly::split_script_path_info("/", rel, 8, "/sub/../app.php/a/./b/../c?k=v", res));
    assert_eq_bytes(res.script_name, "/app.php");
    assert_eq_bytes(res.path_info, "/a/c");
    assert_eq_bytes(res.raw_target, "/sub/../app.php/a/./b/../c?k=v");

    let st4 = silly::normalize_script_request_path("/app.php/..", "/", rel, has_dbl);
    assert(st4 == silly::ScriptPathStatus.Valid);
    assert_eq_bytes(rel, "/");
}

fn test_decode_and_slashes() {
    var rel: u8[..4096] = [];
    var has_dbl: bool = false;
    let st = silly::normalize_script_request_path(
        "/my%20app.php/a%2Bb/%2520",
        "/",
        rel,
        has_dbl
    );
    assert(st == silly::ScriptPathStatus.Valid);
    assert_eq_bytes(rel, "/my app.php/a+b/%20");

    var probe: u8[..4096] = [];
    assert(silly::encode_probe_relative_path(rel, probe));
    assert_eq_bytes(probe, "/my app.php/a+b/%2520");

    let st_pre = silly::normalize_script_request_path("//app.php", "/", rel, has_dbl);
    assert(st_pre == silly::ScriptPathStatus.Valid);
    assert(has_dbl);
    assert(silly::next_script_segment_end(rel, 0) == -1);

    let st_post = silly::normalize_script_request_path("/app.php//a//b", "/", rel, has_dbl);
    assert(st_post == silly::ScriptPathStatus.Valid);
    assert(has_dbl);
    let end1 = silly::next_script_segment_end(rel, 0);
    assert(end1 == 8);
    var res = silly::ScriptResolution {
    };
    assert(silly::split_script_path_info("/", rel, end1, "/app.php//a//b", res));
    assert_eq_bytes(res.script_name, "/app.php");
    assert_eq_bytes(res.path_info, "//a//b");
}

fn test_rejections_and_bounds() {
    var rel: u8[..4096] = [];
    var has_dbl: bool = false;
    assert(
        silly::normalize_script_request_path("/a%2Fb", "/", rel, has_dbl)
        == silly::ScriptPathStatus.InvalidPath
    );
    assert(
        silly::normalize_script_request_path("/a%5Cb", "/", rel, has_dbl)
        == silly::ScriptPathStatus.InvalidPath
    );
    assert(
        silly::normalize_script_request_path("/a\\b", "/", rel, has_dbl)
        == silly::ScriptPathStatus.InvalidPath
    );
    assert(
        silly::normalize_script_request_path("/a%00b", "/", rel, has_dbl)
        == silly::ScriptPathStatus.InvalidPath
    );
    assert(
        silly::normalize_script_request_path("/a%0Ab", "/", rel, has_dbl)
        == silly::ScriptPathStatus.InvalidPath
    );
    assert(
        silly::normalize_script_request_path("/a%2", "/", rel, has_dbl)
        == silly::ScriptPathStatus.InvalidPath
    );
    assert(
        silly::normalize_script_request_path("/a%ZZ", "/", rel, has_dbl)
        == silly::ScriptPathStatus.InvalidPath
    );
    assert(
        silly::normalize_script_request_path("/other/app.php", "/cgi", rel, has_dbl)
        == silly::ScriptPathStatus.OutsideMount
    );

    var long_path: u8[..4097] = [];
    long_path.push('/');
    for i in 0..4096 {
        long_path.push('a');
    }
    assert(
        silly::normalize_script_request_path(long_path, "/", rel, has_dbl)
        == silly::ScriptPathStatus.PathLimit
    );

    var long_target: u8[..8193] = [];
    long_target.push('/');
    long_target.push('a');
    long_target.push('?');
    for i in 0..8190 {
        long_target.push('b');
    }
    assert(
        silly::normalize_script_request_path(long_target, "/", rel, has_dbl)
        == silly::ScriptPathStatus.PathLimit
    );
}

fn test_segment_bound() {
    var seg65: u8[..256] = [];
    for i in 0..65 {
        seg65.push('/');
        seg65.push('a');
    }
    var prev_end: i64 = 0;
    for i in 0..64 {
        let next_end = silly::next_script_segment_end(seg65, prev_end);
        assert(next_end > prev_end);
        prev_end = next_end;
    }
    assert(silly::next_script_segment_end(seg65, prev_end) == -1);
}

fn test_env_merge() {
    var ext_map = silly::extension_handler_map_empty();
    assert(silly::extension_handler_add_dynamic(ext_map, ".php", 7) == silly::ExtensionHandlerError.Ok);
    assert(
        silly::extension_handler_add_env(ext_map, ".php", true, "DROP_ME", "")
        == silly::ExtensionHandlerError.Ok
    );
    assert(
        silly::extension_handler_add_env(ext_map, ".php", false, "APP_ENV", "prod")
        == silly::ExtensionHandlerError.Ok
    );
    assert(
        silly::extension_handler_add_env(ext_map, ".php", false, "KEEP_ME", "2")
        == silly::ExtensionHandlerError.Ok
    );
    let compiled = silly::extension_handler_map_compile(ext_map);

    let base_bytes = "DROP_ME1KEEP_ME1";
    var base_cmds: silly::HeaderRewriteCommand[2] = [
        silly::HeaderRewriteCommand {
            operation: silly::HeaderRewrite.EnvSet,
            name_start: 0,
            name_bytes: 7,
            value_start: 7,
            value_bytes: 1,
        },
        silly::HeaderRewriteCommand {
            operation: silly::HeaderRewrite.EnvSet,
            name_start: 8,
            name_bytes: 7,
            value_start: 15,
            value_bytes: 1,
        },
    ];
    let base = silly::RequestEnvView {
        commands: base_cmds,
        bytes: base_bytes,
    };

    var out_cmds: silly::HeaderRewriteCommand[..64] = [];
    var out_bytes: u8[..4096] = [];
    let merged = silly::merge_extension_request_env(
        base,
        compiled,
        compiled.entries[0],
        out_cmds,
        out_bytes
    );
    assert(!silly::request_env_get(merged, "DROP_ME").present);
    assert_eq_bytes(silly::request_env_get(merged, "KEEP_ME").value, "2");
    assert_eq_bytes(silly::request_env_get(merged, "APP_ENV").value, "prod");
}

fn main() {
    test_split_cases();
    test_decode_and_slashes();
    test_rejections_and_bounds();
    test_segment_bound();
    test_env_merge();
    print("script_split_test: PASSED\n");
}
