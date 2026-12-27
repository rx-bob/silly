import quill from "../../../vendors/quill";
import silly from "../../..";

fn assert_true(cond: bool, msg: const u8[:]) {
    if !cond {
        print(str("FAIL: ", msg));
        abort(msg);
    }
}

fn assert_bytes_eq(a: const u8[:], b: const u8[:], msg: const u8[:]) {
    if a.len != b.len {
        print(str("FAIL: ", msg));
        abort(msg);
    }
    for i in a.len {
        if a[i] != b[i] {
            print(str("FAIL: ", msg));
            abort(msg);
        }
    }
}

fn test_exact_vs_default_and_case_folding() {
    var emap = silly::extension_handler_map_empty();
    let r_def = silly::extension_handler_add_static(
        emap,
        "default",
        "application/octet-stream"
    );
    assert_true(r_def == silly::ExtensionHandlerError.Ok, "add default");
    assert_true(
        silly::extension_handler_add_dynamic(emap, ".PHP", 7) == silly::ExtensionHandlerError.Ok,
        "add .PHP"
    );
    assert_true(
        silly::extension_handler_add_static(emap, ".txt", "text/plain") == silly::ExtensionHandlerError.Ok,
        "add .txt"
    );

    let compiled = silly::extension_handler_map_compile(emap);
    assert_true(compiled.has_dynamic, "has_dynamic should be true");
    assert_true(compiled.default_index == 0, "default_index should be 0");

    let r_php = silly::extension_lookup_path(compiled, "/dir/index.php");
    assert_true(r_php.found && !r_php.is_default, "exact .php");
    assert_true(r_php.kind == silly::ExtensionHandlerKind.Dynamic && r_php.handler_id == 7, "php handler_id");

    let r_upper = silly::extension_lookup_path(compiled, "/dir/A.PhP?x=.txt");
    assert_true(r_upper.found && !r_upper.is_default, "case-folded .PhP with query");
    assert_true(r_upper.kind == silly::ExtensionHandlerKind.Dynamic && r_upper.handler_id == 7, "upper handler_id");

    let r_multi = silly::extension_lookup_path(compiled, "/dir/foo.tar.php");
    assert_true(r_multi.found && !r_multi.is_default, "multi-dot foo.tar.php");
    assert_true(r_multi.kind == silly::ExtensionHandlerKind.Dynamic, "multi-dot kind");

    let r_dot = silly::extension_lookup_path(compiled, "/dir/foo.");
    assert_true(r_dot.found && r_dot.is_default, "trailing dot falls back to default");

    let r_nodot = silly::extension_lookup_path(compiled, "/dir/README");
    assert_true(r_nodot.found && r_nodot.is_default, "extensionless falls back to default");

    let r_txt = silly::extension_lookup_path(compiled, "/dir/notes.TXT");
    assert_true(r_txt.found && !r_txt.is_default, "exact .TXT");
    assert_true(r_txt.kind == silly::ExtensionHandlerKind.StaticMedia, "txt kind");
    assert_bytes_eq(compiled.entries[r_txt.entry_index].media, "text/plain", "txt media");
}

fn test_has_dynamic_override_and_remove() {
    var emap = silly::extension_handler_map_empty();
    let _ = silly::extension_handler_add_dynamic(emap, ".php", 1);
    let _ = silly::extension_handler_add_static(emap, ".txt", "text/plain");
    let c1 = silly::extension_handler_map_compile(emap);
    assert_true(c1.has_dynamic, "c1 has_dynamic");

    assert_true(
        silly::extension_handler_add_static(emap, ".php", "text/x-php") == silly::ExtensionHandlerError.Ok,
        "override .php with static"
    );
    let c2 = silly::extension_handler_map_compile(emap);
    assert_true(!c2.has_dynamic, "c2 has_dynamic false after static override");

    let _ = silly::extension_handler_add_dynamic(emap, ".py", 2);
    let c3 = silly::extension_handler_map_compile(emap);
    assert_true(c3.has_dynamic, "c3 has_dynamic true");

    assert_true(silly::extension_handler_remove(emap, ".PY"), "remove .PY");
    assert_true(!silly::extension_handler_remove(emap, ".PY"), "remove missing .PY");
    let c4 = silly::extension_handler_map_compile(emap);
    assert_true(!c4.has_dynamic, "c4 has_dynamic false after remove");

    let _ = silly::extension_handler_add_static(emap, "default", "text/plain");
    silly::extension_handler_clear_non_default(emap);
    let c5 = silly::extension_handler_map_compile(emap);
    assert_true(c5.entries.len == 1 && c5.default_index == 0, "only default remains");
}

fn test_invalid_selectors_and_env_and_limits() {
    var emap = silly::extension_handler_map_empty();
    assert_true(
        silly::extension_handler_add_static(emap, "php", "text/plain") == silly::ExtensionHandlerError.InvalidSelector,
        "missing dot"
    );
    assert_true(
        silly::extension_handler_add_static(emap, ".", "text/plain") == silly::ExtensionHandlerError.InvalidSelector,
        "bare dot"
    );
    assert_true(
        silly::extension_handler_add_static(emap, ".a.b", "text/plain") == silly::ExtensionHandlerError.InvalidSelector,
        "embedded dot"
    );
    assert_true(
        silly::extension_handler_add_static(emap, ".a/b", "text/plain") == silly::ExtensionHandlerError.InvalidSelector,
        "slash in selector"
    );
    assert_true(
        silly::extension_handler_add_static(emap, ".php", "") == silly::ExtensionHandlerError.InvalidMedia,
        "empty media"
    );

    assert_true(
        silly::extension_handler_add_dynamic(emap, ".php", 1) == silly::ExtensionHandlerError.Ok,
        "add .php for env"
    );
    let r_bad_env = silly::extension_handler_add_env(emap, ".php", false, "BAD=NAME", "1");
    assert_true(r_bad_env == silly::ExtensionHandlerError.InvalidEnv, "invalid env name");
    let r_ok_env = silly::extension_handler_add_env(emap, ".php", false, "APP_MODE", "dynamic");
    assert_true(r_ok_env == silly::ExtensionHandlerError.Ok, "valid env");
    let c = silly::extension_handler_map_compile(emap);
    let res = silly::extension_lookup_path(c, "/index.php");
    assert_true(res.found && res.env_count == 1, "env_count == 1");

    var full = silly::extension_handler_map_empty();
    for i in silly::EXTENSION_ENTRIES_MAX {
        let sel = str(".e", i);
        assert_true(
            silly::extension_handler_add_static(full, sel, "text/plain") == silly::ExtensionHandlerError.Ok,
            "fill entry"
        );
    }
    let r_ov = silly::extension_handler_add_static(full, ".overflow", "text/plain");
    assert_true(r_ov == silly::ExtensionHandlerError.TooManyEntries, "overflow entries");
}

fn main() {
    test_exact_vs_default_and_case_folding();
    test_has_dynamic_override_and_remove();
    test_invalid_selectors_and_env_and_limits();
    print("extension_map_test: PASSED");
}
