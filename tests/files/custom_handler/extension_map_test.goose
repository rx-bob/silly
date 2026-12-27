import quill from "../../../vendors/quill";
import silly from "../../..";

fn test_exact_vs_default_and_case_folding() {
    var emap = silly::extension_handler_map_empty();
    let r_def = silly::extension_handler_add_static(emap, "default", "application/octet-stream");
    assert(r_def == silly::ExtensionHandlerError.Ok);
    assert(silly::extension_handler_add_dynamic(emap, ".PHP", 7) == silly::ExtensionHandlerError.Ok);
    assert(silly::extension_handler_add_static(emap, ".txt", "text/plain") == silly::ExtensionHandlerError.Ok);

    let compiled = silly::extension_handler_map_compile(emap);
    assert(compiled.has_dynamic);
    assert(compiled.default_index == 0);

    let r_php = silly::extension_lookup_path(compiled, "/dir/index.php");
    assert(r_php.found);
    assert(!r_php.is_default);
    assert(r_php.kind == silly::ExtensionHandlerKind.Dynamic);
    assert(r_php.handler_id == 7);

    let r_upper = silly::extension_lookup_path(compiled, "/dir/A.PhP?x=.txt");
    assert(r_upper.found);
    assert(!r_upper.is_default);
    assert(r_upper.kind == silly::ExtensionHandlerKind.Dynamic);
    assert(r_upper.handler_id == 7);

    let r_multi = silly::extension_lookup_path(compiled, "/dir/foo.tar.php");
    assert(r_multi.found);
    assert(!r_multi.is_default);
    assert(r_multi.kind == silly::ExtensionHandlerKind.Dynamic);

    let r_dot = silly::extension_lookup_path(compiled, "/dir/foo.");
    assert(r_dot.found);
    assert(r_dot.is_default);

    let r_nodot = silly::extension_lookup_path(compiled, "/dir/README");
    assert(r_nodot.found);
    assert(r_nodot.is_default);

    let r_txt = silly::extension_lookup_path(compiled, "/dir/notes.TXT");
    assert(r_txt.found);
    assert(!r_txt.is_default);
    assert(r_txt.kind == silly::ExtensionHandlerKind.StaticMedia);
    assert(compiled.entries[r_txt.entry_index].media == "text/plain");
}

fn test_hidden_dotfiles() {
    var with_def = silly::extension_handler_map_empty();
    let r_def = silly::extension_handler_add_static(with_def, "default", "application/octet-stream");
    assert(r_def == silly::ExtensionHandlerError.Ok);
    assert(silly::extension_handler_add_static(with_def, ".htaccess", "text/plain") == silly::ExtensionHandlerError.Ok);
    assert(silly::extension_handler_add_dynamic(with_def, ".php", 5) == silly::ExtensionHandlerError.Ok);
    let c_def = silly::extension_handler_map_compile(with_def);

    let r1 = silly::extension_lookup_path(c_def, "/.htaccess");
    assert(r1.found);
    assert(r1.is_default);
    assert(r1.kind == silly::ExtensionHandlerKind.StaticMedia);

    let r2 = silly::extension_lookup_path(c_def, "/.php");
    assert(r2.found);
    assert(r2.is_default);

    let r3 = silly::extension_lookup_path(c_def, "/dir/.php");
    assert(r3.found);
    assert(r3.is_default);

    var no_def = silly::extension_handler_map_empty();
    assert(silly::extension_handler_add_static(no_def, ".htaccess", "text/plain") == silly::ExtensionHandlerError.Ok);
    assert(silly::extension_handler_add_dynamic(no_def, ".php", 5) == silly::ExtensionHandlerError.Ok);
    let c_no_def = silly::extension_handler_map_compile(no_def);

    assert(!silly::extension_lookup_path(c_no_def, "/.htaccess").found);
    assert(!silly::extension_lookup_path(c_no_def, "/.php").found);
    assert(!silly::extension_lookup_path(c_no_def, "/dir/.php").found);
}

fn test_has_dynamic_override_and_remove() {
    var emap = silly::extension_handler_map_empty();
    let _ = silly::extension_handler_add_dynamic(emap, ".php", 1);
    let _ = silly::extension_handler_add_static(emap, ".txt", "text/plain");
    let c1 = silly::extension_handler_map_compile(emap);
    assert(c1.has_dynamic);

    assert(silly::extension_handler_add_static(emap, ".php", "text/x-php") == silly::ExtensionHandlerError.Ok);
    let c2 = silly::extension_handler_map_compile(emap);
    assert(!c2.has_dynamic);

    let _ = silly::extension_handler_add_dynamic(emap, ".py", 2);
    let c3 = silly::extension_handler_map_compile(emap);
    assert(c3.has_dynamic);

    assert(silly::extension_handler_remove(emap, ".PY"));
    assert(!silly::extension_handler_remove(emap, ".PY"));
    let c4 = silly::extension_handler_map_compile(emap);
    assert(!c4.has_dynamic);

    let _ = silly::extension_handler_add_static(emap, "default", "text/plain");
    silly::extension_handler_clear_non_default(emap);
    let c5 = silly::extension_handler_map_compile(emap);
    assert(c5.entries.len == 1);
    assert(c5.default_index == 0);
}

fn test_invalid_selectors_and_entries_limit() {
    var emap = silly::extension_handler_map_empty();
    let r_no_dot = silly::extension_handler_add_static(emap, "php", "text/plain");
    assert(r_no_dot == silly::ExtensionHandlerError.InvalidSelector);
    let r_bare_dot = silly::extension_handler_add_static(emap, ".", "text/plain");
    assert(r_bare_dot == silly::ExtensionHandlerError.InvalidSelector);
    let r_two_dot = silly::extension_handler_add_static(emap, ".a.b", "text/plain");
    assert(r_two_dot == silly::ExtensionHandlerError.InvalidSelector);
    let r_slash = silly::extension_handler_add_static(emap, ".a/b", "text/plain");
    assert(r_slash == silly::ExtensionHandlerError.InvalidSelector);
    assert(silly::extension_handler_add_static(emap, ".php", "") == silly::ExtensionHandlerError.InvalidMedia);

    assert(silly::extension_handler_add_dynamic(emap, ".php", 1) == silly::ExtensionHandlerError.Ok);
    let r_bad_name = silly::extension_handler_add_env(emap, ".php", false, "BAD=NAME", "1");
    assert(r_bad_name == silly::ExtensionHandlerError.InvalidEnv);
    let r_bad_val = silly::extension_handler_add_env(emap, ".php", false, "APP_MODE", "bad\nval");
    assert(r_bad_val == silly::ExtensionHandlerError.InvalidEnv);
    let r_unknown = silly::extension_handler_add_env(emap, ".missing", false, "APP_MODE", "1");
    assert(r_unknown == silly::ExtensionHandlerError.InvalidSelector);
    let r_ok_env = silly::extension_handler_add_env(emap, ".php", false, "APP_MODE", "dynamic");
    assert(r_ok_env == silly::ExtensionHandlerError.Ok);
    let c = silly::extension_handler_map_compile(emap);
    let res = silly::extension_lookup_path(c, "/index.php");
    assert(res.found);
    assert(res.env_count == 1);

    var full = silly::extension_handler_map_empty();
    for i in silly::EXTENSION_ENTRIES_MAX {
        let sel = str(".e", i);
        assert(silly::extension_handler_add_static(full, sel, "text/plain") == silly::ExtensionHandlerError.Ok);
    }
    let r_ov = silly::extension_handler_add_static(full, ".overflow", "text/plain");
    assert(r_ov == silly::ExtensionHandlerError.TooManyEntries);
}

fn test_env_rule_and_byte_limits() {
    var rules_map = silly::extension_handler_map_empty();
    assert(silly::extension_handler_add_dynamic(rules_map, ".php", 1) == silly::ExtensionHandlerError.Ok);
    for _ in silly::EXTENSION_ENV_RULES_MAX {
        let r = silly::extension_handler_add_env(rules_map, ".php", true, "A", "");
        assert(r == silly::ExtensionHandlerError.Ok);
    }
    let r_rules_ov = silly::extension_handler_add_env(rules_map, ".php", true, "A", "");
    assert(r_rules_ov == silly::ExtensionHandlerError.TooManyEnvRules);

    var bytes_map = silly::extension_handler_map_empty();
    assert(silly::extension_handler_add_dynamic(bytes_map, ".php", 1) == silly::ExtensionHandlerError.Ok);
    var big_val: u8[..4096] = [];
    for _ in 4000 {
        big_val.push('x');
    }
    for _ in 16 {
        let r = silly::extension_handler_add_env(bytes_map, ".php", false, "V", big_val);
        assert(r == silly::ExtensionHandlerError.Ok);
    }
    let r_bytes_ov = silly::extension_handler_add_env(bytes_map, ".php", false, "V", big_val);
    assert(r_bytes_ov == silly::ExtensionHandlerError.EnvBytesOverflow);
}

fn main() {
    test_exact_vs_default_and_case_folding();
    test_hidden_dotfiles();
    test_has_dynamic_override_and_remove();
    test_invalid_selectors_and_entries_limit();
    test_env_rule_and_byte_limits();
    print("extension_map_test: PASSED");
}
