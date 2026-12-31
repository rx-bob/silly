namespace test_htpasswd;

import quill from "../../../vendors/quill";
import silly from "../../..";

import std;

fn bytes_eq(a: const u8[:], b: const u8[:]) -> bool {
    if a.len != b.len {
        return false;
    }
    var i: i64 = 0;
    while i < a.len {
        if a[i] != b[i] {
            return false;
        }
        i += 1;
    }
    return true;
}

fn test_parse_valid_entries() {
    let data = "# c\r\n\r\n  \t \nalice:$apr1$salt1$1234567890123456789012\r\nbob:{SHA}W6ph5Mm5Pz8GgiULbPgzG37mj9g=\n";
    let res = silly::parse_htpasswd_bytes(data);
    assert(res.error == silly::BasicAuthError.None);
    assert(res.user_count == 2);
    assert(res.store.entries.len == 2);

    let e0 = res.store.entries[0];
    assert(e0.kind == silly::BasicAuthHashKind.Apr1);
    assert(bytes_eq(res.store.names[e0.username_off..e0.username_off + e0.username_len], "alice"));
    assert(bytes_eq(e0.salt[0..e0.salt_len], "salt1"));

    let e1 = res.store.entries[1];
    assert(e1.kind == silly::BasicAuthHashKind.Sha1);
    assert(bytes_eq(res.store.names[e1.username_off..e1.username_off + e1.username_len], "bob"));
    assert(e1.digest_len == 20);
}

fn test_parse_errors() {
    let r1 = silly::parse_htpasswd_bytes("# ok\n:hash\n");
    assert(r1.error == silly::BasicAuthError.InvalidLine);
    assert(r1.error_line == 2);

    let r2 = silly::parse_htpasswd_bytes("alice\n");
    assert(r2.error == silly::BasicAuthError.InvalidLine);
    assert(r2.error_line == 1);

    let bad_user: u8[6] = ['a', 0x07, ':', 'x', 'y', '\n'];
    let r3 = silly::parse_htpasswd_bytes(bad_user);
    assert(r3.error == silly::BasicAuthError.InvalidLine);
    assert(r3.error_line == 1);

    let r4 = silly::parse_htpasswd_bytes("alice:plaintext\n");
    assert(r4.error == silly::BasicAuthError.UnsupportedHash);
    assert(r4.error_line == 1);

    let r5 = silly::parse_htpasswd_bytes("alice:$2y$10$abcdefghijklmnopqrstuu\n");
    assert(r5.error == silly::BasicAuthError.UnsupportedHash);
    assert(r5.error_line == 1);

    let r6 = silly::parse_htpasswd_bytes("alice:$apr1$short$123\n");
    assert(r6.error == silly::BasicAuthError.InvalidHash);
    assert(r6.error_line == 1);

    let r7 = silly::parse_htpasswd_bytes("alice:$apr1$toolongsalt$1234567890123456789012\n");
    assert(r7.error == silly::BasicAuthError.InvalidHash);
    assert(r7.error_line == 1);

    let r8 = silly::parse_htpasswd_bytes("bob:{SHA}not_valid_base64!\n");
    assert(r8.error == silly::BasicAuthError.InvalidHash);
    assert(r8.error_line == 1);
}

fn test_parse_limits() {
    var big: u8[..262145] = [];
    var i: i64 = 0;
    while i < 262145 {
        big.push('a');
        i += 1;
    }
    let r_big = silly::parse_htpasswd_bytes(big);
    assert(r_big.error == silly::BasicAuthError.TooLarge);

    var many: u8[..262144] = [];
    let line = "u:{SHA}W6ph5Mm5Pz8GgiULbPgzG37mj9g=\n";
    i = 0;
    while i < 4097 {
        var j: i64 = 0;
        while j < line.len {
            many.push(line[j]);
            j += 1;
        }
        i += 1;
    }
    let r_many = silly::parse_htpasswd_bytes(many);
    assert(r_many.error == silly::BasicAuthError.TooManyUsers);
    assert(r_many.error_line == 4097);
}

fn test_load_file() {
    let r_empty = silly::load_htpasswd_file("");
    assert(r_empty.error == silly::BasicAuthError.InvalidFile);

    let nul_path: u8[4] = ['a', 0, 'b', 'c'];
    let r_nul = silly::load_htpasswd_file(nul_path);
    assert(r_nul.error == silly::BasicAuthError.InvalidFile);

    let r_missing = silly::load_htpasswd_file("/tmp/nonexistent_htpasswd_silly_test_file");
    assert(r_missing.error == silly::BasicAuthError.InvalidFile);

    let tmp_path = "/tmp/silly_htpasswd_e1s2_test.txt";
    assert(write_file(tmp_path, "alice:{SHA}W6ph5Mm5Pz8GgiULbPgzG37mj9g=\n"));
    let r_ok = silly::load_htpasswd_file(tmp_path);
    assert(r_ok.error == silly::BasicAuthError.None);
    assert(r_ok.user_count == 1);
}

fn test_realm_and_header() {
    assert(!silly::valid_basic_auth_realm(""));
    assert(!silly::valid_basic_auth_realm("bad\r\nrealm"));
    assert(!silly::valid_basic_auth_realm("bad\nrealm"));
    let nul_realm: u8[3] = ['a', 0, 'b'];
    assert(!silly::valid_basic_auth_realm(nul_realm));
    assert(silly::valid_basic_auth_realm("Restricted Area"));

    let long_realm: u8[256] = ['a'; 256];
    assert(!silly::valid_basic_auth_realm(long_realm));

    var hdr: u8[..544] = [];
    assert(silly::format_www_authenticate("My \"Secret\" \\Realm", hdr));
    assert(bytes_eq(hdr, "Basic realm=\"My \\\"Secret\\\" \\\\Realm\""));
    assert(!silly::format_www_authenticate("bad\nrealm", hdr));
}

fn test_ht_path_guard() {
    assert(silly::is_ht_protected_path("/.htpasswd"));
    assert(silly::is_ht_protected_path("/dir/.htaccess"));
    assert(silly::is_ht_protected_path("/%2ehtpasswd"));
    assert(silly::is_ht_protected_path("/dir/%2e%68%74access"));
    assert(silly::is_ht_protected_path("/dir/.%68tpasswd"));
    assert(silly::is_ht_protected_path("/a%2f.htpasswd"));
    assert(silly::is_ht_protected_path("/a/%2f.htpasswd"));
    assert(silly::is_ht_protected_path("/a/../.htpasswd"));
    assert(silly::is_ht_protected_path("//dir/.HTPASSWD"));
    assert(silly::is_ht_protected_path("/a\\.htpasswd"));

    assert(!silly::is_ht_protected_path("/index.html"));
    assert(!silly::is_ht_protected_path("/dir/my.htfile"));
    assert(!silly::is_ht_protected_path("/htpasswd"));
    assert(!silly::is_ht_protected_path("/a/.h"));
    assert(!silly::is_ht_protected_path("/file?x=.htpasswd"));
    assert(!silly::is_ht_protected_path("/file#.htpasswd"));
}

fn::main() {
    test_htpasswd::test_parse_valid_entries();
    test_htpasswd::test_parse_errors();
    test_htpasswd::test_parse_limits();
    test_htpasswd::test_load_file();
    test_htpasswd::test_realm_and_header();
    test_htpasswd::test_ht_path_guard();
    print("basic_auth htpasswd tests passed\n");
}
