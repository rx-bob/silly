namespace silly;

import src.policy.acl.acl_codec;
import src.policy.basic_auth.basic_auth_eval;
import src.policy.basic_auth.basic_auth_types;
import src.policy.basic_auth.crypto_md5;
import src.policy.basic_auth.crypto_sha1;
import src.policy.basic_auth.ht_path;
import src.policy.header_rewrite.header_rewrite_types;

const BASIC_AUTH_ENTRY_BYTES: i64 = 40;

fn is_basic_auth_op(op: HeaderRewrite) -> bool {
    return op == HeaderRewrite.BasicAuth;
}

fn basic_auth_pack(out: u8[>..]&, auth: CompiledHtpasswd&, realm: const u8[:]) -> i64 {
    let realm_off = out.len;
    for i in realm.len {
        out.push(realm[i]);
    }
    let names_base = out.len;
    for i in auth.store.names.len {
        out.push(auth.store.names[i]);
    }
    let entries_off = out.len;
    for i in auth.store.entries.len {
        let e = auth.store.entries[i];
        acl_pack_i32_le(out, (names_base + e.username_off) as i32);
        acl_pack_i32_le(out, e.username_len as i32);
        out.push(if e.kind == BasicAuthHashKind.Sha1 {
            1
        } else {
            0
        });
        out.push(e.salt_len as u8);
        for s in 8 {
            out.push(e.salt[s]);
        }
        for d in 22 {
            out.push(e.digest[d]);
        }
    }
    let header_off = out.len;
    acl_pack_i32_le(out, realm_off as i32);
    acl_pack_i32_le(out, realm.len as i32);
    acl_pack_i32_le(out, auth.store.entries.len as i32);
    acl_pack_i32_le(out, entries_off as i32);
    return header_off;
}

fn basic_auth_packed_realm(bytes: const u8[:], auth_off: i64) -> const u8[:] {
    let realm_off = acl_read_i32_le(bytes, auth_off) as i64;
    let realm_len = acl_read_i32_le(bytes, auth_off + 4) as i64;
    return bytes[realm_off..realm_off + realm_len];
}

fn basic_auth_verify_packed(
    bytes: const u8[:],
    entries_off: i64,
    entry_count: i64,
    username: const u8[:],
    password: const u8[:]
) -> bool {
    var match_idx: i64 = -1;
    var i: i64 = 0;
    while i < entry_count {
        let off = entries_off + i * BASIC_AUTH_ENTRY_BYTES;
        let user_off = acl_read_i32_le(bytes, off) as i64;
        let user_len = acl_read_i32_le(bytes, off + 4) as i64;
        let name_end = user_off + user_len;
        if name_end <= bytes.len {
            if ct_bytes_eq(bytes[user_off..name_end], username) && match_idx == -1 {
                match_idx = i;
            }
        }
        i += 1;
    }
    if match_idx == -1 {
        var dummy_out: u8[22] = [0; 22];
        apr1_hash(password, "sillydmy", dummy_out);
        return false;
    }
    let off = entries_off + match_idx * BASIC_AUTH_ENTRY_BYTES;
    let kind = bytes[off + 8];
    let salt_len = bytes[off + 9] as i64;
    let salt_off = off + 10;
    let digest_off = off + 18;
    if kind == 0 {
        var computed: u8[22] = [0; 22];
        apr1_hash(password, bytes[salt_off..salt_off + salt_len], computed);
        return ct_fixed_eq(computed[0..22], bytes[digest_off..digest_off + 22]);
    }
    if kind == 1 {
        var ctx = Sha1State {
        };
        sha1_init(ctx);
        sha1_update(ctx, password);
        var computed: u8[20] = [0; 20];
        sha1_final(ctx, computed);
        return ct_fixed_eq(computed[0..20], bytes[digest_off..digest_off + 20]);
    }
    return false;
}

fn basic_auth_eval_packed(request: Request, bytes: const u8[:], auth_off: i64) -> BasicAuthDecision {
    var dec = BasicAuthDecision {
    };
    if is_ht_protected_path(request.target) {
        dec.outcome = BasicAuthOutcome.DenyHtPath;
        dec.status = 404;
        return dec;
    }
    var user_buf: u8[..128] = [];
    var pass_buf: u8[..512] = [];
    if !parse_basic_authorization(request, user_buf, pass_buf) {
        dec.outcome = BasicAuthOutcome.Challenge;
        dec.status = 401;
        return dec;
    }
    let entry_count = acl_read_i32_le(bytes, auth_off + 8) as i64;
    let entries_off = acl_read_i32_le(bytes, auth_off + 12) as i64;
    if !basic_auth_verify_packed(bytes, entries_off, entry_count, user_buf, pass_buf) {
        dec.outcome = BasicAuthOutcome.Challenge;
        dec.status = 401;
        return dec;
    }
    dec.outcome = BasicAuthOutcome.Allow;
    dec.status = 200;
    copy_to_bounded_u8(user_buf, dec.username);
    return dec;
}
