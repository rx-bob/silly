namespace silly;

fn ascii_eq_ignore_case(a: const u8[:], b: const u8[:]) -> bool {
    if a.len != b.len {
        return false;
    }
    var i: i64 = 0;
    while i < a.len {
        var ca = a[i];
        var cb = b[i];
        if ca >= 'A' && ca <= 'Z' {
            ca = ca + 32;
        }
        if cb >= 'A' && cb <= 'Z' {
            cb = cb + 32;
        }
        if ca != cb {
            return false;
        }
        i += 1;
    }
    return true;
}

fn copy_to_bounded_u8(src: const u8[:], dst: u8[..BASIC_AUTH_USERNAME_MAX]&) -> bool {
    if src.len > BASIC_AUTH_USERNAME_MAX {
        return false;
    }
    dst.clear();
    var i: i64 = 0;
    while i < src.len {
        dst.push(src[i]);
        i += 1;
    }
    return true;
}

fn copy_to_bounded_pass(src: const u8[:], dst: u8[..BASIC_AUTH_PASSWORD_MAX]&) -> bool {
    if src.len > BASIC_AUTH_PASSWORD_MAX {
        return false;
    }
    dst.clear();
    var i: i64 = 0;
    while i < src.len {
        dst.push(src[i]);
        i += 1;
    }
    return true;
}

fn find_single_auth_header(headers: const HeaderView[:]) -> i64 {
    var auth_idx: i64 = -1;
    var auth_count: i64 = 0;
    var i: i64 = 0;
    while i < headers.len {
        if ascii_eq_ignore_case(headers[i].name, "authorization") {
            auth_idx = i;
            auth_count += 1;
        }
        i += 1;
    }
    if auth_count != 1 {
        return -1;
    }
    return auth_idx;
}

fn decode_basic_token(
    val: const u8[:],
    decoded: u8[768]&,
    decoded_len: i64&
) -> bool {
    if val.len < 7 || val.len > 6 + BASIC_AUTH_CRED_B64_MAX + 64 {
        return false;
    }
    var ows: i64 = 0;
    while ows < val.len && (val[ows] == ' ' || val[ows] == '\t') {
        ows += 1;
    }
    if val.len - ows < 7 {
        return false;
    }
    if !ascii_eq_ignore_case(val[ows..(ows + 5)], "basic") {
        return false;
    }
    if val[ows + 5] != ' ' && val[ows + 5] != '\t' {
        return false;
    }
    var start: i64 = ows + 6;
    while start < val.len && (val[start] == ' ' || val[start] == '\t') {
        start += 1;
    }
    var end = val.len;
    while end > start && (val[end - 1] == ' ' || val[end - 1] == '\t') {
        end -= 1;
    }
    let token_len = end - start;
    if token_len < 1 || token_len > BASIC_AUTH_CRED_B64_MAX {
        return false;
    }
    return base64_decode_strict(val[start..end], decoded, decoded_len);
}

fn parse_basic_authorization(
    request: Request,
    user_out: u8[..BASIC_AUTH_USERNAME_MAX]&,
    pass_out: u8[..BASIC_AUTH_PASSWORD_MAX]&
) -> bool {
    user_out.clear();
    pass_out.clear();

    let auth_idx = find_single_auth_header(request.headers);
    if auth_idx < 0 {
        return false;
    }

    var decoded: u8[768] = [0; 768];
    var decoded_len: i64 = 0;
    if !decode_basic_token(request.headers[auth_idx].value, decoded, decoded_len) {
        return false;
    }

    var colon_idx: i64 = -1;
    var j: i64 = 0;
    while j < decoded_len {
        if decoded[j] == ':' {
            colon_idx = j;
            break;
        }
        j += 1;
    }
    if colon_idx <= 0 {
        return false;
    }

    let user_slice = decoded[0..colon_idx];
    if !valid_htpasswd_username(user_slice) {
        return false;
    }

    let pass_slice = decoded[(colon_idx + 1)..decoded_len];
    if !copy_to_bounded_u8(user_slice, user_out) {
        return false;
    }
    if !copy_to_bounded_pass(pass_slice, pass_out) {
        return false;
    }
    return true;
}

fn verify_htpasswd_credentials(
    entries: const HtpasswdEntry[:],
    bytes: const u8[:],
    username: const u8[:],
    password: const u8[:],
    dummy_ran: bool&
) -> bool {
    dummy_ran = false;
    var match_idx: i64 = -1;
    var i: i64 = 0;
    while i < entries.len {
        let e = entries[i];
        let name_end = e.username_off + e.username_len;
        if name_end <= bytes.len {
            let entry_name = bytes[e.username_off..name_end];
            if ct_bytes_eq(entry_name, username) && match_idx == -1 {
                match_idx = i;
            }
        }
        i += 1;
    }

    if match_idx == -1 {
        var dummy_out: u8[22] = [0; 22];
        apr1_hash(password, "sillydmy", dummy_out);
        dummy_ran = true;
        return false;
    }

    let matched = entries[match_idx];
    if matched.kind == BasicAuthHashKind.Apr1 {
        var computed: u8[22] = [0; 22];
        apr1_hash(password, matched.salt[0..matched.salt_len], computed);
        return ct_fixed_eq(computed[0..22], matched.digest[0..22]);
    }
    if matched.kind == BasicAuthHashKind.Sha1 {
        var ctx = Sha1State {
        };
        sha1_init(ctx);
        sha1_update(ctx, password);
        var computed: u8[20] = [0; 20];
        sha1_final(ctx, computed);
        return ct_fixed_eq(computed[0..20], matched.digest[0..20]);
    }
    return false;
}

fn evaluate_basic_auth(request: Request, auth: CompiledHtpasswd) -> BasicAuthDecision {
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

    var dummy_ran = false;
    if !verify_htpasswd_credentials(auth.store.entries, auth.store.names, user_buf, pass_buf, dummy_ran) {
        dec.outcome = BasicAuthOutcome.Challenge;
        dec.status = 401;
        return dec;
    }

    dec.outcome = BasicAuthOutcome.Allow;
    dec.status = 200;
    copy_to_bounded_u8(user_buf, dec.username);
    return dec;
}

fn write_basic_auth_response<A, S>(ctx: Context<A, S> & , decision: BasicAuthDecision, realm: const u8[:]) -> bool {
    if decision.outcome == BasicAuthOutcome.DenyHtPath {
        return respond_empty(ctx, 404) == ResponseError.None;
    }
    if decision.outcome == BasicAuthOutcome.Challenge {
        var hdr: u8[..544] = [];
        if !format_www_authenticate(realm, hdr) {
            return false;
        }
        if begin_response(ctx.response, 401) != ResponseError.None {
            return false;
        }
        if add_header(ctx.response, "WWW-Authenticate", hdr) != ResponseError.None {
            return false;
        }
        return prepare_response(ctx.response) == ResponseError.None;
    }
    return false;
}

fn copy_bounded_bytes(dst: u8[:], src: const u8[:]) -> i64 {
    let n = min(dst.len, src.len);
    for i in n {
        dst[i] = src[i];
    }
    return n;
}

fn set_authenticated_user<A, S>(ctx: Context<A, S> & , user: const u8[:], scheme: const u8[:]) {
    let offer .= ctx.informational_output;
    if offer {
        let ulen = min(user.len, 128);
        offer.auth_user.resize(ulen, 0);
        copy_bounded_bytes(offer.auth_user, user[..ulen]);
        let slen = min(scheme.len, 16);
        offer.auth_type.resize(slen, 0);
        copy_bounded_bytes(offer.auth_type, scheme[..slen]);
        let telem .= offer.access_telemetry_ref;
        if telem {
            telem.remote_user_bytes = copy_bounded_bytes(telem.remote_user, user);
        }
    }
    if (ctx.response.access_telemetry_mask & ACCESS_CAP_ENV_VARS) != 0 {
        set_log_env(ctx, "REMOTE_USER", user);
        set_log_env(ctx, "AUTH_TYPE", scheme);
    }
}

fn remote_user<A, S>(ctx: Context<A, S> & ) -> FieldValue {
    let offer .= ctx.informational_output;
    if offer && offer.auth_user.len > 0 {
        return FieldValue {
            present: true,
            value: offer.auth_user,
        };
    }
    return FieldValue {
        present: false,
        value: "",
    };
}

fn auth_type<A, S>(ctx: Context<A, S> & ) -> FieldValue {
    let offer .= ctx.informational_output;
    if offer && offer.auth_type.len > 0 {
        return FieldValue {
            present: true,
            value: offer.auth_type,
        };
    }
    return FieldValue {
        present: false,
        value: "",
    };
}

fn apply_basic_auth<A, S>(ctx: Context<A, S> & , auth: CompiledHtpasswd, realm: const u8[:]) -> BasicAuthOutcome {
    let decision = evaluate_basic_auth(ctx.request, auth);
    if decision.outcome == BasicAuthOutcome.Allow {
        set_authenticated_user(ctx, decision.username, "Basic");
    } else {
        write_basic_auth_response(ctx, decision, realm);
    }
    return decision.outcome;
}

fn apply_basic_auth_middleware<A, S>(ctx: Context<A, S> & , auth: CompiledHtpasswd, realm: const u8[:]) -> bool {
    return apply_basic_auth(ctx, auth, realm) != BasicAuthOutcome.Allow;
}
