namespace silly_client;

import silly from "../..";

import std;

import .header_forwarding;
import .proxy_target;
import .types;

enum LocationRewriteMode {
    Auto,
    Enabled,
    Disabled,
}

struct LocationRewriteOptions {
    mode: LocationRewriteMode = LocationRewriteMode.Auto,
    mount_prefix: const u8[:] = "",
    upstream_url: const u8[:] = "",
    public_scheme: const u8[:] = "",
    public_authority: const u8[:] = "",
}

struct LocationRewriteTarget {
    public_scheme: const u8[:] = "",
    public_authority: const u8[:] = "",
    mount_prefix: const u8[:] = "",
    upstream_url: const u8[:] = "",
    host_mode: ProxyHost = ProxyHost.Target,
    incoming_authority: const u8[:] = "",
}

struct LocationRewriteResult {
    rewritten: bool = false,
    value: u8[>..] = [],
}

struct ParsedLocationUrl {
    valid: bool = false,
    https: bool = false,
    host: const u8[:] = "",
    port: i64 = -1,
    path: const u8[:] = "/",
    suffix: const u8[:] = "",
}

struct ParsedAuthority {
    valid: bool = false,
    host: const u8[:] = "",
    port: i64 = -1,
}

fn default_scheme_port(https: bool) -> i64 {
    if https {
        return 443;
    }
    return 80;
}

fn lr_ascii_lower(byte: u8) -> u8 {
    if byte >= 'A' && byte <= 'Z' {
        return byte + 32;
    }
    return byte;
}

fn lr_ascii_equal_ci(left: u8[:], right: u8[:]) -> bool {
    if left.len != right.len {
        return false;
    }
    for index in left.len {
        if lr_ascii_lower(left[index]) != lr_ascii_lower(right[index]) {
            return false;
        }
    }
    return true;
}

fn lr_parse_strict_port(raw: u8[:]) -> i64 {
    let port = silly::parse_host_port(raw);
    return if port >= 1 {
        port
    } else {
        -1
    };
}

fn lr_no_ctl_or_space(value: u8[:]) -> bool {
    for byte in value {
        if byte <= 32 || byte == 127 {
            return false;
        }
    }
    return true;
}

fn lr_parse_authority(auth: const u8[:]) -> ParsedAuthority {
    let bad = ParsedAuthority {
    };
    if auth.len == 0 || !lr_no_ctl_or_space(auth) || find(auth, "@") >= 0 {
        return bad;
    }
    if auth[0] == '[' {
        let close = find(auth, "]");
        if close <= 1 || !silly::valid_ipv_six(auth[1..close]) {
            return bad;
        }
        var port: i64 = -1;
        if close + 1 < auth.len {
            if auth[close + 1] != ':' {
                return bad;
            }
            port = lr_parse_strict_port(auth[close + 2..]);
            if port < 0 {
                return bad;
            }
        }
        return ParsedAuthority {
            valid: true,
            host: auth[..close + 1],
            port: port,
        };
    }
    if find(auth, "]") >= 0 {
        return bad;
    }
    let colon = find(auth, ":");
    if colon < 0 {
        return ParsedAuthority {
            valid: true,
            host: auth,
            port: -1,
        };
    }
    let port = if colon > 0 {
        lr_parse_strict_port(auth[colon + 1..])
    } else {
        -1
    };
    if port < 0 {
        return bad;
    }
    return ParsedAuthority {
        valid: true,
        host: auth[..colon],
        port: port,
    };
}

fn lr_find_sep(tail: u8[:], include_slash: bool) -> i64 {
    for index in tail.len {
        let byte = tail[index];
        if byte == '?' || byte == '#' || (include_slash && byte == '/') {
            return index;
        }
    }
    return tail.len;
}

fn lr_parse_http_url(url: const u8[:]) -> ParsedLocationUrl {
    if url.len < 8 || !lr_no_ctl_or_space(url) {
        return ParsedLocationUrl {
        };
    }
    let https = lr_ascii_equal_ci(url[..8], "https://");
    if !https && !lr_ascii_equal_ci(url[..7], "http://") {
        return ParsedLocationUrl {
        };
    }
    let scheme_len: i64 = if https {
        8
    } else {
        7
    };
    let auth_end = scheme_len + lr_find_sep(url[scheme_len..], true);
    let auth = lr_parse_authority(url[scheme_len..auth_end]);
    if !auth.valid {
        return ParsedLocationUrl {
        };
    }
    let rest = url[auth_end..];
    let suffix_rel = lr_find_sep(rest, false);
    return ParsedLocationUrl {
        valid: true,
        https: https,
        host: auth.host,
        port: auth.port,
        path: if suffix_rel == 0 {
            "/"
        } else {
            rest[..suffix_rel]
        },
        suffix: rest[suffix_rel..],
    };
}

fn lr_parse_upstream_origin(url: const u8[:]) -> ParsedLocationUrl {
    let unix = parse_unix_backend_url(url);
    if unix.ok && unix.unix {
        let rest = url[unix.path_start..];
        let suffix_rel = lr_find_sep(rest, false);
        return ParsedLocationUrl {
            valid: true,
            https: unix.https,
            host: "localhost",
            port: default_scheme_port(unix.https),
            path: if suffix_rel == 0 {
                "/"
            } else {
                rest[..suffix_rel]
            },
            suffix: "",
        };
    }
    return lr_parse_http_url(url);
}

fn lr_parse_v4_group(group: u8[:], words: u16[8], word_idx: i64) -> bool {
    var octets: u8[4] = [0, 0, 0, 0];
    var start: i64 = 0;
    var count: i64 = 0;
    for end in group.len + 1 {
        if end < group.len && group[end] != '.' {
            continue;
        }
        var num: i64 = 0;
        for byte in group[start..end] {
            num = num * 10 + (byte - '0');
        }
        octets[count] = num as u8;
        count += 1;
        start = end + 1;
    }
    words[word_idx] = ((octets[0] as u16) << 8) | octets[1];
    words[word_idx + 1] = ((octets[2] as u16) << 8) | octets[3];
    return count == 4;
}

fn lr_parse_v6_side(side: u8[:], words: u16[8], count_out: i64&) -> bool {
    var count: i64 = 0;
    var start: i64 = 0;
    if side.len == 0 {
        count_out = 0;
        return true;
    }
    for end in side.len + 1 {
        if end < side.len && side[end] != ':' {
            continue;
        }
        let seg = side[start..end];
        if find(seg, ".") >= 0 {
            if !lr_parse_v4_group(seg, words, count) {
                return false;
            }
            count += 2;
        } else {
            var val: u16 = 0;
            for byte in seg {
                let nib = if byte >= '0' && byte <= '9' {
                    byte - '0'
                } else if byte >= 'a' && byte <= 'f' {
                    10 + byte - 'a'
                } else {
                    10 + byte - 'A'
                };
                val = (val << 4) | nib;
            }
            words[count] = val;
            count += 1;
        }
        start = end + 1;
    }
    count_out = count;
    return true;
}

fn lr_parse_ipv6_bytes(literal: u8[:], out: u8[16]) -> bool {
    if !silly::valid_ipv_six(literal) {
        return false;
    }
    var left_words: u16[8] = [0, 0, 0, 0, 0, 0, 0, 0];
    var right_words: u16[8] = [0, 0, 0, 0, 0, 0, 0, 0];
    var left_count: i64 = 0;
    var right_count: i64 = 0;
    let dcolon = find(literal, "::");
    if dcolon < 0 {
        if !lr_parse_v6_side(literal, left_words, left_count) {
            return false;
        }
    } else if !lr_parse_v6_side(literal[..dcolon], left_words, left_count)
        || !lr_parse_v6_side(literal[dcolon + 2..], right_words, right_count) {
            return false;
    }
    for index in 16 {
        out[index] = 0;
    }
    for i in left_count {
        out[i * 2] = (left_words[i] >> 8) as u8;
        out[i * 2 + 1] = (left_words[i] & 0xff) as u8;
    }
    let right_base = 8 - right_count;
    for i in right_count {
        out[(right_base + i) * 2] = (right_words[i] >> 8) as u8;
        out[(right_base + i) * 2 + 1] = (right_words[i] & 0xff) as u8;
    }
    return true;
}

fn lr_hosts_equal(left: u8[:], right: u8[:]) -> bool {
    if left.len == 0 || right.len == 0 {
        return false;
    }
    if left[0] == '[' && right[0] == '[' {
        if left[left.len - 1] != ']' || right[right.len - 1] != ']' {
            return false;
        }
        var a: u8[16] = [0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0];
        var b: u8[16] = [0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0];
        if !lr_parse_ipv6_bytes(left[1..left.len - 1], a)
            || !lr_parse_ipv6_bytes(right[1..right.len - 1], b) {
                return false;
        }
        for i in 16 {
            if a[i] != b[i] {
                return false;
            }
        }
        return true;
    }
    if left[0] == '[' || right[0] == '[' {
        return false;
    }
    let l = if left.len > 1 && left[left.len - 1] == '.' {
        left[..left.len - 1]
    } else {
        left
    };
    let r = if right.len > 1 && right[right.len - 1] == '.' {
        right[..right.len - 1]
    } else {
        right
    };
    return lr_ascii_equal_ci(l, r);
}

fn lr_origin_matches(loc: ParsedLocationUrl, up: ParsedLocationUrl, target: LocationRewriteTarget) -> bool {
    if loc.https != up.https {
        return false;
    }
    let def_port = default_scheme_port(up.https);
    let loc_port = if loc.port > 0 {
        loc.port
    } else {
        def_port
    };
    let up_port = if up.port > 0 {
        up.port
    } else {
        def_port
    };
    if lr_hosts_equal(loc.host, up.host) && loc_port == up_port {
        return true;
    }
    if target.host_mode != ProxyHost.Target && target.incoming_authority.len > 0 {
        let fwd = lr_parse_authority(target.incoming_authority);
        if fwd.valid && lr_hosts_equal(loc.host, fwd.host) {
            let fwd_port = if fwd.port > 0 {
                fwd.port
            } else {
                def_port
            };
            if loc_port == fwd_port || loc_port == def_port {
                return true;
            }
        }
    }
    return false;
}

fn lr_path_matches_prefix(loc_path: u8[:], up_path: u8[:]) -> bool {
    if !starts_with(loc_path, up_path) {
        return false;
    }
    if up_path[up_path.len - 1] == '/' {
        return true;
    }
    return loc_path.len == up_path.len || loc_path[up_path.len] == '/';
}

fn lr_append_joined_path(out: u8[>..]&, mount: u8[:], up_path: u8[:], loc_path: u8[:]) {
    let rem = loc_path[up_path.len..];
    if up_path[up_path.len - 1] == '/' {
        out.append(mount);
        if mount.len == 0 || mount[mount.len - 1] != '/' {
            out.push('/');
        }
        out.append(if rem.len > 0 && rem[0] == '/' {
            rem[1..]
        } else {
            rem
        });
        return;
    }
    if rem.len == 0 {
        out.append(if mount.len == 0 {
            "/"
        } else {
            mount
        });
        return;
    }
    if mount.len > 0 && mount[mount.len - 1] == '/' {
        out.append(mount[..mount.len - 1]);
    } else {
        out.append(mount);
    }
    out.append(rem);
}

fn lr_valid_public_scheme(scheme: u8[:]) -> bool {
    return lr_ascii_equal_ci(scheme, "http") || lr_ascii_equal_ci(scheme, "https");
}

fn rewrite_location_into(out: u8[>..]&, location: const u8[:], target: LocationRewriteTarget) -> bool {
    if target.public_authority.len == 0 || !lr_valid_public_scheme(target.public_scheme) {
        return false;
    }
    let loc = lr_parse_http_url(location);
    if !loc.valid {
        return false;
    }
    let up = lr_parse_upstream_origin(target.upstream_url);
    if !up.valid || !lr_origin_matches(loc, up, target) || !lr_path_matches_prefix(loc.path, up.path) {
        return false;
    }
    for byte in target.public_scheme {
        out.push(lr_ascii_lower(byte));
    }
    out.append("://");
    out.append(target.public_authority);
    lr_append_joined_path(out, target.mount_prefix, up.path, loc.path);
    out.append(loc.suffix);
    return true;
}

fn rewrite_location(location: const u8[:], target: LocationRewriteTarget) -> LocationRewriteResult {
    var out: u8[>..] = [];
    let ok = rewrite_location_into(out, location, target);
    if !ok {
        out.append(location);
    }
    return LocationRewriteResult {
        rewritten: ok,
        value: out,
    };
}

fn has_location_header(fields: silly::HeaderField[:], bytes: u8[:]) -> bool {
    for field in fields {
        if field.name_bytes == 8
            && lr_ascii_equal_ci(bytes[field.name_start..field.name_start + 8], "location") {
                return true;
        }
    }
    return false;
}

fn rewrite_response_locations(forwarded: ForwardHeaders&, target: LocationRewriteTarget) -> ClientError {
    var rebuilt = ForwardHeaders {
    };
    var any_rewritten = false;
    var tmp: u8[>..] = [];
    for index in forwarded.fields.len {
        let h = forward_header(forwarded, index);
        if h.name.len == 8 && lr_ascii_equal_ci(h.name, "location") {
            tmp.clear();
            if rewrite_location_into(tmp, h.value, target) {
                any_rewritten = true;
                if !append_forward_header(rebuilt, h.name, tmp) {
                    forwarded.error = rebuilt.error;
                    return rebuilt.error;
                }
                continue;
            }
        }
        if !append_forward_header(rebuilt, h.name, h.value) {
            forwarded.error = rebuilt.error;
            return rebuilt.error;
        }
    }
    if !any_rewritten {
        return ClientError.None;
    }
    forwarded.fields.clear();
    forwarded.fields.append(rebuilt.fields);
    forwarded.bytes.clear();
    forwarded.bytes.append(rebuilt.bytes);
    return ClientError.None;
}
