namespace silly_client;

import silly from "../..";

import std;

import .forward_tokens;
import .request;
import .response;
import .types;
import silly;

enum ProxyAuthorization {
    None,
    Incoming,
    Override
}
enum ProxyHost {
    Target,
    Incoming,
    Override
}
struct ForwardPolicy {
    authorization: ProxyAuthorization = ProxyAuthorization.None,
    authorization_value: const u8[:] = "",
    host: ProxyHost = ProxyHost.Target,
    host_value: const u8[:] = "",
    decoding: ContentDecoding = ContentDecoding.Raw,
    emit_via_header: bool = false,
    emit_x_forwarded_headers: bool = false,
    preserve_x_forwarded_proto: bool = true,
    client_addr: silly::PeerAddress = silly::PeerAddress {
    },
    route_header_rules: silly::HeaderRewriteProgram = silly::HeaderRewriteProgram {
    },
    header_rules: silly::HeaderRewriteProgram = silly::HeaderRewriteProgram {
    },
}

struct ForwardingAccum {
    via: u8[..4096] = [],
    xff: u8[..4096] = [],
    saw_xfp: bool = false,
}
struct ForwardHeaders {
    error: ClientError = ClientError.None,
    connection_close: bool = false,
    fields: silly::HeaderField[..128] = [],
    bytes: u8[..16384] = [],
}

fn append_forward_header(out: ForwardHeaders&, name: u8[:], value: u8[:]) -> bool {
    if !request_token(name) || !silly::valid_header_value(value) {
        out.error = ClientError.Invalid;
        return false;
    }
    if out.fields.len == out.fields.cap || name.len > out.bytes.cap - out.bytes.len
        || value.len > out.bytes.cap - out.bytes.len - name.len {
            out.error = ClientError.Limit;
            return false;
    }
    out.fields.push(silly::HeaderField {
        name_start: out.bytes.len,
        name_bytes: name.len,
        value_start: out.bytes.len + name.len,
        value_bytes: value.len
    });
    out.bytes.append(name);
    out.bytes.append(value);
    return true;
}

fn forward_header(out: ForwardHeaders&, index: i64) -> RequestHeader {
    let field = silly::header_view(out.fields, out.bytes, index);
    return RequestHeader {
        name: field.name,
        value: field.value
    };
}

fn overridden(headers: RequestHeader[:], name: u8[:]) -> bool {
    for header in headers {
        if request_name_equal(header.name, name) {
            return true;
        }
    }
    return false;
}

fn append_coalesced_value(buf: u8[..4096]&, value: u8[:]) -> bool {
    let sep: i64 = if buf.len > 0 {
        2
    } else {
        0
    };
    if sep > buf.cap - buf.len || value.len > buf.cap - buf.len - sep {
        return false;
    }
    if sep > 0 {
        buf.append(", ");
    }
    buf.append(value);
    return true;
}

fn append_via_entry(buf: u8[..4096]&, request: const silly::Request&) -> bool {
    let proto = match request.http_version {
        Http10 => "1.0 ",
        Http11 => "1.1 ",
        Http2 => "2 ",
        Http3 => "3 ",
    };
    let host_header = silly::header(request, "Host");
    let host = if host_header.present && host_header.value.len > 0 {
        host_header.value
    } else if request.host.len > 0 {
        request.host
    } else {
        "-"
    };
    let sep: i64 = if buf.len > 0 {
        2
    } else {
        0
    };
    if sep > buf.cap - buf.len || proto.len > buf.cap - buf.len - sep
        || host.len > buf.cap - buf.len - sep - proto.len {
            return false;
    }
    if sep > 0 {
        buf.append(", ");
    }
    buf.append(proto);
    buf.append(host);
    return true;
}

fn append_xff_entry(buf: u8[..4096]&, addr: silly::PeerAddress) -> bool {
    if (addr.family != silly::PeerFamily.Ipv4 && addr.family != silly::PeerFamily.Ipv6)
        || addr.text.len == 0 {
            return true;
    }
    return append_coalesced_value(buf, addr.text);
}

fn emit_forwarding_headers(out: ForwardHeaders&, request: const silly::Request&,
    overrides: RequestHeader[:], policy: ForwardPolicy, accum: ForwardingAccum&) -> bool {
        if policy.emit_via_header && !overridden(overrides, "Via") {
            if !append_via_entry(accum.via, request) {
                out.error = ClientError.Limit;
                return false;
            }
            if !append_forward_header(out, "Via", accum.via) {
                return false;
            }
        }
        if policy.emit_x_forwarded_headers && !overridden(overrides, "X-Forwarded-For") {
            let peer = if policy.client_addr.origin != silly::PeerOrigin.None {
                policy.client_addr
            } else {
                request.client_addr
            };
            if !append_xff_entry(accum.xff, peer) {
                out.error = ClientError.Limit;
                return false;
            }
            if accum.xff.len > 0 && !append_forward_header(out, "X-Forwarded-For", accum.xff) {
                return false;
            }
        }
        if policy.emit_x_forwarded_headers && !overridden(overrides, "X-Forwarded-Proto")
            && (!policy.preserve_x_forwarded_proto || !accum.saw_xfp) {
                let proto = if request.tls {
                    "https"
                } else {
                    "http"
                };
                if !append_forward_header(out, "X-Forwarded-Proto", proto) {
                    return false;
                }
        }
        return true;
    }

fn collect_incoming_headers(out: ForwardHeaders&, incoming: RequestHeader[:],
    overrides: RequestHeader[:], tokens: ConnectionTokens, policy: ForwardPolicy,
    accum: ForwardingAccum&) -> bool {
        let want_via = policy.emit_via_header && !overridden(overrides, "Via");
        let want_xff = policy.emit_x_forwarded_headers && !overridden(overrides, "X-Forwarded-For");
        var authorization_count: i64 = 0;
        for field in incoming {
            if hop_header(field.name) || connection_token(tokens, field.name) || overridden(overrides, field.name) {
                continue;
            }
            if want_via && request_name_equal(field.name, "Via") {
                if !append_coalesced_value(accum.via, field.value) {
                    out.error = ClientError.Limit;
                    return false;
                }
                continue;
            }
            if want_xff && request_name_equal(field.name, "X-Forwarded-For") {
                if !append_coalesced_value(accum.xff, field.value) {
                    out.error = ClientError.Limit;
                    return false;
                }
                continue;
            }
            if request_name_equal(field.name, "X-Forwarded-Proto") {
                if !policy.preserve_x_forwarded_proto {
                    continue;
                }
                accum.saw_xfp = true;
            }
            if request_name_equal(field.name, "Authorization") {
                if policy.authorization != ProxyAuthorization.Incoming {
                    continue;
                }
                authorization_count += 1;
                if authorization_count > 1 {
                    out.error = ClientError.Invalid;
                    return false;
                }
            }
            if request_name_equal(field.name, "Host") && policy.host != ProxyHost.Incoming {
                continue;
            }
            if request_name_equal(field.name, "Accept-Encoding") && policy.decoding == ContentDecoding.Automatic {
                continue;
            }
            if !append_forward_header(out, field.name, field.value) {
                return false;
            }
        }
        return true;
    }

fn forward_request_headers(request: const silly::Request&, overrides: RequestHeader[:],
    policy: ForwardPolicy = ForwardPolicy {
    }) -> ForwardHeaders {
        var out = ForwardHeaders {
        };
        if request.headers.len > 128 || overrides.len > 128 {
            out.error = ClientError.Limit;
            return out;
        }
        var incoming: RequestHeader[..128] = [];
        for field in request.headers {
            incoming.push(RequestHeader {
                name: field.name,
                value: field.value
            });
        }
        let tokens = connection_tokens(incoming);
        if tokens.error != ClientError.None {
            out.error = tokens.error;
            return out;
        }
        for header in overrides {
            if hop_header(header.name) || connection_token(tokens, header.name)
                || request_name_equal(header.name, "Authorization")
                || request_name_equal(header.name, "Host") || !request_header_valid(header, policy.decoding) {
                    out.error = ClientError.Invalid;
                    return out;
            }
        }
        var accum = ForwardingAccum {
        };
        if !collect_incoming_headers(out, incoming, overrides, tokens, policy, accum) {
            return out;
        }
        for header in overrides {
            if !connection_token(tokens, header.name) && !append_forward_header(out, header.name, header.value) {
                return out;
            }
        }
        if policy.authorization == ProxyAuthorization.Override
            && !append_forward_header(out, "Authorization", policy.authorization_value) {
                return out;
        }
        if policy.host == ProxyHost.Override {
            if policy.host_value.len == 0 {
                out.error = ClientError.Invalid;
                return out;
            }
            append_forward_header(out, "Host", policy.host_value);
        }
        if !emit_forwarding_headers(out, request, overrides, policy, accum) {
            return out;
        }
        if policy.route_header_rules.commands.len == 0 && policy.header_rules.commands.len == 0 {
            return out;
        }
        apply_upstream_header_rules(out, tokens, policy);
        return out;
    }

fn upstream_name_dynamically_blocked(name: u8[:], tokens: ConnectionTokens,
    decoding: ContentDecoding) -> bool {
        return connection_token(tokens, name)
            || (decoding == ContentDecoding.Automatic && request_name_equal(name, "Accept-Encoding"));
    }

fn upstream_token_list_dynamically_blocked(names: u8[:], tokens: ConnectionTokens,
    decoding: ContentDecoding) -> bool {
        if names.len == 0 {
            return false;
        }
        var start: i64 = 0;
        for end in names.len + 1 {
            if end < names.len && names[end] != ',' {
                continue;
            }
            if upstream_name_dynamically_blocked(names[start..end], tokens, decoding) {
                return true;
            }
            start = end + 1;
        }
        return false;
    }

fn upstream_program_dynamic_valid(program: silly::HeaderRewriteProgram,
    tokens: ConnectionTokens, decoding: ContentDecoding) -> bool {
        for command in program.commands {
            if command.name_start < 0 || command.name_bytes < 0
                || command.name_start > program.bytes.len
                || command.name_bytes > program.bytes.len - command.name_start {
                    return false;
            }
            if command.operation == silly::HeaderRewrite.CookieUnset
                || command.operation == silly::HeaderRewrite.CookieUnsetUnless {
                    continue;
            }
            let name = program.bytes[command.name_start..command.name_start + command.name_bytes];
            let blocked = if command.operation == silly::HeaderRewrite.UnsetUnless {
                upstream_token_list_dynamically_blocked(name, tokens, decoding)
            } else {
                upstream_name_dynamically_blocked(name, tokens, decoding)
            };
            if blocked {
                return false;
            }
        }
        return true;
    }

fn map_rewrite_error(err: silly::ResponseError) -> ClientError {
    return match err {
        None => ClientError.None,
        HeaderCountLimit => ClientError.Limit,
        HeaderBytesLimit => ClientError.Limit,
        _ => ClientError.Invalid,
    };
}

fn run_upstream_program_stage(stage: silly::HeaderRewriteStage&, fields: silly::HeaderField[:],
    bytes: u8[:], program: silly::HeaderRewriteProgram, limits: silly::Limits) -> ClientError {
        var work = silly::HeaderRewriteWork {
            limits: limits,
            trailer_count: 0,
            ..
        };
        let staged = silly::rewrite_stage_input(work, fields, bytes);
        if staged != silly::ResponseError.None {
            return map_rewrite_error(staged);
        }
        let sources = silly::HeaderRewriteSources {
            input: bytes,
            plan: program.bytes,
        };
        let ran = silly::rewrite_run(work, sources, program.commands, silly::HeaderRewritePolicy.UpstreamRequest);
        if ran != silly::ResponseError.None {
            return map_rewrite_error(ran);
        }
        let captured = silly::rewrite_capture(stage, work, sources);
        return map_rewrite_error(captured);
    }

fn apply_upstream_header_rules(out: ForwardHeaders&, tokens: ConnectionTokens, policy: ForwardPolicy) {
    if !upstream_program_dynamic_valid(policy.route_header_rules, tokens, policy.decoding)
        || !upstream_program_dynamic_valid(policy.header_rules, tokens, policy.decoding) {
            out.error = ClientError.Invalid;
            return;
    }
    let limits = silly::Limits {
        header_count_max: 128,
        header_bytes_max: 16384,
        header_line_bytes_max: 16388,
        ..
    };
    var cur_fields: silly::HeaderField[>..] = [];
    cur_fields.append(out.fields);
    var cur_bytes: u8[>..] = [];
    cur_bytes.append(out.bytes);
    if policy.route_header_rules.commands.len > 0 {
        var stage = silly::HeaderRewriteStage {
            limits: limits,
            trailer_count: 0,
            ..
        };
        let err = run_upstream_program_stage(stage, cur_fields, cur_bytes, policy.route_header_rules, limits);
        if err != ClientError.None {
            out.error = err;
            return;
        }
        cur_fields.clear();
        cur_fields.append(stage.fields);
        cur_bytes.clear();
        cur_bytes.append(stage.bytes);
    }
    if policy.header_rules.commands.len > 0 {
        var stage = silly::HeaderRewriteStage {
            limits: limits,
            trailer_count: 0,
            ..
        };
        let err = run_upstream_program_stage(stage, cur_fields, cur_bytes, policy.header_rules, limits);
        if err != ClientError.None {
            out.error = err;
            return;
        }
        cur_fields.clear();
        cur_fields.append(stage.fields);
        cur_bytes.clear();
        cur_bytes.append(stage.bytes);
    }
    out.fields.clear();
    out.fields.append(cur_fields);
    out.bytes.clear();
    out.bytes.append(cur_bytes);
}

fn forward_response_headers(head: ClientResponse&) -> ForwardHeaders {
    var out = ForwardHeaders {
    };
    if !head.ok || !head.ready {
        out.error = if head.ok {
            ClientError.Invalid
        } else {
            head.error
        };
        return out;
    }
    var incoming: RequestHeader[..128] = [];
    for index in head.fields.len {
        let offsets = head.fields[index];
        if !silly::valid_response_offsets(silly::HeaderField {
            name_start: offsets.name_start,
            name_bytes: offsets.name_bytes,
            value_start: offsets.value_start,
            value_bytes: offsets.value_bytes
        }, head.bytes.len) {
            out.error = ClientError.Invalid;
            return out;
        }
        let field = response_header(head, index);
        incoming.push(RequestHeader {
            name: field.name,
            value: field.value
        });
    }
    let tokens = connection_tokens(incoming);
    if tokens.error != ClientError.None {
        out.error = tokens.error;
        return out;
    }
    out.connection_close = connection_token(tokens, "close");
    for field in incoming {
        if !hop_header(field.name) && !connection_token(tokens, field.name)
            && !append_forward_header(out, field.name, field.value) {
                return out;
        }
    }
    return out;
}
