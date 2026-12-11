namespace silly_client;

import silly from "../..";

import std;

import.forward_tokens;
import.request;
import.response;
import.types;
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
        if hop_header(header.name) || request_name_equal(header.name, "Authorization")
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
    let _ = emit_forwarding_headers(out, request, overrides, policy, accum);
    return out;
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
