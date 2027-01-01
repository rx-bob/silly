namespace silly;

import src.http.core.http_headers;
import src.http.core.http_host;
import src.http.parser.http_head_types;
import src.http.parser.http_request_line;
import src.http2.hpack.table;
import src.request.headers.header_index;
import src.request.headers.headers;

struct H2RequestHead {
    parsed: ParsedHead = ParsedHead {
    },
    has_length: bool = false,
    protocol: const u8[:] = "",
}

fn h2_forbidden_field(name: u8[:]) -> bool {
    return name == "connection" || name == "proxy-connection" || name == "keep-alive"
        || name == "transfer-encoding" || name == "upgrade";
}

fn h2_regular_field_valid(name: u8[:], value: u8[:]) -> bool {
    if !valid_header_name(name) || !valid_header_value(value) || h2_forbidden_field(name) {
        return false;
    }
    for byte in name {
        if byte >= 'A' && byte <= 'Z' {
            return false;
        }
    }
    if value.len > 0 && (value[0] == ' ' || value[0] == '\t'
        || value[value.len - 1] == ' ' || value[value.len - 1] == '\t') {
            return false;
    }
    return name != "te" || header_name_equal(value, "trailers");
}

fn h2_field_view(decoded: const hpack::HpackFields&, field: hpack::HpackField) -> HeaderView {
    return HeaderView {
        name: decoded.bytes[field.name_offset..field.name_offset + field.name_length],
        value: decoded.bytes[field.value_offset..field.value_offset + field.value_length],
    };
}

struct H2PseudoFields {
    parsed: ParsedHead = ParsedHead {
    },
    method: bool = false,
    path: bool = false,
    scheme: bool = false,
    authority: bool = false,
    protocol: bool = false,
    protocol_value: const u8[:] = "",
}

fn h2_add_pseudo(pseudo: H2PseudoFields&, view: HeaderView, enable_connect_protocol: bool = false) -> bool {
    if !valid_header_value(view.value) {
        return false;
    }
    if view.name == ":method" && !pseudo.method {
        pseudo.method = true;
        pseudo.parsed.method = view.value;
    } else if view.name == ":path" && !pseudo.path {
        pseudo.path = true;
        pseudo.parsed.target = view.value;
    } else if view.name == ":scheme" && !pseudo.scheme {
        pseudo.scheme = true;
        if view.value == "https" {
            pseudo.parsed.target_scheme = TargetScheme.Https;
        } else if view.value == "http" {
            pseudo.parsed.target_scheme = TargetScheme.Http;
        } else {
            return false;
        }
    } else if view.name == ":authority" && !pseudo.authority && valid_host(view.value) {
        pseudo.authority = true;
        pseudo.parsed.authority = view.value;
    } else if view.name == ":protocol" && !pseudo.protocol && enable_connect_protocol
        && valid_header_name(view.value) {
            pseudo.protocol = true;
            pseudo.protocol_value = view.value;
    } else {
        return false;
    }
    return true;
}

fn h2_request_head(decoded: const hpack::HpackFields&, enable_connect_protocol: bool = false) -> H2RequestHead {
    var pseudo = H2PseudoFields {
    };
    var regular = false;
    var framing = FramingFields {
    };
    for &field in decoded.fields {
        let view = h2_field_view(decoded, field);
        if view.name.len > 0 && view.name[0] == ':' {
            if regular || !h2_add_pseudo(pseudo, view, enable_connect_protocol) {
                return H2RequestHead {
                };
            }
        } else {
            regular = true;
            if !h2_regular_field_valid(view.name, view.value)
                || framing_field(framing, view) != HeadResult.Complete {
                    return H2RequestHead {
                    };
            }
        }
    }
    return h2_finish_pseudo(pseudo, framing, decoded.bytes.len, enable_connect_protocol);
}

fn h2_finish_pseudo(pseudo: H2PseudoFields, framing: FramingFields, head_bytes: i64,
    enable_connect_protocol: bool = false) -> H2RequestHead {
        var parsed = pseudo.parsed;
        if !pseudo.method || !valid_header_name(parsed.method) {
            return H2RequestHead {
            };
        }
        if pseudo.authority && framing.host_count > 0 && !header_name_equal(parsed.authority, framing.host) {
            return H2RequestHead {
            };
        }
        parsed.host = if pseudo.authority {
            parsed.authority
        } else {
            framing.host
        };
        if parsed.host.len == 0 {
            return H2RequestHead {
            };
        }
        if parsed.method == "CONNECT" {
            if pseudo.protocol {
                if !enable_connect_protocol || !pseudo.scheme || !pseudo.authority || !pseudo.path
                    || parsed.target.len == 0 || (parsed.target[0] != '/' && parsed.target != "*")
                    || !valid_target_bytes(parsed.target) {
                        return H2RequestHead {
                        };
                }
                parsed.target_form = TargetForm.Origin;
                parsed.result = validate_target_path(parsed.target);
            } else {
                if !pseudo.authority || pseudo.scheme || pseudo.path || framing.length_seen
                    || !target_has_port(parsed.authority) {
                        return H2RequestHead {
                        };
                }
                parsed.target = parsed.authority;
                parsed.target_form = TargetForm.Authority;
                parsed.result = validate_target(parsed);
            }
        } else if pseudo.protocol || !pseudo.scheme || !pseudo.path || parsed.target.len == 0
            || (parsed.target[0] != '/' && parsed.target != "*") {
                return H2RequestHead {
                };
        } else {
            parsed.result = validate_target(parsed);
        }
        parsed.http_minor = 2;
        parsed.content_length = framing.length;
        parsed.framing = if framing.length_seen {
            BodyFraming.Fixed
        } else {
            BodyFraming.None
        };
        parsed.head_bytes = head_bytes;
        return H2RequestHead {
            parsed: parsed,
            has_length: framing.length_seen,
            protocol: pseudo.protocol_value,
        };
    }

fn h2_request_trailers(decoded: const hpack::HpackFields&) -> bool {
    for &field in decoded.fields {
        let view = h2_field_view(decoded, field);
        if !h2_regular_field_valid(view.name, view.value) || view.name == "content-length"
            || view.name == "host" || view.name == "authorization" || view.name == "proxy-authorization"
            || view.name == "te" {
                return false;
        }
    }
    return true;
}

fn h2_request_views(decoded: const hpack::HpackFields&, parsed: ParsedHead,
    cookie: u8[>..]&, fields: HeaderView[>..]&) {
        var host = false;
        var cookies = 0;
        for &field in decoded.fields {
            let view = h2_field_view(decoded, field);
            if view.name[0] == ':' {
                continue;
            }
            if view.name == "cookie" {
                if cookies > 0 {
                    cookie.append("; ");
                }
                cookie.append(view.value);
                cookies += 1;
                continue;
            }
            if view.name == "host" {
                host = true;
            }
            fields.push(view);
        }
        if !host {
            fields.push(HeaderView {
                name: "host",
                value: parsed.host
            });
        }
        if cookies > 0 {
            fields.push(HeaderView {
                name: "cookie",
                value: cookie
            });
        }
    }

fn h2_request_index(views: HeaderView[:]) -> HeaderIndexEntry[>..] {
    var index: HeaderIndexEntry[>..] = [];
    for field in views.len {
        index_header(index, views, field, HeaderField {
            name_start: 0,
            name_bytes: 0,
            value_start: 0,
            value_bytes: 0,
        });
    }
    return index;
}
