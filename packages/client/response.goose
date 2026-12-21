namespace silly_client;

import silly from "../..";

import std;

import .decoding;
import .errors;
import .forward_tokens;
import .http2_policy;
import .native;
import .request;
import .transport;
import .types;

enum ResponseKind {
    Final,
    Redirect,
    Bodyless,
}
struct ResponseHeaderField {
    name_start: i64,
    name_bytes: i64,
    value_start: i64,
    value_bytes: i64,
}
struct ResponseHeaderView {
    name: const u8[:],
    value: const u8[:],
}
struct HeaderValue {
    present: bool = false,
    value: const u8[:] = "",
}
struct ClientResponse {
    ok: bool = true,
    ready: bool = false,
    error: ClientError = ClientError.None,
    status_code: i32 = 0,
    interim_count: i64 = 0,
    informational_pending: i64 = 0,
    decoded: bool = false,
    bodyless: bool = false,
    trailer_announced: bool = false,
    kind: ResponseKind = ResponseKind.Final,
    fields: ResponseHeaderField[..128] = [],
    bytes: u8[..16384] = [],
}
struct ClientTrailers {
    ok: bool = true,
    ready: bool = false,
    error: ClientError = ClientError.None,
    fields: ResponseHeaderField[..128] = [],
    bytes: u8[..16384] = [],
}
struct ResponseRawFacts {
    transfer_coded: bool = false,
    trailer_announced: bool = false,
}

fn redirect_status(status: i32) -> bool {
    return status == 301 || status == 302 || status == 303 || status == 307 || status == 308;
}

recursive fn response(request: ClientRequest) -> ClientResponse {
    if (request.token & H3_TOKEN_BIT) != 0 {
        return h3_response(request);
    }
    var facts: i64[5] = [0; 5];
    let result = silly_client_response(request.epoch, request.token, facts);
    if result < 0 {
        return response_error(client_error(-result));
    }
    if facts[0] == 0 {
        let pending = snapshot(request);
        if !pending.ok {
            return response_error(pending.error);
        }
        if pending.status == ClientStatus.Queued || pending.status == ClientStatus.Active {
            return ClientResponse {
                interim_count: facts[1],
                informational_pending: pending.informational_pending,
                ..
            };
        }
        let refreshed = silly_client_response(request.epoch, request.token, facts);
        if refreshed < 0 {
            return response_error(client_error(-refreshed));
        }
        if facts[0] == 0 {
            return response_error(if pending.error != ClientError.None {
                pending.error
            } else {
                ClientError.Protocol
            }, facts[4]);
        }
    }
    var raw: u8[16384] = [0; 16384];
    let copied = headers(request, raw);
    if !copied.ok {
        return response_error(copied.error, facts[4]);
    }
    let state = snapshot(request);
    if !state.ok {
        return response_error(state.error);
    }
    var head = parse_client_response(raw[..copied.count], state.status_code, facts[2] != 0, facts[3] != 0);
    head.interim_count = facts[1];
    head.informational_pending = state.informational_pending;
    return head;
}

fn response_error(error: ClientError, informational_pending: i64 = 0) -> ClientResponse {
    return ClientResponse {
        ok: false,
        error: error,
        informational_pending: informational_pending,
        ..
    };
}

fn response_header_value(value: u8[:]) -> bool {
    for byte in value {
        if (byte < 32 && byte != '\t') || byte == 127 {
            return false;
        }
    }
    return true;
}

fn append_response_field(head: ClientResponse&, line: u8[:], transfer_coded: bool,
    informational: bool = false) -> ClientError {
        let colon = find(line, ":");
        if colon <= 0 || !request_token(line[..colon]) {
            return ClientError.Protocol;
        }
        var start = colon + 1;
        var end = line.len;
        while start < end && (line[start] == ' ' || line[start] == '\t') {
            start += 1;
        }
        while end > start && (line[end - 1] == ' ' || line[end - 1] == '\t') {
            end -= 1;
        }
        let value = line[start..end];
        if !response_header_value(value) {
            return ClientError.Protocol;
        }
        if !informational && !decoded_response_field(line[..colon], head.decoded, head.bodyless, transfer_coded) {
            return ClientError.None;
        }
        if head.fields.len >= head.fields.cap || colon > head.bytes.cap - head.bytes.len
            || value.len > head.bytes.cap - head.bytes.len - colon {
                return ClientError.Limit;
        }
        head.fields.push(ResponseHeaderField {
            name_start: head.bytes.len,
            name_bytes: colon,
            value_start: head.bytes.len + colon,
            value_bytes: value.len,
        });
        head.bytes.append(line[..colon]);
        head.bytes.append(value);
        return ClientError.None;
    }

fn response_status_line(line: u8[:], status: i32) -> bool {
    if status < 100 || status > 599 {
        return false;
    }
    let code = parse_status_line_code(line);
    return code == status && response_header_value(line);
}

fn response_raw_facts(raw: u8[:]) -> ResponseRawFacts {
    var facts = ResponseRawFacts {
    };
    var at: i64 = 0;
    while at < raw.len {
        let relative = find(raw[at..], "\r\n");
        if relative <= 0 {
            return facts;
        }
        let line = raw[at..at + relative];
        let colon = find(line, ":");
        if colon > 0 {
            if response_name_equal(line[..colon], "Transfer-Encoding") {
                facts.transfer_coded = true;
            } else if response_name_equal(line[..colon], "Trailer") {
                facts.trailer_announced = true;
            }
        }
        at += relative + 2;
    }
    return facts;
}

fn parse_client_response(raw: u8[:], status: i32, decoded: bool = false,
    bodyless: bool = false, informational: bool = false) -> ClientResponse {
        if informational {
            if status < 100 || status == 101 || status >= 200 {
                return response_error(ClientError.Protocol);
            }
        } else if status < 200 {
            return response_error(ClientError.Protocol);
        }
        if raw.len > 16384 {
            return response_error(ClientError.Limit);
        }
        let first = find(raw, "\r\n");
        if first < 0 || !response_status_line(raw[..first], status) {
            return response_error(ClientError.Protocol);
        }
        var head = ClientResponse {
            ready: true,
            status_code: status,
            decoded: decoded,
            bodyless: bodyless,
            kind: if redirect_status(status) {
                ResponseKind.Redirect
            } else if bodyless {
                ResponseKind.Bodyless
            } else {
                ResponseKind.Final
            },
            ..
        };
        let raw_facts = if informational {
            ResponseRawFacts {
            }
        } else {
            response_raw_facts(raw)
        };
        head.trailer_announced = raw_facts.trailer_announced;
        var at = first + 2;
        var count: i64 = 0;
        while at < raw.len {
            let relative = find(raw[at..], "\r\n");
            if relative < 0 {
                return response_error(ClientError.Protocol);
            }
            let end = at + relative;
            if end == at {
                return if end + 2 == raw.len {
                    head
                } else {
                    response_error(ClientError.Protocol)
                };
            }
            count += 1;
            if count > 128 {
                return response_error(ClientError.Limit);
            }
            let error = append_response_field(head, raw[at..end], raw_facts.transfer_coded, informational);
            if error != ClientError.None {
                return response_error(error);
            }
            at = end + 2;
        }
        return response_error(ClientError.Protocol);
    }

fn response_header(head: ClientResponse&, index: i64) -> ResponseHeaderView {
    assert(index >= 0);
    assert(index < head.fields.len);
    let field = head.fields[index];
    return ResponseHeaderView {
        name: head.bytes[field.name_start..field.name_start + field.name_bytes],
        value: head.bytes[field.value_start..field.value_start + field.value_bytes],
    };
}

fn get_header(head: ClientResponse&, name: u8[:]) -> HeaderValue {
    for index in head.fields.len {
        let field = response_header(head, index);
        if response_name_equal(field.name, name) {
            return HeaderValue {
                present: true,
                value: field.value,
            };
        }
    }
    return HeaderValue {
    };
}

fn parse_client_trailers(raw: u8[:]) -> ClientTrailers {
    if raw.len > 16384 {
        return ClientTrailers {
            ok: false,
            error: ClientError.Limit,
            ..
        };
    }
    var result = ClientTrailers {
        ready: true,
        ..
    };
    var at: i64 = 0;
    var count: i64 = 0;
    while at < raw.len {
        let relative = find(raw[at..], "\r\n");
        if relative < 0 {
            return ClientTrailers {
                ok: false,
                error: ClientError.Protocol,
                ..
            };
        }
        if relative == 0 {
            return if at + 2 == raw.len {
                result
            } else {
                ClientTrailers {
                    ok: false,
                    error: ClientError.Protocol,
                    ..
                }
            };
        }
        let end = at + relative;
        let error = append_client_trailer_line(result, raw[at..end], count);
        if error != ClientError.None {
            return ClientTrailers {
                ok: false,
                error: error,
                ..
            };
        }
        count += 1;
        if count > 128 {
            return ClientTrailers {
                ok: false,
                error: ClientError.Limit,
                ..
            };
        }
        at = end + 2;
    }
    return result;
}

fn append_client_trailer_line(result: ClientTrailers&, line: u8[:], count: i64) -> ClientError {
    let colon = find(line, ":");
    if colon <= 0 || !request_token(line[..colon]) {
        return ClientError.Protocol;
    }
    var start = colon + 1;
    var value_end = line.len;
    while start < value_end && (line[start] == ' ' || line[start] == '\t') {
        start += 1;
    }
    while value_end > start && (line[value_end - 1] == ' ' || line[value_end - 1] == '\t') {
        value_end -= 1;
    }
    let value = line[start..value_end];
    if !response_header_value(value) {
        return ClientError.Protocol;
    }
    if silly::response_trailer_allowed(line[..colon]) {
        if count >= result.fields.cap || colon > result.bytes.cap - result.bytes.len
            || value.len > result.bytes.cap - result.bytes.len - colon {
                return ClientError.Limit;
        }
        result.fields.push(ResponseHeaderField {
            name_start: result.bytes.len,
            name_bytes: colon,
            value_start: result.bytes.len + colon,
            value_bytes: value.len,
        });
        result.bytes.append(line[..colon]);
        result.bytes.append(value);
    }
    return ClientError.None;
}

fn filter_client_trailers(parsed: ClientTrailers, request: ClientRequest) -> ClientTrailers {
    if parsed.fields.len == 0 {
        return parsed;
    }
    let head = response(request);
    if !head.ok {
        return ClientTrailers {
            ok: false,
            error: head.error,
            ..
        };
    }
    var fields: RequestHeader[..128] = [];
    for index in head.fields.len {
        let field = response_header(head, index);
        fields.push(RequestHeader {
            name: field.name,
            value: field.value,
        });
    }
    let nominated = connection_tokens(fields);
    if nominated.error != ClientError.None {
        return ClientTrailers {
            ok: false,
            error: nominated.error,
            ..
        };
    }
    var filtered = ClientTrailers {
        ready: true,
        ..
    };
    for index in parsed.fields.len {
        let field = trailer_header(parsed, index);
        if connection_token(nominated, field.name) {
            continue;
        }
        filtered.fields.push(ResponseHeaderField {
            name_start: filtered.bytes.len,
            name_bytes: field.name.len,
            value_start: filtered.bytes.len + field.name.len,
            value_bytes: field.value.len,
        });
        filtered.bytes.append(field.name);
        filtered.bytes.append(field.value);
    }
    return filtered;
}

recursive fn trailers(request: ClientRequest) -> ClientTrailers {
    if (request.token & H3_TOKEN_BIT) != 0 {
        return h3_trailers(request);
    }
    let status = silly_client_trailer_status(request.epoch, request.token);
    if status < 0 {
        return ClientTrailers {
            ok: false,
            error: client_error(-status),
            ..
        };
    }
    if status == 0 {
        return ClientTrailers {
            ..
        };
    }
    var raw: u8[16384] = [0; 16384];
    let copied = silly_client_trailers(request.epoch, request.token, raw);
    if copied < 0 {
        return ClientTrailers {
            ok: false,
            error: client_error(-copied),
            ..
        };
    }
    return filter_client_trailers(parse_client_trailers(raw[..copied]), request);
}

fn trailer_header(head: ClientTrailers&, index: i64) -> ResponseHeaderView {
    assert(index >= 0);
    assert(index < head.fields.len);
    let field = head.fields[index];
    return ResponseHeaderView {
        name: head.bytes[field.name_start..field.name_start + field.name_bytes],
        value: head.bytes[field.value_start..field.value_start + field.value_bytes],
    };
}

fn get_trailer(head: ClientTrailers&, name: u8[:]) -> HeaderValue {
    for index in head.fields.len {
        let field = trailer_header(head, index);
        if response_name_equal(field.name, name) {
            return HeaderValue {
                present: true,
                value: field.value,
            };
        }
    }
    return HeaderValue {
    };
}

fn content_type(head: ClientResponse&) -> HeaderValue {
    return get_header(head, "Content-Type");
}

recursive fn take_informational(request: ClientRequest) -> ClientResponse {
    if (request.token & H3_TOKEN_BIT) != 0 {
        return h3_take_informational(request);
    }
    var raw: u8[16384] = [0; 16384];
    let copied = silly_client_take_informational(request.epoch, request.token, raw);
    if copied < 0 {
        return response_error(client_error(-copied));
    }
    if copied == 0 {
        return ClientResponse {
        };
    }
    let end = find(raw[..copied], "\r\n");
    if end < 10 {
        return response_error(ClientError.Protocol);
    }
    let status = parse_status_line_code(raw[..end]);
    if status < 100 {
        return response_error(ClientError.Protocol);
    }
    return parse_client_response(raw[..copied], status, false, false, true);
}
