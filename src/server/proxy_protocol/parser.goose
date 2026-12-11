namespace silly;

let PROXY_V1_PREFIX: u8[6] = ['P', 'R', 'O', 'X', 'Y', ' '];
let PROXY_V2_SIG: u8[12] = [0x0d, 0x0a, 0x0d, 0x0a, 0x00, 0x0d, 0x0a, 0x51, 0x55, 0x49, 0x54, 0x0a];

fn invalid_proxy_result() -> ProxyParseResult {
    return ProxyParseResult {
        status: ProxyParseStatus.Invalid,
    };
}

fn need_more_proxy_result() -> ProxyParseResult {
    return ProxyParseResult {
        status: ProxyParseStatus.NeedMore,
    };
}

fn parse_port_field(input: u8[:], port: u16&) -> bool {
    if input.len < 1 || input.len > 5 {
        return false;
    }
    if input.len > 1 && input[0] == '0' {
        return false;
    }
    var val: i64 = 0;
    for i in input.len {
        let c = input[i];
        if c < '0' || c > '9' {
            return false;
        }
        val = val * 10 + (c - '0');
        if val > 65535 {
            return false;
        }
    }
    port = val as u16;
    return true;
}

fn next_space_token(line: u8[:], pos: i64&) -> u8[:] {
    let start = pos;
    while pos < line.len && line[pos] != ' ' {
        pos += 1;
    }
    return line[start..pos];
}

fn bytes_equal_const(a: u8[:], b: const u8[:]) -> bool {
    if a.len != b.len {
        return false;
    }
    for i in a.len {
        if a[i] != b[i] {
            return false;
        }
    }
    return true;
}

fn parse_v1_tcp(body: u8[:], is_v6: bool, consumed: i64) -> ProxyParseResult {
    var pos: i64 = 0;
    let src_tok = next_space_token(body, pos);
    if pos >= body.len || body[pos] != ' ' {
        return invalid_proxy_result();
    }
    pos += 1;
    let dst_tok = next_space_token(body, pos);
    if pos >= body.len || body[pos] != ' ' {
        return invalid_proxy_result();
    }
    pos += 1;
    let sport_tok = next_space_token(body, pos);
    if pos >= body.len || body[pos] != ' ' {
        return invalid_proxy_result();
    }
    pos += 1;
    let dport_tok = body[pos..];
    var sport: u16 = 0;
    var dport: u16 = 0;
    if !parse_port_field(sport_tok, sport) || !parse_port_field(dport_tok, dport) {
        return invalid_proxy_result();
    }
    if !is_v6 {
        var sraw: u8[4] = [0; 4];
        var draw: u8[4] = [0; 4];
        if !parse_ipv4_bytes(src_tok, sraw) || !parse_ipv4_bytes(dst_tok, draw) {
            return invalid_proxy_result();
        }
        return ProxyParseResult {
            status: ProxyParseStatus.Complete,
            consumed: consumed,
            version: ProxyVersion.V1,
            command: ProxyCommand.Proxy,
            src: peer_address_ipv4(sraw, sport, PeerOrigin.ProxyV1),
            dst: peer_address_ipv4(draw, dport, PeerOrigin.ProxyV1),
        };
    }
    var sraw: u8[16] = [0; 16];
    var draw: u8[16] = [0; 16];
    if !parse_ipv6_bytes(src_tok, sraw) || !parse_ipv6_bytes(dst_tok, draw) {
        return invalid_proxy_result();
    }
    return ProxyParseResult {
        status: ProxyParseStatus.Complete,
        consumed: consumed,
        version: ProxyVersion.V1,
        command: ProxyCommand.Proxy,
        src: peer_address_ipv6(sraw, sport, PeerOrigin.ProxyV1),
        dst: peer_address_ipv6(draw, dport, PeerOrigin.ProxyV1),
    };
}

fn parse_v1_line(line: u8[:], consumed: i64) -> ProxyParseResult {
    var pos: i64 = 0;
    let proto = next_space_token(line, pos);
    if bytes_equal_const(proto, "UNKNOWN") {
        if pos < line.len && line[pos] != ' ' {
            return invalid_proxy_result();
        }
        return ProxyParseResult {
            status: ProxyParseStatus.Complete,
            consumed: consumed,
            version: ProxyVersion.V1,
            command: ProxyCommand.Local,
            src: PeerAddress {
                family: PeerFamily.Unspecified,
                origin: PeerOrigin.ProxyLocal,
            },
            dst: PeerAddress {
                family: PeerFamily.Unspecified,
                origin: PeerOrigin.ProxyLocal,
            },
        };
    }
    if pos >= line.len || line[pos] != ' ' {
        return invalid_proxy_result();
    }
    pos += 1;
    if bytes_equal_const(proto, "TCP4") {
        return parse_v1_tcp(line[pos..], false, consumed);
    }
    if bytes_equal_const(proto, "TCP6") {
        return parse_v1_tcp(line[pos..], true, consumed);
    }
    return invalid_proxy_result();
}

fn parse_v1(input: u8[:]) -> ProxyParseResult {
    let prefix_check = if input.len < 6 {
        input.len
    } else {
        6
    };
    for i in prefix_check {
        if input[i] != PROXY_V1_PREFIX[i] {
            return invalid_proxy_result();
        }
    }
    if input.len < 6 {
        return need_more_proxy_result();
    }
    let scan_limit = if input.len < PROXY_V1_MAX_LEN {
        input.len
    } else {
        PROXY_V1_MAX_LEN
    };
    var i: i64 = 6;
    while i < scan_limit {
        let c = input[i];
        if c == 0 || c == '\n' {
            return invalid_proxy_result();
        }
        if c == '\r' {
            if i + 1 >= PROXY_V1_MAX_LEN {
                return invalid_proxy_result();
            }
            if i + 1 >= input.len {
                return need_more_proxy_result();
            }
            if input[i + 1] != '\n' {
                return invalid_proxy_result();
            }
            return parse_v1_line(input[6..i], i + 2);
        }
        i += 1;
    }
    if input.len >= PROXY_V1_MAX_LEN {
        return invalid_proxy_result();
    }
    return need_more_proxy_result();
}

fn validate_v2_tlvs(tlvs: u8[:]) -> bool {
    var pos: i64 = 0;
    while pos < tlvs.len {
        if tlvs.len - pos < 3 {
            return false;
        }
        let tlv_len = ((tlvs[pos + 1] as i64) << 8) | tlvs[pos + 2];
        pos += 3;
        if tlvs.len - pos < tlv_len {
            return false;
        }
        pos += tlv_len;
    }
    return true;
}

fn read_be_u16(bytes: u8[:]) -> u16 {
    return ((bytes[0] as u16) << 8) | bytes[1];
}

fn unix_trimmed_slice(raw: u8[:]) -> u8[:] {
    var end: i64 = 0;
    while end < raw.len && raw[end] != 0 {
        end += 1;
    }
    return raw[..end];
}

fn parse_v2_payload(input: u8[:], total_len: i64, cmd_raw: u8, fam_raw: u8) -> ProxyParseResult {
    let command = if cmd_raw == 0 {
        ProxyCommand.Local
    } else {
        ProxyCommand.Proxy
    };
    let origin = if cmd_raw == 0 {
        PeerOrigin.ProxyLocal
    } else {
        PeerOrigin.ProxyV2
    };
    var addr_len: i64 = 0;
    var src = PeerAddress {
        family: PeerFamily.Unspecified,
        origin: origin,
    };
    var dst = PeerAddress {
        family: PeerFamily.Unspecified,
        origin: origin,
    };
    if fam_raw == 1 {
        addr_len = 12;
        src = peer_address_ipv4(input[16..20], read_be_u16(input[24..26]), origin);
        dst = peer_address_ipv4(input[20..24], read_be_u16(input[26..28]), origin);
    } else if fam_raw == 2 {
        addr_len = 36;
        src = peer_address_ipv6(input[16..32], read_be_u16(input[48..50]), origin);
        dst = peer_address_ipv6(input[32..48], read_be_u16(input[50..52]), origin);
    } else if fam_raw == 3 {
        addr_len = 216;
        src = peer_address_unix(unix_trimmed_slice(input[16..124]), origin);
        dst = peer_address_unix(unix_trimmed_slice(input[124..232]), origin);
    }
    if !validate_v2_tlvs(input[16 + addr_len..total_len]) {
        return invalid_proxy_result();
    }
    return ProxyParseResult {
        status: ProxyParseStatus.Complete,
        consumed: total_len,
        version: ProxyVersion.V2,
        command: command,
        src: src,
        dst: dst,
    };
}

fn parse_v2(input: u8[:]) -> ProxyParseResult {
    let sig_check = if input.len < 12 {
        input.len
    } else {
        12
    };
    for i in sig_check {
        if input[i] != PROXY_V2_SIG[i] {
            return invalid_proxy_result();
        }
    }
    if input.len < PROXY_V2_HEADER_LEN {
        return need_more_proxy_result();
    }
    let ver_cmd = input[12];
    if ((ver_cmd >> 4) & 15) != 2 {
        return invalid_proxy_result();
    }
    let cmd_raw = ver_cmd & 15;
    if cmd_raw != 0 && cmd_raw != 1 {
        return invalid_proxy_result();
    }
    let fam_proto = input[13];
    let fam_raw = (fam_proto >> 4) & 15;
    let proto_raw = fam_proto & 15;
    if fam_raw > 3 || proto_raw > 2 {
        return invalid_proxy_result();
    }
    if fam_raw == 0 && proto_raw != 0 {
        return invalid_proxy_result();
    }
    if fam_raw != 0 && proto_raw == 0 {
        return invalid_proxy_result();
    }
    let payload_len = ((input[14] as i64) << 8) | input[15];
    let total_len = PROXY_V2_HEADER_LEN + payload_len;
    if total_len > PROXY_V2_MAX_LEN {
        return invalid_proxy_result();
    }
    let min_addr = match fam_raw {
        0 => 0,
        1 => 12,
        2 => 36,
        _ => 216,
    };
    if payload_len < min_addr {
        return invalid_proxy_result();
    }
    if input.len < total_len {
        return need_more_proxy_result();
    }
    return parse_v2_payload(input, total_len, cmd_raw, fam_raw);
}

fn parse_proxy_header(input: u8[:]) -> ProxyParseResult {
    if input.len == 0 {
        return need_more_proxy_result();
    }
    if input[0] == 'P' {
        return parse_v1(input);
    }
    if input[0] == 0x0d {
        return parse_v2(input);
    }
    return invalid_proxy_result();
}
