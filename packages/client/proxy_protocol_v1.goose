namespace silly_client;

import silly from "../..";

fn append_u16_decimal(out: u8[..112]&, value: u16) {
    var v = value as i64;
    if v == 0 {
        out.push('0');
        return;
    }
    var digits: u8[5] = [0; 5];
    var count: i64 = 0;
    while v > 0 {
        digits[count] = ((v % 10) + 48) as u8;
        v /= 10;
        count += 1;
    }
    while count > 0 {
        count -= 1;
        out.push(digits[count]);
    }
}

fn format_proxy_v1_header(src: silly::PeerAddress, dst: silly::PeerAddress) -> u8[..112] {
    var out: u8[..112] = [];
    if src.family == silly::PeerFamily.Ipv4 && dst.family == silly::PeerFamily.Ipv4
        && src.text.len > 0 && dst.text.len > 0 {
        out.append("PROXY TCP4 ");
        out.append(src.text);
        out.push(' ');
        out.append(dst.text);
        out.push(' ');
        append_u16_decimal(out, src.port);
        out.push(' ');
        append_u16_decimal(out, dst.port);
        out.append("\r\n");
        return out;
    }
    if src.family == silly::PeerFamily.Ipv6 && dst.family == silly::PeerFamily.Ipv6
        && src.text.len > 0 && dst.text.len > 0 {
        out.append("PROXY TCP6 ");
        out.append(src.text);
        out.push(' ');
        out.append(dst.text);
        out.push(' ');
        append_u16_decimal(out, src.port);
        out.push(' ');
        append_u16_decimal(out, dst.port);
        out.append("\r\n");
        return out;
    }
    out.append("PROXY UNKNOWN\r\n");
    return out;
}
