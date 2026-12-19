namespace http3_wire;

let MAX_VARINT: u64 = 4611686018427387903; // 2^62 - 1

enum VarintStatus {
    Ok,
    NeedMore,
    Overflow,
}

struct VarintDecode {
    status: VarintStatus = VarintStatus.NeedMore,
    value: u64 = 0,
    consumed: i64 = 0,
}

fn decode_varint(input: u8[:]) -> VarintDecode {
    if input.len == 0 {
        return VarintDecode {
            status: VarintStatus.NeedMore,
            ..
        };
    }
    let prefix = input[0] >> 6;
    let length = 1 << prefix;
    if input.len < length {
        return VarintDecode {
            status: VarintStatus.NeedMore,
            ..
        };
    }
    var value: u64 = input[0] & 0x3f;
    for i in 1..length {
        value = (value << 8) | input[i];
    }
    return VarintDecode {
        status: VarintStatus.Ok,
        value: value,
        consumed: length,
    };
}

fn varint_encoded_len(value: u64) -> i64 {
    if value <= 63 {
        return 1;
    }
    if value <= 16383 {
        return 2;
    }
    if value <= 1073741823 {
        return 4;
    }
    if value <= MAX_VARINT {
        return 8;
    }
    return -1;
}

fn encode_varint_bytes(value: u64) -> u8[..8] {
    var out: u8[..8] = [];
    let length = varint_encoded_len(value);
    if length < 0 {
        return out;
    }
    let prefix: u8 = match length {
        1 => 0x00,
        2 => 0x40,
        4 => 0x80,
        _ => 0xc0,
    };
    for idx in length {
        let shift = ((length - 1 - idx) * 8) as u64;
        var byte = ((value >> shift) & 0xff) as u8;
        if idx == 0 {
            byte = byte | prefix;
        }
        out.push(byte);
    }
    return out;
}

fn append_varint(out: u8[..]& , value: u64) -> bool {
    let encoded = encode_varint_bytes(value);
    if encoded.len == 0 {
        return false;
    }
    for b in encoded {
        out.push(b);
    }
    return true;
}
