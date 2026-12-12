namespace silly_client;

const WS_GUID: const u8[:] = "258EAFA5-E914-47DA-95CA-C5AB0DC85B11";
const WS_B64_ALPHABET: const u8[:] = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";

fn sha1_rol(x: u32, n: u32) -> u32 {
    let v = x as u64;
    return (((v << n) | (v >> (32 - n))) & 0xffffffff) as u32;
}

fn sha1_add2(a: u32, b: u32) -> u32 {
    return (((a as u64) + (b as u64)) & 0xffffffff) as u32;
}

fn sha1_add5(a: u32, b: u32, c: u32, d: u32, e: u32) -> u32 {
    let sum = (a as u64) + (b as u64) + (c as u64) + (d as u64) + (e as u64);
    return (sum & 0xffffffff) as u32;
}

fn sha1_block(state: u32[5]&, blk: const u8[:]) {
    var w: u32[80] = [0; 80];
    for i in 16 {
        let base = i * 4;
        w[i] = ((blk[base] as u32) << 24) | ((blk[base + 1] as u32) << 16)
            | ((blk[base + 2] as u32) << 8) | (blk[base + 3] as u32);
    }
    var i: i64 = 16;
    while i < 80 {
        w[i] = sha1_rol(w[i - 3] ^ w[i - 8] ^ w[i - 14] ^ w[i - 16], 1);
        i += 1;
    }
    var a = state[0];
    var b = state[1];
    var c = state[2];
    var d = state[3];
    var e = state[4];
    for t in 80 {
        var f: u32 = 0;
        var k: u32 = 0;
        if t < 20 {
            f = (b & c) | ((b ^ 0xffffffff) & d);
            k = 0x5a827999;
        } else if t < 40 {
            f = b ^ c ^ d;
            k = 0x6ed9eba1;
        } else if t < 60 {
            f = (b & c) | (b & d) | (c & d);
            k = 0x8f1bbcdc;
        } else {
            f = b ^ c ^ d;
            k = 0xca62c1d6;
        }
        let temp = sha1_add5(sha1_rol(a, 5), f, e, k, w[t]);
        e = d;
        d = c;
        c = sha1_rol(b, 30);
        b = a;
        a = temp;
    }
    state[0] = sha1_add2(state[0], a);
    state[1] = sha1_add2(state[1], b);
    state[2] = sha1_add2(state[2], c);
    state[3] = sha1_add2(state[3], d);
    state[4] = sha1_add2(state[4], e);
}

fn ws_sha1(input: const u8[:]) -> u8[20] {
    var state: u32[5] = [0x67452301, 0xefcdab89, 0x98badcfe, 0x10325476, 0xc3d2e1f0];
    var blk: u8[64] = [0; 64];
    var offset: i64 = 0;
    while offset + 64 <= input.len {
        sha1_block(state, input[offset..offset + 64]);
        offset += 64;
    }
    let rem = input.len - offset;
    for i in rem {
        blk[i] = input[offset + i];
    }
    blk[rem] = 0x80;
    if rem >= 56 {
        var j = rem + 1;
        while j < 64 {
            blk[j] = 0;
            j += 1;
        }
        sha1_block(state, blk);
        for k in 56 {
            blk[k] = 0;
        }
    } else {
        var j = rem + 1;
        while j < 56 {
            blk[j] = 0;
            j += 1;
        }
    }
    let bit_len = (input.len as u64) * 8;
    for b in 8 {
        blk[56 + b] = ((bit_len >> (56 - (b as u64) * 8)) & 0xff) as u8;
    }
    sha1_block(state, blk);
    var out: u8[20] = [0; 20];
    for i in 5 {
        out[i * 4] = ((state[i] >> 24) & 0xff) as u8;
        out[i * 4 + 1] = ((state[i] >> 16) & 0xff) as u8;
        out[i * 4 + 2] = ((state[i] >> 8) & 0xff) as u8;
        out[i * 4 + 3] = (state[i] & 0xff) as u8;
    }
    return out;
}

fn ws_base64_encode(input: const u8[:]) -> u8[..64] {
    var out: u8[..64] = [];
    var i: i64 = 0;
    while i < input.len {
        let b0 = input[i] as u32;
        let has1 = i + 1 < input.len;
        let has2 = i + 2 < input.len;
        let b1: u32 = if has1 {
            input[i + 1] as u32
        } else {
            0
        };
        let b2: u32 = if has2 {
            input[i + 2] as u32
        } else {
            0
        };
        let triple = (b0 << 16) | (b1 << 8) | b2;
        out.push(WS_B64_ALPHABET[((triple >> 18) & 0x3f) as i64]);
        out.push(WS_B64_ALPHABET[((triple >> 12) & 0x3f) as i64]);
        out.push(if has1 {
            WS_B64_ALPHABET[((triple >> 6) & 0x3f) as i64]
        } else {
            '='
        });
        out.push(if has2 {
            WS_B64_ALPHABET[(triple & 0x3f) as i64]
        } else {
            '='
        });
        i += 3;
    }
    return out;
}

fn ws_compute_accept(key: const u8[:]) -> u8[..64] {
    var combined: u8[..256] = [];
    if key.len + WS_GUID.len > combined.cap {
        return [];
    }
    combined.append(key);
    combined.append(WS_GUID);
    let digest = ws_sha1(combined);
    return ws_base64_encode(digest);
}

fn ws_verify_accept(key: const u8[:], accept: const u8[:]) -> bool {
    if key.len == 0 || accept.len == 0 {
        return false;
    }
    let expected = ws_compute_accept(key);
    return expected.len > 0 && expected == accept;
}

fn ws_synthesize_key(seed: u64) -> u8[..32] {
    var raw: u8[16] = [0; 16];
    let now = silly_transport::monotonic_ms().count as u64;
    var state: u64 = seed ^ now ^ 0x9e3779b97f4a7c15;
    if state == 0 {
        state = 0x123456789abcdef0;
    }
    for i in 16 {
        state ^= state << 13;
        state ^= state >> 7;
        state ^= state << 17;
        raw[i] = ((state >> 24) & 0xff) as u8;
    }
    let encoded = ws_base64_encode(raw);
    var out: u8[..32] = [];
    out.append(encoded);
    return out;
}
