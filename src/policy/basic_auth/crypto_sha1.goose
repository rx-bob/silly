namespace silly;

struct Sha1State {
    state: u32[5] = [0x67452301, 0xEFCDAB89, 0x98BADCFE, 0x10325476, 0xC3D2E1F0],
    count: u64 = 0,
    buffer: u8[64] = [0; 64],
    buf_len: i64 = 0,
}

fn sha1_rotl(x: u32, n: u32) -> u32 {
    let xu = (x as u64) & 0xFFFFFFFF;
    return (((xu << n) | (xu >> (32 - n))) & 0xFFFFFFFF) as u32;
}

fn sha1_transform(ctx: Sha1State&, blk: const u8[:]) {
    var w: u32[80] = [0; 80];
    for i in 16 {
        let j = i * 4;
        let b0 = ((blk[j] as u32) & 0xFF) << 24;
        let b1 = ((blk[j + 1] as u32) & 0xFF) << 16;
        let b2 = ((blk[j + 2] as u32) & 0xFF) << 8;
        let b3 = (blk[j + 3] as u32) & 0xFF;
        w[i] = b0 | b1 | b2 | b3;
    }
    var i: i64 = 16;
    while i < 80 {
        w[i] = sha1_rotl(w[i - 3] ^ w[i - 8] ^ w[i - 14] ^ w[i - 16], 1);
        i = i + 1;
    }

    var a: u32 = ctx.state[0];
    var b: u32 = ctx.state[1];
    var c: u32 = ctx.state[2];
    var d: u32 = ctx.state[3];
    var e: u32 = ctx.state[4];

    for t in 80 {
        var f: u32 = 0;
        var k: u32 = 0;
        if t < 20 {
            f = (b & c) | ((~b) & d);
            k = 0x5A827999;
        } else if t < 40 {
            f = b ^ c ^ d;
            k = 0x6ED9EBA1;
        } else if t < 60 {
            f = (b & c) | (b & d) | (c & d);
            k = 0x8F1BBCDC;
        } else {
            f = b ^ c ^ d;
            k = 0xCA62C1D6;
        }
        let temp = ((sha1_rotl(a, 5) as u64) + (f as u64) + (e as u64) + (k as u64) + (w[t] as u64)) & 0xFFFFFFFF;
        e = d;
        d = c;
        c = sha1_rotl(b, 30);
        b = a;
        a = temp as u32;
    }

    ctx.state[0] = (((ctx.state[0] as u64) + (a as u64)) & 0xFFFFFFFF) as u32;
    ctx.state[1] = (((ctx.state[1] as u64) + (b as u64)) & 0xFFFFFFFF) as u32;
    ctx.state[2] = (((ctx.state[2] as u64) + (c as u64)) & 0xFFFFFFFF) as u32;
    ctx.state[3] = (((ctx.state[3] as u64) + (d as u64)) & 0xFFFFFFFF) as u32;
    ctx.state[4] = (((ctx.state[4] as u64) + (e as u64)) & 0xFFFFFFFF) as u32;
}

fn sha1_init(ctx: Sha1State&) {
    ctx.state[0] = 0x67452301;
    ctx.state[1] = 0xEFCDAB89;
    ctx.state[2] = 0x98BADCFE;
    ctx.state[3] = 0x10325476;
    ctx.state[4] = 0xC3D2E1F0;
    ctx.count = 0;
    ctx.buf_len = 0;
}

fn sha1_update(ctx: Sha1State&, data: const u8[:]) {
    let len = data.len;
    if len <= 0 {
        return;
    }
    ctx.count = ctx.count + (len as u64);
    var offset: i64 = 0;

    if ctx.buf_len > 0 {
        let space = 64 - ctx.buf_len;
        if len < space {
            for i in len {
                ctx.buffer[ctx.buf_len + i] = data[i];
            }
            ctx.buf_len = ctx.buf_len + len;
            return;
        }
        for i in space {
            ctx.buffer[ctx.buf_len + i] = data[i];
        }
        sha1_transform(ctx, ctx.buffer);
        ctx.buf_len = 0;
        offset = space;
    }

    while offset + 64 <= len {
        sha1_transform(ctx, data[offset..offset + 64]);
        offset = offset + 64;
    }

    while offset < len {
        ctx.buffer[ctx.buf_len] = data[offset];
        ctx.buf_len = ctx.buf_len + 1;
        offset = offset + 1;
    }
}

fn sha1_final(ctx: Sha1State&, out: u8[20]&) {
    let bit_len = ctx.count * 8;
    var pad_buf: u8[64] = [0; 64];
    pad_buf[0] = 0x80;
    let rem = ctx.buf_len;
    var pad_len: i64 = 0;
    if rem < 56 {
        pad_len = 56 - rem;
    } else {
        pad_len = 120 - rem;
    }
    sha1_update(ctx, pad_buf[0..pad_len]);

    var len_bytes: u8[8] = [0; 8];
    for i in 8 {
        len_bytes[7 - i] = ((bit_len >> ((i * 8) as u64)) & 0xFF) as u8;
    }
    sha1_update(ctx, len_bytes);

    for i in 5 {
        let w = ctx.state[i];
        out[i * 4] = ((w >> 24) & 0xFF) as u8;
        out[i * 4 + 1] = ((w >> 16) & 0xFF) as u8;
        out[i * 4 + 2] = ((w >> 8) & 0xFF) as u8;
        out[i * 4 + 3] = (w & 0xFF) as u8;
    }
}

fn base64_char_val(c: u8) -> i32 {
    if c >= 'A' && c <= 'Z' {
        return (c - 'A') as i32;
    }
    if c >= 'a' && c <= 'z' {
        return ((c - 'a') as i32) + 26;
    }
    if c >= '0' && c <= '9' {
        return ((c - '0') as i32) + 52;
    }
    if c == '+' {
        return 62;
    }
    if c == '/' {
        return 63;
    }
    return -1;
}

fn base64_decode_quantum(c0: u8, c1: u8, c2: u8, c3: u8, pad_count: i64, out: u8[:]) -> i64 {
    let v0 = base64_char_val(c0);
    let v1 = base64_char_val(c1);
    if v0 < 0 || v1 < 0 {
        return -1;
    }
    if pad_count == 2 {
        if c2 != '=' || c3 != '=' || (v1 & 0x0F) != 0 {
            return -1;
        }
        out[0] = (((v0 << 2) | (v1 >> 4)) & 0xFF) as u8;
        return 1;
    }
    if pad_count == 1 {
        let v2 = base64_char_val(c2);
        if v2 < 0 || c3 != '=' || (v2 & 0x03) != 0 {
            return -1;
        }
        out[0] = (((v0 << 2) | (v1 >> 4)) & 0xFF) as u8;
        out[1] = ((((v1 & 0x0F) << 4) | (v2 >> 2)) & 0xFF) as u8;
        return 2;
    }
    let v2 = base64_char_val(c2);
    let v3 = base64_char_val(c3);
    if v2 < 0 || v3 < 0 {
        return -1;
    }
    out[0] = (((v0 << 2) | (v1 >> 4)) & 0xFF) as u8;
    out[1] = ((((v1 & 0x0F) << 4) | (v2 >> 2)) & 0xFF) as u8;
    out[2] = ((((v2 & 0x03) << 6) | v3) & 0xFF) as u8;
    return 3;
}

fn base64_decode_strict(encoded: const u8[:], out: u8[:], out_len: i64&) -> bool {
    out_len = 0;
    let len = encoded.len;
    if len <= 0 || (len % 4) != 0 {
        return false;
    }

    var pad_count: i64 = 0;
    if encoded[len - 1] == '=' {
        pad_count = 1;
        if encoded[len - 2] == '=' {
            pad_count = 2;
        }
    }

    let expected_len = (len / 4) * 3 - pad_count;
    if out.len < expected_len {
        return false;
    }

    var in_idx: i64 = 0;
    var out_idx: i64 = 0;
    while in_idx < len {
        var q_pad: i64 = 0;
        if (in_idx + 4) == len {
            q_pad = pad_count;
        }
        let wrote = base64_decode_quantum(
            encoded[in_idx],
            encoded[in_idx + 1],
            encoded[in_idx + 2],
            encoded[in_idx + 3],
            q_pad,
            out[out_idx..out.len]
        );
        if wrote < 0 {
            return false;
        }
        out_idx = out_idx + wrote;
        in_idx = in_idx + 4;
    }

    out_len = out_idx;
    return true;
}

fn ct_bytes_eq(a: const u8[:], b: const u8[:]) -> bool {
    if a.len != b.len {
        return false;
    }
    var diff: u8 = 0;
    for i in a.len {
        diff = diff | (a[i] ^ b[i]);
    }
    return diff == 0;
}

fn ct_fixed_eq(a: const u8[:], b: const u8[:]) -> bool {
    return ct_bytes_eq(a, b);
}
