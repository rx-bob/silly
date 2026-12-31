namespace silly;

const MD5_S: u32[64] = [
    7, 12, 17, 22, 7, 12, 17, 22, 7, 12, 17, 22, 7, 12, 17, 22,
    5, 9, 14, 20, 5, 9, 14, 20, 5, 9, 14, 20, 5, 9, 14, 20,
    4, 11, 16, 23, 4, 11, 16, 23, 4, 11, 16, 23, 4, 11, 16, 23,
    6, 10, 15, 21, 6, 10, 15, 21, 6, 10, 15, 21, 6, 10, 15, 21,
];

const MD5_K: u32[64] = [
    0xD76AA478, 0xE8C7B756, 0x242070DB, 0xC1BDCEEE,
    0xF57C0FAF, 0x4787C62A, 0xA8304613, 0xFD469501,
    0x698098D8, 0x8B44F7AF, 0xFFFF5BB1, 0x895CD7BE,
    0x6B901122, 0xFD987193, 0xA679438E, 0x49B40821,
    0xF61E2562, 0xC040B340, 0x265E5A51, 0xE9B6C7AA,
    0xD62F105D, 0x02441453, 0xD8A1E681, 0xE7D3FBC8,
    0x21E1CDE6, 0xC33707D6, 0xF4D50D87, 0x455A14ED,
    0xA9E3E905, 0xFCEFA3F8, 0x676F02D9, 0x8D2A4C8A,
    0xFFFA3942, 0x8771F681, 0x6D9D6122, 0xFDE5380C,
    0xA4BEEA44, 0x4BDECFA9, 0xF6BB4B60, 0xBEBFBC70,
    0x289B7EC6, 0xEAA127FA, 0xD4EF3085, 0x04881D05,
    0xD9D4D039, 0xE6DB99E5, 0x1FA27CF8, 0xC4AC5665,
    0xF4292244, 0x432AFF97, 0xAB9423A7, 0xFC93A039,
    0x655B59C3, 0x8F0CCC92, 0xFFEFF47D, 0x85845DD1,
    0x6FA87E4F, 0xFE2CE6E0, 0xA3014314, 0x4E0811A1,
    0xF7537E82, 0xBD3AF235, 0x2AD7D2BB, 0xEB86D391,
];

const APR1_ITOA64: const u8[:] = "./0123456789ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz";

struct Md5State {
    state: u32[4] = [0x67452301, 0xEFCDAB89, 0x98BADCFE, 0x10325476],
    count: u64 = 0,
    buffer: u8[64] = [0; 64],
    buf_len: i64 = 0,
}

fn md5_rotl(x: u32, n: u32) -> u32 {
    let xu = (x as u64) & 0xFFFFFFFF;
    return (((xu << n) | (xu >> (32 - n))) & 0xFFFFFFFF) as u32;
}

fn md5_transform(ctx: Md5State&, blk: const u8[:]) {
    var m: u32[16] = [0; 16];
    for i in 16 {
        let j = i * 4;
        let b0 = (blk[j] as u32) & 0xFF;
        let b1 = ((blk[j + 1] as u32) & 0xFF) << 8;
        let b2 = ((blk[j + 2] as u32) & 0xFF) << 16;
        let b3 = ((blk[j + 3] as u32) & 0xFF) << 24;
        m[i] = b0 | b1 | b2 | b3;
    }

    var a: u32 = ctx.state[0];
    var b: u32 = ctx.state[1];
    var c: u32 = ctx.state[2];
    var d: u32 = ctx.state[3];

    for i in 64 {
        var f: u32 = 0;
        var g: i64 = 0;
        if i < 16 {
            f = (b & c) | ((~b) & d);
            g = i;
        } else if i < 32 {
            f = (d & b) | ((~d) & c);
            g = (5 * i + 1) % 16;
        } else if i < 48 {
            f = b ^ c ^ d;
            g = (3 * i + 5) % 16;
        } else {
            f = c ^ (b | (~d));
            g = (7 * i) % 16;
        }
        let sum = ((a as u64) + (f as u64) + (MD5_K[i] as u64) + (m[g] as u64)) & 0xFFFFFFFF;
        a = d;
        d = c;
        c = b;
        b = (((b as u64) + (md5_rotl(sum as u32, MD5_S[i]) as u64)) & 0xFFFFFFFF) as u32;
    }

    ctx.state[0] = (((ctx.state[0] as u64) + (a as u64)) & 0xFFFFFFFF) as u32;
    ctx.state[1] = (((ctx.state[1] as u64) + (b as u64)) & 0xFFFFFFFF) as u32;
    ctx.state[2] = (((ctx.state[2] as u64) + (c as u64)) & 0xFFFFFFFF) as u32;
    ctx.state[3] = (((ctx.state[3] as u64) + (d as u64)) & 0xFFFFFFFF) as u32;
}

fn md5_init(ctx: Md5State&) {
    ctx.state[0] = 0x67452301;
    ctx.state[1] = 0xEFCDAB89;
    ctx.state[2] = 0x98BADCFE;
    ctx.state[3] = 0x10325476;
    ctx.count = 0;
    ctx.buf_len = 0;
}

fn md5_update(ctx: Md5State&, data: const u8[:]) {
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
        md5_transform(ctx, ctx.buffer);
        ctx.buf_len = 0;
        offset = space;
    }

    while offset + 64 <= len {
        md5_transform(ctx, data[offset..offset + 64]);
        offset = offset + 64;
    }

    while offset < len {
        ctx.buffer[ctx.buf_len] = data[offset];
        ctx.buf_len = ctx.buf_len + 1;
        offset = offset + 1;
    }
}

fn md5_final(ctx: Md5State&, out: u8[16]&) {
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
    md5_update(ctx, pad_buf[0..pad_len]);

    var len_bytes: u8[8] = [0; 8];
    for i in 8 {
        len_bytes[i] = ((bit_len >> ((i * 8) as u64)) & 0xFF) as u8;
    }
    md5_update(ctx, len_bytes);

    for i in 4 {
        let w = ctx.state[i];
        out[i * 4] = (w & 0xFF) as u8;
        out[i * 4 + 1] = ((w >> 8) & 0xFF) as u8;
        out[i * 4 + 2] = ((w >> 16) & 0xFF) as u8;
        out[i * 4 + 3] = ((w >> 24) & 0xFF) as u8;
    }
}

fn apr1_to64(out: u8[22]&, pos: i64, v: u32, n: i64) {
    var val = v;
    for i in n {
        out[pos + i] = APR1_ITOA64[(val & 0x3F) as i64];
        val = val >> 6;
    }
}

fn apr1_round(r: i64, password: const u8[:], salt_slice: const u8[:], final_buf: u8[16]&) {
    var rctx = Md5State {
    };
    md5_init(rctx);
    if (r & 1) != 0 {
        md5_update(rctx, password);
    } else {
        md5_update(rctx, final_buf);
    }
    if (r % 3) != 0 {
        md5_update(rctx, salt_slice);
    }
    if (r % 7) != 0 {
        md5_update(rctx, password);
    }
    if (r & 1) != 0 {
        md5_update(rctx, final_buf);
    } else {
        md5_update(rctx, password);
    }
    md5_final(rctx, final_buf);
}

fn apr1_encode(final_buf: u8[16], out: u8[22]&) {
    let l0 = ((final_buf[0] as u32) << 16) | ((final_buf[6] as u32) << 8) | (final_buf[12] as u32);
    let l1 = ((final_buf[1] as u32) << 16) | ((final_buf[7] as u32) << 8) | (final_buf[13] as u32);
    let l2 = ((final_buf[2] as u32) << 16) | ((final_buf[8] as u32) << 8) | (final_buf[14] as u32);
    let l3 = ((final_buf[3] as u32) << 16) | ((final_buf[9] as u32) << 8) | (final_buf[15] as u32);
    let l4 = ((final_buf[4] as u32) << 16) | ((final_buf[10] as u32) << 8) | (final_buf[5] as u32);
    let l5 = final_buf[11] as u32;

    apr1_to64(out, 0, l0, 4);
    apr1_to64(out, 4, l1, 4);
    apr1_to64(out, 8, l2, 4);
    apr1_to64(out, 12, l3, 4);
    apr1_to64(out, 16, l4, 4);
    apr1_to64(out, 20, l5, 2);
}

fn apr1_hash(password: const u8[:], salt: const u8[:], out: u8[22]&) {
    var salt_len = salt.len;
    if salt_len > 8 {
        salt_len = 8;
    }
    let salt_slice = salt[0..salt_len];

    var alt_ctx = Md5State {
    };
    md5_init(alt_ctx);
    md5_update(alt_ctx, password);
    md5_update(alt_ctx, salt_slice);
    md5_update(alt_ctx, password);
    var alt: u8[16] = [0; 16];
    md5_final(alt_ctx, alt);

    var ctx = Md5State {
    };
    md5_init(ctx);
    md5_update(ctx, password);
    md5_update(ctx, "$apr1$");
    md5_update(ctx, salt_slice);

    var plen = password.len;
    while plen > 16 {
        md5_update(ctx, alt);
        plen = plen - 16;
    }
    if plen > 0 {
        md5_update(ctx, alt[0..plen]);
    }

    var zero_byte: u8[1] = [0];
    var first_byte: u8[1] = [0];
    if password.len > 0 {
        first_byte[0] = password[0];
    }
    var n = password.len;
    while n > 0 {
        if (n & 1) != 0 {
            md5_update(ctx, zero_byte);
        } else {
            md5_update(ctx, first_byte);
        }
        n = n >> 1;
    }

    var final_buf: u8[16] = [0; 16];
    md5_final(ctx, final_buf);

    for r in 1000 {
        apr1_round(r, password, salt_slice, final_buf);
    }

    apr1_encode(final_buf, out);
}
