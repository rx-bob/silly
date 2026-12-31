namespace crypto_test;

import quill from "../../../vendors/quill";
import silly from "../../..";

import std;

fn hex_nibble(b: u8) -> u8 {
    if b < 10 {
        return '0' + b;
    }
    return 'a' + (b - 10);
}

fn to_hex_16(digest: u8[16], out: u8[32]&) {
    for i in 16 {
        out[i * 2] = hex_nibble((digest[i] >> 4) & 0x0F);
        out[i * 2 + 1] = hex_nibble(digest[i] & 0x0F);
    }
}

fn to_hex_20(digest: u8[20], out: u8[40]&) {
    for i in 20 {
        out[i * 2] = hex_nibble((digest[i] >> 4) & 0x0F);
        out[i * 2 + 1] = hex_nibble(digest[i] & 0x0F);
    }
}

fn md5_hex(input: const u8[:], expected: const u8[:]) {
    var ctx = silly::Md5State {
    };
    silly::md5_init(ctx);
    silly::md5_update(ctx, input);
    var digest: u8[16] = [0; 16];
    silly::md5_final(ctx, digest);
    var hex: u8[32] = [0; 32];
    to_hex_16(digest, hex);
    assert(silly::ct_fixed_eq(hex, expected));
}

fn sha1_hex(input: const u8[:], expected: const u8[:]) {
    var ctx = silly::Sha1State {
    };
    silly::sha1_init(ctx);
    silly::sha1_update(ctx, input);
    var digest: u8[20] = [0; 20];
    silly::sha1_final(ctx, digest);
    var hex: u8[40] = [0; 40];
    to_hex_20(digest, hex);
    assert(silly::ct_fixed_eq(hex, expected));
}

fn test_md5_vectors() {
    md5_hex("", "d41d8cd98f00b204e9800998ecf8427e");
    md5_hex("a", "0cc175b9c0f1b6a831c399e269772661");
    md5_hex("abc", "900150983cd24fb0d6963f7d28e17f72");
    md5_hex("message digest", "f96b697d7cb7938d525a2f31aaf161d0");

    var b55: u8[55] = [0; 55];
    for i in 55 {
        b55[i] = 'a';
    }
    md5_hex(b55, "ef1772b6dff9a122358552954ad0df65");

    var b56: u8[56] = [0; 56];
    for i in 56 {
        b56[i] = 'a';
    }
    md5_hex(b56, "3b0c8ac703f828b04c6c197006d17218");

    var b64: u8[64] = [0; 64];
    for i in 64 {
        b64[i] = 'a';
    }
    md5_hex(b64, "014842d480b571495a4a0363793f7367");

    var b128: u8[128] = [0; 128];
    for i in 128 {
        b128[i] = 'a';
    }
    md5_hex(b128, "e510683b3f5ffe4093d021808bc6ff70");

    var ctx = silly::Md5State {
    };
    silly::md5_init(ctx);
    silly::md5_update(ctx, b128[0..17]);
    silly::md5_update(ctx, b128[17..80]);
    silly::md5_update(ctx, b128[80..128]);
    var digest: u8[16] = [0; 16];
    silly::md5_final(ctx, digest);
    var hex: u8[32] = [0; 32];
    to_hex_16(digest, hex);
    assert(silly::ct_fixed_eq(hex, "e510683b3f5ffe4093d021808bc6ff70"));
}

fn test_apr1_vectors() {
    var out: u8[22] = [0; 22];
    silly::apr1_hash("", "12345678", out);
    assert(silly::ct_fixed_eq(out, "sHuPAw7VA9xjRbJz7zKV7/"));

    silly::apr1_hash("secret", "12345678", out);
    assert(silly::ct_fixed_eq(out, "0lqb/6VUFP8JY/s/jTrIk0"));

    silly::apr1_hash("abc", "a", out);
    assert(silly::ct_fixed_eq(out, "9kmg2WkoNEPUyg3u6kDI/1"));

    silly::apr1_hash("a_very_long_password_over_16_bytes_long", "SalT09./", out);
    assert(silly::ct_fixed_eq(out, "udBwqH3qToE/nuomGgMcf."));

    silly::apr1_hash("pass:with:colons", "xy", out);
    assert(silly::ct_fixed_eq(out, "k1rycgil74hK0hwY0Qcln1"));
}

fn test_sha1_vectors() {
    sha1_hex("", "da39a3ee5e6b4b0d3255bfef95601890afd80709");
    sha1_hex("abc", "a9993e364706816aba3e25717850c26c9cd0d89d");

    var b55: u8[55] = [0; 55];
    for i in 55 {
        b55[i] = 'a';
    }
    sha1_hex(b55, "c1c8bbdc22796e28c0e15163d20899b65621d65a");

    var b56: u8[56] = [0; 56];
    for i in 56 {
        b56[i] = 'a';
    }
    sha1_hex(b56, "c2db330f6083854c99d4b5bfb6e8f29f201be699");

    var b64: u8[64] = [0; 64];
    for i in 64 {
        b64[i] = 'a';
    }
    sha1_hex(b64, "0098ba824b5c16427bd7a1122a5a442a25ec644d");

    var ctx112 = silly::Sha1State {
    };
    silly::sha1_init(ctx112);
    silly::sha1_update(ctx112, "abcdbcdecdefdefgefghfghighijhijkijkljklmklmnlmnomnopnopq");
    silly::sha1_update(ctx112, "abcdbcdecdefdefgefghfghighijhijkijkljklmklmnlmnomnopnopq");
    var d112: u8[20] = [0; 20];
    silly::sha1_final(ctx112, d112);
    var h112: u8[40] = [0; 40];
    to_hex_20(d112, h112);
    assert(silly::ct_fixed_eq(h112, "afc53a4ea20856f98e08dc6f3a5c9833137768ed"));
}

fn test_base64_strict() {
    var out: u8[64] = [0; 64];
    var out_len: i64 = 0;

    assert(silly::base64_decode_strict("Zm9vOmJhcg==", out, out_len));
    assert(out_len == 7);
    assert(silly::ct_bytes_eq(out[0..out_len], "foo:bar"));

    assert(silly::base64_decode_strict("YQ==", out, out_len));
    assert(out_len == 1);
    assert(silly::ct_bytes_eq(out[0..out_len], "a"));

    assert(silly::base64_decode_strict("YWI=", out, out_len));
    assert(out_len == 2);
    assert(silly::ct_bytes_eq(out[0..out_len], "ab"));

    assert(!silly::base64_decode_strict("", out, out_len));
    assert(!silly::base64_decode_strict("YQ", out, out_len));
    assert(!silly::base64_decode_strict("Zm9v OmJh", out, out_len));
    assert(!silly::base64_decode_strict("Zm9v-mJh", out, out_len));
    assert(!silly::base64_decode_strict("Zm9v_mJh", out, out_len));
    assert(!silly::base64_decode_strict("Y=Q=", out, out_len));
    assert(!silly::base64_decode_strict("YR==", out, out_len));
    assert(!silly::base64_decode_strict("YWF=", out, out_len));
}

fn test_ct_eq() {
    assert(silly::ct_bytes_eq("abc", "abc"));
    assert(!silly::ct_bytes_eq("abc", "abd"));
    assert(!silly::ct_bytes_eq("abc", "ab"));
    assert(silly::ct_fixed_eq("1234", "1234"));
    assert(!silly::ct_fixed_eq("1234", "1235"));
}

fn::main() {
    crypto_test::test_md5_vectors();
    crypto_test::test_apr1_vectors();
    crypto_test::test_sha1_vectors();
    crypto_test::test_base64_strict();
    crypto_test::test_ct_eq();
    print("basic_auth crypto tests passed");
}
