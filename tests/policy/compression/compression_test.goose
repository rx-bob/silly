import quill from "../../../vendors/quill";
import silly from "../../..";
import std;

fn assert_codec(actual: silly::CompressionCodec, expected: silly::CompressionCodec) {
    assert(actual == expected);
}

fn test_option_validation() {
    assert(silly::valid_compression_options(silly::compression_off()));
    assert(silly::valid_compression_options(silly::compression_on()));
    assert(silly::valid_compression_options(silly::compression_gzip_only()));

    var o = silly::compression_on();
    o.gzip_quality = 0;
    o.brotli_quality = 0;
    o.zstd_quality = 1;
    o.min_size = 0;
    assert(silly::valid_compression_options(o));

    o.gzip_quality = 9;
    o.brotli_quality = 11;
    o.zstd_quality = 22;
    assert(silly::valid_compression_options(o));

    var bad = silly::compression_on();
    bad.gzip_quality = -1;
    assert(!silly::valid_compression_options(bad));
    bad.gzip_quality = 10;
    assert(!silly::valid_compression_options(bad));

    bad = silly::compression_on();
    bad.brotli_quality = -1;
    assert(!silly::valid_compression_options(bad));
    bad.brotli_quality = 12;
    assert(!silly::valid_compression_options(bad));

    bad = silly::compression_on();
    bad.zstd_quality = 0;
    assert(!silly::valid_compression_options(bad));
    bad.zstd_quality = 23;
    assert(!silly::valid_compression_options(bad));

    bad = silly::compression_on();
    bad.min_size = -1;
    assert(!silly::valid_compression_options(bad));

    assert(silly::compression_codec_token(silly::CompressionCodec.Brotli) == "br");
    assert(silly::compression_codec_token(silly::CompressionCodec.Zstd) == "zstd");
    assert(silly::compression_codec_token(silly::CompressionCodec.Gzip) == "gzip");
    assert(silly::compression_codec_token(silly::CompressionCodec.Identity) == "");

    var q_opts = silly::compression_on();
    q_opts.gzip_quality = 6;
    q_opts.brotli_quality = 4;
    q_opts.zstd_quality = 5;
    assert(silly::compression_codec_quality(q_opts, silly::CompressionCodec.Gzip) == 6);
    assert(silly::compression_codec_quality(q_opts, silly::CompressionCodec.Brotli) == 4);
    assert(silly::compression_codec_quality(q_opts, silly::CompressionCodec.Zstd) == 5);
    assert(silly::compression_codec_quality(q_opts, silly::CompressionCodec.Identity) == 0);
}

fn test_tie_break_and_q_values() {
    let opts = silly::compression_on();
    let pref_all = silly::parse_accept_encoding("gzip, zstd, br", true);
    assert_codec(silly::negotiate_compression_codec(pref_all, opts, silly::SIDECAR_ALL, false), silly::CompressionCodec.Brotli);

    let pref_zg = silly::parse_accept_encoding("gzip, zstd", true);
    assert_codec(silly::negotiate_compression_codec(pref_zg, opts, silly::SIDECAR_ALL, false), silly::CompressionCodec.Zstd);

    let pref_q = silly::parse_accept_encoding("gzip;q=1.0, br;q=0.5, zstd;q=0.8", true);
    assert_codec(silly::negotiate_compression_codec(pref_q, opts, silly::SIDECAR_ALL, false), silly::CompressionCodec.Gzip);

    let pref_q0 = silly::parse_accept_encoding("br;q=0, zstd;q=0, gzip;q=0.5", true);
    assert_codec(silly::negotiate_compression_codec(pref_q0, opts, silly::SIDECAR_ALL, false), silly::CompressionCodec.Gzip);

    let pref_wild = silly::parse_accept_encoding("*", true);
    assert_codec(silly::negotiate_compression_codec(pref_wild, opts, silly::SIDECAR_ALL, false), silly::CompressionCodec.Brotli);

    let pref_wild0 = silly::parse_accept_encoding("*;q=0", true);
    assert_codec(silly::negotiate_compression_codec(pref_wild0, opts, silly::SIDECAR_ALL, false), silly::CompressionCodec.Identity);
}

fn test_availability_and_disabled() {
    let opts = silly::compression_on();
    let pref_all = silly::parse_accept_encoding("gzip, zstd, br", true);

    assert_codec(silly::negotiate_compression_codec(pref_all, silly::compression_off(), silly::SIDECAR_ALL, false), silly::CompressionCodec.Identity);
    assert_codec(silly::negotiate_compression_codec(pref_all, opts, silly::SIDECAR_GZIP | silly::SIDECAR_ZSTD, false), silly::CompressionCodec.Zstd);
    assert_codec(silly::negotiate_compression_codec(pref_all, opts, silly::SIDECAR_GZIP, false), silly::CompressionCodec.Gzip);
    assert_codec(silly::negotiate_compression_codec(pref_all, opts, silly::SIDECAR_NONE, false), silly::CompressionCodec.Identity);
    assert_codec(silly::negotiate_compression_codec(pref_all, silly::compression_gzip_only(), silly::SIDECAR_ALL, false), silly::CompressionCodec.Gzip);
    assert_codec(silly::negotiate_compression_codec(pref_all, opts, silly::SIDECAR_ALL, true), silly::CompressionCodec.Identity);

    let invalid_pref = silly::parse_accept_encoding("br;bad=1", true);
    assert_codec(silly::negotiate_compression_codec(invalid_pref, opts, silly::SIDECAR_ALL, false), silly::CompressionCodec.Identity);
}

fn test_multi_header_and_overflow() {
    let opts = silly::compression_on();
    let headers: silly::HeaderView[3] = [
        silly::HeaderView { name: "Host", value: "example.com" },
        silly::HeaderView { name: "Accept-Encoding", value: "gzip;q=0.5" },
        silly::HeaderView { name: "accept-encoding", value: "br;q=0.8" },
    ];
    let res = silly::parse_request_accept_encoding(headers);
    assert(!res.overflow);
    assert(res.pref.valid);
    assert_codec(silly::negotiate_compression_codec(res.pref, opts, silly::SIDECAR_ALL, res.overflow), silly::CompressionCodec.Brotli);

    var big: u8[4097];
    for i in 4097 {
        big[i] = 'a';
    }
    let big_headers: silly::HeaderView[1] = [
        silly::HeaderView { name: "Accept-Encoding", value: big[..4097] },
    ];
    let big_res = silly::parse_request_accept_encoding(big_headers);
    assert(big_res.overflow);
    assert(!big_res.pref.valid);
    assert_codec(silly::negotiate_compression_codec(big_res.pref, opts, silly::SIDECAR_ALL, big_res.overflow), silly::CompressionCodec.Identity);
}

fn main() {
    test_option_validation();
    test_tie_break_and_q_values();
    test_availability_and_disabled();
    test_multi_header_and_overflow();

}
