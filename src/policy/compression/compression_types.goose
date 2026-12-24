namespace silly;

import src.http.core.http_headers;

enum CompressionCodec {
    Identity,
    Gzip,
    Zstd,
    Brotli,
}

enum CompressionHint {
    Auto,
    Disable,
    Enable,
    EnableGzip,
    EnableBrotli,
    EnableZstd,
}

struct CompressionOptions {
    enabled: bool = false,
    gzip: bool = false,
    gzip_quality: i32 = 1,
    brotli: bool = false,
    brotli_quality: i32 = 1,
    zstd: bool = false,
    zstd_quality: i32 = 3,
    min_size: i64 = 100,
}

struct CompressionDecision {
    codec: CompressionCodec = CompressionCodec.Identity,
    quality: i32 = 0,
    eligible: bool = false,
}

fn compression_on() -> CompressionOptions {
    return CompressionOptions {
        enabled: true,
        gzip: true,
        brotli: true,
        zstd: true,
    };
}

fn compression_off() -> CompressionOptions {
    return CompressionOptions {
    };
}

fn compression_gzip_only() -> CompressionOptions {
    return CompressionOptions {
        enabled: true,
        gzip: true,
    };
}

fn valid_compression_options(opts: CompressionOptions) -> bool {
    if opts.gzip_quality < 0 || opts.gzip_quality > 9 {
        return false;
    }
    if opts.brotli_quality < 0 || opts.brotli_quality > 11 {
        return false;
    }
    if opts.zstd_quality < 1 || opts.zstd_quality > 22 {
        return false;
    }
    if opts.min_size < 0 {
        return false;
    }
    return true;
}

fn compression_codec_token(codec: CompressionCodec) -> const u8[:] {
    match codec {
        Brotli => {
            return "br";
        },
        Zstd => {
            return "zstd";
        },
        Gzip => {
            return "gzip";
        },
        Identity => {
            return "";
        },
    }
}

fn compression_codec_quality(opts: CompressionOptions, codec: CompressionCodec) -> i32 {
    match codec {
        Brotli => {
            return opts.brotli_quality;
        },
        Zstd => {
            return opts.zstd_quality;
        },
        Gzip => {
            return opts.gzip_quality;
        },
        Identity => {
            return 0;
        },
    }
}

fn parse_compression_hint(value: const u8[:]) -> CompressionHint {
    let trimmed = trim_http_space(value);
    if trimmed.len == 0 {
        return CompressionHint.Auto;
    }
    if header_name_equal(trimmed, "off") {
        return CompressionHint.Disable;
    }
    if header_name_equal(trimmed, "on") {
        return CompressionHint.Enable;
    }
    if header_name_equal(trimmed, "gzip") {
        return CompressionHint.EnableGzip;
    }
    if header_name_equal(trimmed, "br") {
        return CompressionHint.EnableBrotli;
    }
    if header_name_equal(trimmed, "zstd") {
        return CompressionHint.EnableZstd;
    }
    if header_name_equal(trimmed, "auto") {
        return CompressionHint.Auto;
    }
    return CompressionHint.Auto;
}

fn compression_hint_token(hint: CompressionHint) -> const u8[:] {
    match hint {
        Auto => {
            return "auto";
        },
        Disable => {
            return "off";
        },
        Enable => {
            return "on";
        },
        EnableGzip => {
            return "gzip";
        },
        EnableBrotli => {
            return "br";
        },
        EnableZstd => {
            return "zstd";
        },
    }
}

fn compression_codecs(
    gzip_q: i32 = -1,
    brotli_q: i32 = -1,
    zstd_q: i32 = -1,
    min_size: i64 = 100,
) -> CompressionOptions {
    let use_gzip = gzip_q >= 0;
    let use_brotli = brotli_q >= 0;
    let use_zstd = zstd_q >= 0;
    var gq: i32 = 1;
    if use_gzip {
        gq = gzip_q;
    }
    var bq: i32 = 1;
    if use_brotli {
        bq = brotli_q;
    }
    var zq: i32 = 3;
    if use_zstd {
        zq = zstd_q;
    }
    return CompressionOptions {
        enabled: use_gzip || use_brotli || use_zstd,
        gzip: use_gzip,
        gzip_quality: gq,
        brotli: use_brotli,
        brotli_quality: bq,
        zstd: use_zstd,
        zstd_quality: zq,
        min_size: min_size,
    };
}
