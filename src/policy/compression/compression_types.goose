namespace silly;

enum CompressionCodec {
    Identity,
    Gzip,
    Zstd,
    Brotli,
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
