namespace silly;

fn negotiate_compression_codec(
    pref: EncodingPreference,
    opts: CompressionOptions,
    available_mask: u8,
    overflow: bool,
    hint: CompressionHint = CompressionHint.Auto,
) -> CompressionCodec {
    if !opts.enabled || overflow || !pref.valid {
        return CompressionCodec.Identity;
    }
    match hint {
        Disable => {
            return CompressionCodec.Identity;
        },
        EnableGzip => {
            if opts.gzip && (available_mask & SIDECAR_GZIP) != 0 && pref.gzip > 0 {
                return CompressionCodec.Gzip;
            }
            return CompressionCodec.Identity;
        },
        EnableBrotli => {
            if opts.brotli && (available_mask & SIDECAR_BROTLI) != 0 && pref.brotli > 0 {
                return CompressionCodec.Brotli;
            }
            return CompressionCodec.Identity;
        },
        EnableZstd => {
            if opts.zstd && (available_mask & SIDECAR_ZSTD) != 0 && pref.zstd > 0 {
                return CompressionCodec.Zstd;
            }
            return CompressionCodec.Identity;
        },
        _ => {
        },
    }
    var best = CompressionCodec.Identity;
    var best_q: i32 = 0;
    if opts.brotli && (available_mask & SIDECAR_BROTLI) != 0 && pref.brotli > best_q {
        best = CompressionCodec.Brotli;
        best_q = pref.brotli;
    }
    if opts.zstd && (available_mask & SIDECAR_ZSTD) != 0 && pref.zstd > best_q {
        best = CompressionCodec.Zstd;
        best_q = pref.zstd;
    }
    if opts.gzip && (available_mask & SIDECAR_GZIP) != 0 && pref.gzip > best_q {
        best = CompressionCodec.Gzip;
        best_q = pref.gzip;
    }
    return best;
}

struct ParsedAcceptEncoding {
    pref: EncodingPreference = EncodingPreference {
    },
    overflow: bool = false,
}

fn parse_request_accept_encoding(headers: const HeaderView[:]) -> ParsedAcceptEncoding {
    var buf: u8[4096];
    var pos: i64 = 0;
    var found = false;
    for i in headers.len {
        let header = headers[i];
        if !header_name_equal(header.name, "accept-encoding") {
            continue;
        }
        if found {
            if pos + 2 > 4096 {
                return ParsedAcceptEncoding {
                    pref: EncodingPreference {
                        valid: false,
                    },
                    overflow: true,
                };
            }
            buf[pos] = ',';
            buf[pos + 1] = ' ';
            pos += 2;
        }
        if pos + header.value.len > 4096 {
            return ParsedAcceptEncoding {
                pref: EncodingPreference {
                    valid: false,
                },
                overflow: true,
            };
        }
        for j in header.value.len {
            buf[pos + j] = header.value[j];
        }
        pos += header.value.len;
        found = true;
    }
    let pref = parse_accept_encoding(buf[..pos], found);
    return ParsedAcceptEncoding {
        pref: pref,
        overflow: false,
    };
}
