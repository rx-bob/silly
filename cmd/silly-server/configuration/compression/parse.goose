namespace standalone;

import yaml.nodes;

const COMPRESS_MIN_SIZE_MAX: i64 = 104857600;

fn parse_compress_uint(text: const u8[:], max_val: i64, out: i64&) -> bool {
    if text.len == 0 {
        return false;
    }
    var acc: i64 = 0;
    for i in text.len {
        let ch = text[i];
        if ch < '0' || ch > '9' {
            return false;
        }
        let digit = (ch - '0') as i64;
        if acc > (max_val - digit) / 10 {
            return false;
        }
        acc = acc * 10 + digit;
    }
    out = acc;
    return true;
}

struct CompressCodecSpec {
    min_q: i64,
    max_q: i64,
    default_q: i64,
}

fn parse_compress_codec(
    doc: YamlDocument&,
    val_id: i64,
    spec: CompressCodecSpec,
    enabled: bool&,
    quality: i32&,
    result: ConfigResult&,
) -> bool {
    if !is_scalar(doc, val_id) {
        return compile_error(result, doc, val_id, "compress codec value must be a scalar");
    }
    let text = yaml_text(doc, val_id);
    if text == "ON" {
        enabled = true;
        quality = spec.default_q as i32;
        return true;
    }
    if text == "OFF" {
        enabled = false;
        return true;
    }
    var q: i64 = 0;
    if !parse_compress_uint(text, spec.max_q, q) || q < spec.min_q {
        return compile_error(result, doc, val_id, "compress codec quality out of range");
    }
    enabled = true;
    quality = q as i32;
    return true;
}

fn parse_compress_sequence(
    doc: YamlDocument&,
    val_id: i64,
    opts: silly::CompressionOptions&,
    result: ConfigResult&,
) -> bool {
    var edge = doc.nodes[val_id].first;
    if edge < 0 {
        return compile_error(result, doc, val_id, "compress sequence must not be empty");
    }
    var seen_gzip = false;
    var seen_brotli = false;
    var seen_zstd = false;
    while edge >= 0 {
        let item_id = doc.edges[edge].value;
        if !is_scalar(doc, item_id) {
            return compile_error(result, doc, item_id, "compress sequence items must be scalars");
        }
        let item = yaml_text(doc, item_id);
        if item == "gzip" {
            if seen_gzip {
                return compile_error(result, doc, item_id, "duplicate compress codec");
            }
            seen_gzip = true;
            opts.gzip = true;
            opts.gzip_quality = 1;
        } else if item == "br" || item == "brotli" {
            if seen_brotli {
                return compile_error(result, doc, item_id, "duplicate compress codec");
            }
            seen_brotli = true;
            opts.brotli = true;
            opts.brotli_quality = 1;
        } else if item == "zstd" {
            if seen_zstd {
                return compile_error(result, doc, item_id, "duplicate compress codec");
            }
            seen_zstd = true;
            opts.zstd = true;
            opts.zstd_quality = 3;
        } else {
            return compile_error(result, doc, item_id, "unknown compress codec");
        }
        edge = doc.edges[edge].next;
    }
    opts.enabled = opts.gzip || opts.brotli || opts.zstd;
    return true;
}

fn parse_compress_mapping(
    doc: YamlDocument&,
    val_id: i64,
    opts: silly::CompressionOptions&,
    result: ConfigResult&,
) -> bool {
    var seen_gzip = false;
    var seen_brotli = false;
    var seen_zstd = false;
    var edge = doc.nodes[val_id].first;
    while edge >= 0 {
        let key_id = doc.edges[edge].key;
        let key = yaml_text(doc, key_id);
        let cval = doc.edges[edge].value;
        if key == "gzip" {
            if seen_gzip {
                return compile_error(result, doc, key_id, "duplicate compress codec");
            }
            seen_gzip = true;
            let spec = CompressCodecSpec {
                min_q: 0,
                max_q: 9,
                default_q: 1
            };
            if !parse_compress_codec(doc, cval, spec, opts.gzip, opts.gzip_quality, result) {
                return false;
            }
        } else if key == "brotli" || key == "br" {
            if seen_brotli {
                return compile_error(result, doc, key_id, "duplicate compress codec");
            }
            seen_brotli = true;
            let spec = CompressCodecSpec {
                min_q: 0,
                max_q: 11,
                default_q: 1
            };
            if !parse_compress_codec(doc, cval, spec, opts.brotli, opts.brotli_quality, result) {
                return false;
            }
        } else if key == "zstd" {
            if seen_zstd {
                return compile_error(result, doc, key_id, "duplicate compress codec");
            }
            seen_zstd = true;
            let spec = CompressCodecSpec {
                min_q: 1,
                max_q: 22,
                default_q: 3
            };
            if !parse_compress_codec(doc, cval, spec, opts.zstd, opts.zstd_quality, result) {
                return false;
            }
        } else {
            return compile_error(result, doc, key_id, "unknown compress codec");
        }
        edge = doc.edges[edge].next;
    }
    opts.enabled = opts.gzip || opts.brotli || opts.zstd;
    return true;
}

fn parse_compress_directive(doc: YamlDocument&, val_id: i64, settings: Settings&,
    result: ConfigResult&) -> bool {
        var opts = silly::CompressionOptions {
            min_size: settings.compression.min_size,
        };
        if is_scalar(doc, val_id) {
            let text = yaml_text(doc, val_id);
            if text == "ON" {
                opts = silly::compression_on();
                opts.min_size = settings.compression.min_size;
                settings.compression = opts;
                return true;
            }
            if text == "OFF" {
                settings.compression = opts;
                return true;
            }
            return compile_error(result, doc, val_id, "compress requires ON, OFF, sequence, or mapping");
        }
        if is_sequence(doc, val_id) {
            if !parse_compress_sequence(doc, val_id, opts, result) {
                return false;
            }
            settings.compression = opts;
            return true;
        }
        if !is_mapping(doc, val_id) {
            return compile_error(result, doc, val_id, "compress requires ON, OFF, sequence, or mapping");
        }
        if !parse_compress_mapping(doc, val_id, opts, result) {
            return false;
        }
        settings.compression = opts;
        return true;
    }

fn parse_gzip_directive(doc: YamlDocument&, val_id: i64, settings: Settings&,
    result: ConfigResult&) -> bool {
        if !is_scalar(doc, val_id) {
            return compile_error(result, doc, val_id, "gzip requires ON or OFF");
        }
        let text = yaml_text(doc, val_id);
        var opts = silly::CompressionOptions {
            min_size: settings.compression.min_size,
        };
        if text == "ON" {
            opts.enabled = true;
            opts.gzip = true;
            opts.gzip_quality = 1;
        } else if text != "OFF" {
            return compile_error(result, doc, val_id, "gzip requires ON or OFF");
        }
        settings.compression = opts;
        return true;
    }

fn parse_compress_min_size_directive(doc: YamlDocument&, val_id: i64, settings: Settings&,
    result: ConfigResult&) -> bool {
        if !is_scalar(doc, val_id) {
            return compile_error(result, doc, val_id, "compress-minimum-size requires a non-negative integer");
        }
        var size: i64 = 0;
        if !parse_compress_uint(yaml_text(doc, val_id), COMPRESS_MIN_SIZE_MAX, size) {
            return compile_error(result, doc, val_id, "compress-minimum-size must be 0..104857600");
        }
        settings.compression.min_size = size;
        return true;
    }

fn read_compression_directives(doc: YamlDocument&, id: i64, settings: Settings&,
    declared_compress: bool&, declared_min_size: bool&, result: ConfigResult&) -> bool {
        var edge = doc.nodes[id].first;
        while edge >= 0 {
            let key = yaml_text(doc, doc.edges[edge].key);
            let val_id = doc.edges[edge].value;
            if key == "compress" {
                if !parse_compress_directive(doc, val_id, settings, result) {
                    return false;
                }
                declared_compress = true;
            } else if key == "gzip" {
                if !parse_gzip_directive(doc, val_id, settings, result) {
                    return false;
                }
                declared_compress = true;
            } else if key == "compress-minimum-size" {
                if !parse_compress_min_size_directive(doc, val_id, settings, result) {
                    return false;
                }
                declared_min_size = true;
            }
            edge = doc.edges[edge].next;
        }
        return true;
    }
