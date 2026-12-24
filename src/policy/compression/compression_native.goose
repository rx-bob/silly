namespace silly;

const COMPRESS_CODEC_GUNZIP: i32 = 4;

const COMPRESS_FLUSH_NONE: i32 = 0;
const COMPRESS_FLUSH_SYNC: i32 = 1;
const COMPRESS_FLUSH_FINISH: i32 = 2;

const COMPRESS_STEP_OK: i32 = 0;
const COMPRESS_STEP_MORE_OUTPUT: i32 = 1;
const COMPRESS_STEP_DONE: i32 = 2;
const COMPRESS_STEP_ERROR: i32 = -1;

extern fn silly_compress_codec_available(codec: i32) -> i32;

extern fn silly_compress_oneshot(codec: i32, quality: i32, input: const u8[:], output: u8[:]) -> i64;

extern fn silly_compress_stream_open(codec: i32, quality: i32) -> i64;

extern fn silly_compress_stream_step(
    handle: i64,
    input: const u8[:],
    output: u8[:],
    flush_mode: i32,
    consumed_out: i64&,
    produced_out: i64&,
) -> i32;

extern fn silly_compress_stream_close(handle: i64);

extern fn silly_compress_active_slots() -> i64;

fn compression_codec_id(codec: CompressionCodec) -> i32 {
    match codec {
        Gzip => {
            return 1;
        },
        Zstd => {
            return 2;
        },
        Brotli => {
            return 3;
        },
        Identity => {
            return 0;
        },
    }
}

fn compression_codec_available(codec: CompressionCodec) -> bool {
    let id = compression_codec_id(codec);
    if id == 0 {
        return true;
    }
    return silly_compress_codec_available(id) != 0;
}

fn runtime_available_codec_mask() -> u8 {
    var mask: u8 = 0;
    if silly_compress_codec_available(1) != 0 {
        mask = mask | 1;
    }
    if silly_compress_codec_available(2) != 0 {
        mask = mask | 2;
    }
    if silly_compress_codec_available(3) != 0 {
        mask = mask | 4;
    }
    return mask;
}

fn compress_oneshot(codec: CompressionCodec, quality: i32, input: const u8[:], output: u8[:]) -> i64 {
    let id = compression_codec_id(codec);
    if id == 0 {
        return -1;
    }
    return silly_compress_oneshot(id, quality, input, output);
}

fn compress_stream_open(codec: CompressionCodec, quality: i32) -> i64 {
    let id = compression_codec_id(codec);
    if id == 0 {
        return 0;
    }
    return silly_compress_stream_open(id, quality);
}

fn compress_stream_step(
    handle: i64,
    input: const u8[:],
    output: u8[:],
    flush_mode: i32,
    consumed_out: i64&,
    produced_out: i64&,
) -> i32 {
    return silly_compress_stream_step(handle, input, output, flush_mode, consumed_out, produced_out);
}

fn compress_stream_close(handle: i64) {
    silly_compress_stream_close(handle);
}

fn gunzip_stream_open() -> i64 {
    return silly_compress_stream_open(COMPRESS_CODEC_GUNZIP, 0);
}

fn compress_active_slots() -> i64 {
    return silly_compress_active_slots();
}
