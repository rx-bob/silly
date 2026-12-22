#include <assert.h>
#include <dlfcn.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <zlib.h>

struct silly_bytes_in { const uint8_t *data; int64_t len; };
struct silly_bytes_out { uint8_t *data; int64_t len; };

extern int32_t silly_compress_codec_available(int32_t codec);
extern int64_t silly_compress_oneshot(int32_t codec, int32_t quality, struct silly_bytes_in in, struct silly_bytes_out out);
extern int64_t silly_compress_stream_open(int32_t codec, int32_t quality);
extern int32_t silly_compress_stream_step(int64_t handle, struct silly_bytes_in in, struct silly_bytes_out out,
                                          int32_t flush_mode, int64_t *consumed_out, int64_t *produced_out);
extern void silly_compress_stream_close(int64_t handle);
extern int64_t silly_compress_active_slots(void);

static int decompress_gzip(const uint8_t *in, size_t in_len, uint8_t *out, size_t out_cap, size_t *out_len) {
    z_stream zs;
    memset(&zs, 0, sizeof(zs));
    if (inflateInit2(&zs, 15 + 16) != Z_OK) return 0;
    zs.next_in = (Bytef *)(uintptr_t)in;
    zs.avail_in = (uInt)in_len;
    zs.next_out = (Bytef *)out;
    zs.avail_out = (uInt)out_cap;
    int rc = inflate(&zs, Z_FINISH);
    *out_len = (size_t)zs.total_out;
    inflateEnd(&zs);
    return rc == Z_STREAM_END;
}

static int decompress_zstd(const uint8_t *in, size_t in_len, uint8_t *out, size_t out_cap, size_t *out_len) {
    void *lib = dlopen("/opt/homebrew/lib/libzstd.1.dylib", RTLD_NOW | RTLD_LOCAL);
    if (!lib) lib = dlopen("libzstd.so.1", RTLD_NOW | RTLD_LOCAL);
    assert(lib != NULL);
    size_t (*fn)(void *, size_t, const void *, size_t);
    unsigned (*is_err)(size_t);
    void *s1 = dlsym(lib, "ZSTD_decompress");
    void *s2 = dlsym(lib, "ZSTD_isError");
    memcpy(&fn, &s1, sizeof(fn));
    memcpy(&is_err, &s2, sizeof(is_err));
    size_t rc = fn(out, out_cap, in, in_len);
    if (is_err(rc)) return 0;
    *out_len = rc;
    return 1;
}

static int decompress_brotli(const uint8_t *in, size_t in_len, uint8_t *out, size_t out_cap, size_t *out_len) {
    void *lib = dlopen("/opt/homebrew/lib/libbrotlidec.1.dylib", RTLD_NOW | RTLD_LOCAL);
    if (!lib) lib = dlopen("libbrotlidec.so.1", RTLD_NOW | RTLD_LOCAL);
    assert(lib != NULL);
    int (*fn)(size_t, const uint8_t *, size_t *, uint8_t *);
    void *s1 = dlsym(lib, "BrotliDecoderDecompress");
    memcpy(&fn, &s1, sizeof(fn));
    size_t decoded = out_cap;
    int rc = fn(in_len, in, &decoded, out);
    *out_len = decoded;
    return rc == 1;
}

static void verify_roundtrip(int32_t codec, const uint8_t *comp, size_t comp_len,
                             const uint8_t *orig, size_t orig_len) {
    uint8_t dec[8192];
    size_t dec_len = 0;
    int ok = 0;
    if (codec == 1) ok = decompress_gzip(comp, comp_len, dec, sizeof(dec), &dec_len);
    else if (codec == 2) ok = decompress_zstd(comp, comp_len, dec, sizeof(dec), &dec_len);
    else if (codec == 3) ok = decompress_brotli(comp, comp_len, dec, sizeof(dec), &dec_len);
    assert(ok == 1);
    assert(dec_len == orig_len);
    assert(memcmp(dec, orig, orig_len) == 0);
}

static void test_oneshot(int32_t codec, int32_t quality, const uint8_t *payload, size_t len) {
    uint8_t out[8192];
    struct silly_bytes_in in = { payload, (int64_t)len };
    struct silly_bytes_out ob = { out, (int64_t)sizeof(out) };
    int64_t clen = silly_compress_oneshot(codec, quality, in, ob);
    assert(clen > 0);
    verify_roundtrip(codec, out, (size_t)clen, payload, len);

    uint8_t tiny[4];
    struct silly_bytes_out tb = { tiny, (int64_t)sizeof(tiny) };
    assert(silly_compress_oneshot(codec, quality, in, tb) < 0);
    assert(silly_compress_active_slots() == 0);
}

static void test_streaming_tiny_and_sync(int32_t codec, int32_t quality, const uint8_t *payload, size_t len) {
    int64_t h = silly_compress_stream_open(codec, quality);
    assert(h > 0);
    assert(silly_compress_active_slots() == 1);

    uint8_t comp[8192];
    size_t comp_pos = 0;
    size_t half = len / 2;
    size_t in_pos = 0;
    int saw_more_output = 0;

    /* First half with NO_FLUSH, then SYNC_FLUSH */
    while (in_pos < half) {
        uint8_t chunk_out[16];
        struct silly_bytes_in ib = { payload + in_pos, (int64_t)(half - in_pos) };
        struct silly_bytes_out ob = { chunk_out, (int64_t)sizeof(chunk_out) };
        int64_t cons = 0, prod = 0;
        int32_t rc = silly_compress_stream_step(h, ib, ob, 0, &cons, &prod);
        assert(rc == 0 || rc == 1);
        if (rc == 1) saw_more_output = 1;
        memcpy(comp + comp_pos, chunk_out, (size_t)prod);
        comp_pos += (size_t)prod;
        in_pos += (size_t)cons;
    }

    for (;;) {
        uint8_t chunk_out[16];
        struct silly_bytes_in ib = { NULL, 0 };
        struct silly_bytes_out ob = { chunk_out, (int64_t)sizeof(chunk_out) };
        int64_t cons = 0, prod = 0;
        int32_t rc = silly_compress_stream_step(h, ib, ob, 1 /* SYNC_FLUSH */, &cons, &prod);
        assert(rc == 0 || rc == 1);
        memcpy(comp + comp_pos, chunk_out, (size_t)prod);
        comp_pos += (size_t)prod;
        if (rc == 0) break;
        saw_more_output = 1;
    }

    /* Second half + FINISH */
    while (in_pos < len) {
        uint8_t chunk_out[16];
        struct silly_bytes_in ib = { payload + in_pos, (int64_t)(len - in_pos) };
        struct silly_bytes_out ob = { chunk_out, (int64_t)sizeof(chunk_out) };
        int64_t cons = 0, prod = 0;
        int32_t rc = silly_compress_stream_step(h, ib, ob, 0, &cons, &prod);
        assert(rc == 0 || rc == 1);
        if (rc == 1) saw_more_output = 1;
        memcpy(comp + comp_pos, chunk_out, (size_t)prod);
        comp_pos += (size_t)prod;
        in_pos += (size_t)cons;
    }

    for (;;) {
        uint8_t chunk_out[16];
        struct silly_bytes_in ib = { NULL, 0 };
        struct silly_bytes_out ob = { chunk_out, (int64_t)sizeof(chunk_out) };
        int64_t cons = 0, prod = 0;
        int32_t rc = silly_compress_stream_step(h, ib, ob, 2 /* FINISH */, &cons, &prod);
        assert(rc == 1 || rc == 2);
        memcpy(comp + comp_pos, chunk_out, (size_t)prod);
        comp_pos += (size_t)prod;
        if (rc == 2) break;
        saw_more_output = 1;
    }

    assert(saw_more_output == 1);
    verify_roundtrip(codec, comp, comp_pos, payload, len);

    silly_compress_stream_close(h);
    silly_compress_stream_close(h); /* double-close safe */
    assert(silly_compress_active_slots() == 0);

    /* Stale handle rejected */
    uint8_t tmp[16];
    struct silly_bytes_in ib = { NULL, 0 };
    struct silly_bytes_out ob = { tmp, 16 };
    int64_t c = 0, p = 0;
    assert(silly_compress_stream_step(h, ib, ob, 2, &c, &p) == -1);
}

static void test_slot_cap(void) {
    int64_t handles[256];
    for (int i = 0; i < 256; i++) {
        handles[i] = silly_compress_stream_open(1, 1);
        assert(handles[i] > 0);
    }
    assert(silly_compress_active_slots() == 256);
    assert(silly_compress_stream_open(1, 1) == 0);
    for (int i = 0; i < 256; i++) {
        silly_compress_stream_close(handles[i]);
    }
    assert(silly_compress_active_slots() == 0);
}

int main(void) {
    assert(silly_compress_codec_available(0) == 0);
    assert(silly_compress_codec_available(1) == 1);
    assert(silly_compress_codec_available(2) == 1);
    assert(silly_compress_codec_available(3) == 1);
    assert(silly_compress_codec_available(99) == 0);

    uint8_t payload[2048];
    for (size_t i = 0; i < sizeof(payload); i++) {
        payload[i] = (uint8_t)('A' + (i % 26));
    }

    int32_t codecs[] = { 1, 2, 3 };
    int32_t quals[] = { 1, 3, 1 };
    for (int i = 0; i < 3; i++) {
        test_oneshot(codecs[i], quals[i], payload, sizeof(payload));
        test_streaming_tiny_and_sync(codecs[i], quals[i], payload, sizeof(payload));
    }
    test_slot_cap();
    printf("compress_codecs_native_test: all assertions passed\n");
    return 0;
}
