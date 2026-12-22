#define _POSIX_C_SOURCE 200809L

#include <dlfcn.h>
#include <pthread.h>
#include <stddef.h>
#include <stdint.h>
#include <string.h>
#include <zlib.h>

#define SILLY_CODEC_GZIP 1
#define SILLY_CODEC_ZSTD 2
#define SILLY_CODEC_BROTLI 3
#define SILLY_FLUSH_NONE 0
#define SILLY_FLUSH_SYNC 1
#define SILLY_FLUSH_FINISH 2
#define SILLY_STEP_OK 0
#define SILLY_STEP_MORE_OUTPUT 1
#define SILLY_STEP_DONE 2
#define SILLY_STEP_ERROR (-1)
#define COMPRESS_SLOTS 256

struct silly_bytes_in { const uint8_t *data; int64_t len; };
struct silly_bytes_out { uint8_t *data; int64_t len; };
typedef struct BrotliEncoderStateStruct BrotliEncoderState;
typedef struct ZSTD_CCtx_s ZSTD_CCtx;
struct silly_zstd_in { const void *src; size_t size; size_t pos; };
struct silly_zstd_out { void *dst; size_t size; size_t pos; };

static int load_sym(void *lib, const char *name, void *out, size_t sz) {
    void *sym = dlsym(lib, name);
    if (!sym || sz != sizeof sym) return 0;
    memcpy(out, &sym, sz);
    return 1;
}

static void *open_first_lib(const char *const *paths, size_t count) {
    for (size_t i = 0; i < count; i++) {
        void *lib = dlopen(paths[i], RTLD_NOW | RTLD_LOCAL);
        if (lib) return lib;
    }
    return NULL;
}

static struct {
    BrotliEncoderState *(*create)(void *(*)(void *, size_t), void (*)(void *, void *), void *);
    void (*destroy)(BrotliEncoderState *);
    int (*set_param)(BrotliEncoderState *, int, uint32_t);
    int (*compress)(BrotliEncoderState *, int, size_t *, const uint8_t **, size_t *, uint8_t **, size_t *);
    int (*is_finished)(BrotliEncoderState *);
    int (*has_more)(BrotliEncoderState *);
    int ready;
} g_brotli;
static pthread_once_t g_brotli_once = PTHREAD_ONCE_INIT;

static void init_brotli(void) {
    static const char *const paths[] = {
        "libbrotlienc.1.dylib", "/opt/homebrew/lib/libbrotlienc.1.dylib", "libbrotlienc.so.1", "libbrotlienc.so"
    };
    void *lib = open_first_lib(paths, sizeof(paths) / sizeof(paths[0]));
    if (!lib) return;
    if (!(load_sym(lib, "BrotliEncoderCreateInstance", &g_brotli.create, sizeof(g_brotli.create)) &&
          load_sym(lib, "BrotliEncoderDestroyInstance", &g_brotli.destroy, sizeof(g_brotli.destroy)) &&
          load_sym(lib, "BrotliEncoderSetParameter", &g_brotli.set_param, sizeof(g_brotli.set_param)) &&
          load_sym(lib, "BrotliEncoderCompressStream", &g_brotli.compress, sizeof(g_brotli.compress)) &&
          load_sym(lib, "BrotliEncoderIsFinished", &g_brotli.is_finished, sizeof(g_brotli.is_finished)) &&
          load_sym(lib, "BrotliEncoderHasMoreOutput", &g_brotli.has_more, sizeof(g_brotli.has_more)))) {
        dlclose(lib);
        return;
    }
    g_brotli.ready = 1;
}

static struct {
    ZSTD_CCtx *(*create)(void);
    size_t (*free_cctx)(ZSTD_CCtx *);
    size_t (*set_param)(ZSTD_CCtx *, int, int);
    size_t (*compress2)(ZSTD_CCtx *, struct silly_zstd_out *, struct silly_zstd_in *, int);
    unsigned (*is_error)(size_t);
    int ready;
} g_zstd;
static pthread_once_t g_zstd_once = PTHREAD_ONCE_INIT;

static void init_zstd(void) {
    static const char *const paths[] = {
        "libzstd.1.dylib", "/opt/homebrew/lib/libzstd.1.dylib", "libzstd.so.1", "libzstd.so"
    };
    void *lib = open_first_lib(paths, sizeof(paths) / sizeof(paths[0]));
    if (!lib) return;
    if (!(load_sym(lib, "ZSTD_createCCtx", &g_zstd.create, sizeof(g_zstd.create)) &&
          load_sym(lib, "ZSTD_freeCCtx", &g_zstd.free_cctx, sizeof(g_zstd.free_cctx)) &&
          load_sym(lib, "ZSTD_CCtx_setParameter", &g_zstd.set_param, sizeof(g_zstd.set_param)) &&
          load_sym(lib, "ZSTD_compressStream2", &g_zstd.compress2, sizeof(g_zstd.compress2)) &&
          load_sym(lib, "ZSTD_isError", &g_zstd.is_error, sizeof(g_zstd.is_error)))) {
        dlclose(lib);
        return;
    }
    g_zstd.ready = 1;
}

int32_t silly_compress_codec_available(int32_t codec) {
    if (codec == SILLY_CODEC_GZIP) return 1;
    if (codec == SILLY_CODEC_ZSTD) { pthread_once(&g_zstd_once, init_zstd); return g_zstd.ready; }
    if (codec == SILLY_CODEC_BROTLI) { pthread_once(&g_brotli_once, init_brotli); return g_brotli.ready; }
    return 0;
}

static int validate_slices(struct silly_bytes_in in, struct silly_bytes_out out) {
    if (in.len < 0 || out.len < 0) return 0;
    if (in.len > 0 && !in.data) return 0;
    if (out.len > 0 && !out.data) return 0;
    return 1;
}

int64_t silly_compress_oneshot(int32_t codec, int32_t quality,
                               struct silly_bytes_in in, struct silly_bytes_out out) {
    if (!validate_slices(in, out) || !silly_compress_codec_available(codec)) return -1;
    if (codec == SILLY_CODEC_GZIP) {
        z_stream zs;
        memset(&zs, 0, sizeof(zs));
        int q = (quality < 0 || quality > 9) ? 1 : quality;
        if (deflateInit2(&zs, q, Z_DEFLATED, 15 + 16, 8, Z_DEFAULT_STRATEGY) != Z_OK) return -1;
        zs.next_in = (Bytef *)(uintptr_t)in.data;
        zs.avail_in = (uInt)in.len;
        zs.next_out = (Bytef *)out.data;
        zs.avail_out = (uInt)out.len;
        int rc = deflate(&zs, Z_FINISH);
        int64_t produced = (int64_t)zs.total_out;
        deflateEnd(&zs);
        return (rc == Z_STREAM_END) ? produced : -1;
    }
    if (codec == SILLY_CODEC_BROTLI) {
        BrotliEncoderState *s = g_brotli.create(NULL, NULL, NULL);
        if (!s) return -1;
        uint32_t q = (quality < 0 || quality > 11) ? 1u : (uint32_t)quality;
        g_brotli.set_param(s, 1, q);
        g_brotli.set_param(s, 2, 20u);
        size_t avail_in = (size_t)in.len, avail_out = (size_t)out.len;
        const uint8_t *next_in = in.data;
        uint8_t *next_out = out.data;
        int ok = g_brotli.compress(s, 2, &avail_in, &next_in, &avail_out, &next_out, NULL);
        int done = ok && g_brotli.is_finished(s) && avail_in == 0;
        int64_t produced = (int64_t)((size_t)out.len - avail_out);
        g_brotli.destroy(s);
        return done ? produced : -1;
    }
    if (codec == SILLY_CODEC_ZSTD) {
        ZSTD_CCtx *cctx = g_zstd.create();
        if (!cctx) return -1;
        int q = (quality < 1 || quality > 22) ? 3 : quality;
        g_zstd.set_param(cctx, 100, q);
        g_zstd.set_param(cctx, 101, 20);
        struct silly_zstd_in ib = { in.data, (size_t)in.len, 0 };
        struct silly_zstd_out ob = { out.data, (size_t)out.len, 0 };
        size_t rc = g_zstd.compress2(cctx, &ob, &ib, 2);
        int ok = !g_zstd.is_error(rc) && rc == 0 && ib.pos == ib.size;
        int64_t produced = (int64_t)ob.pos;
        g_zstd.free_cctx(cctx);
        return ok ? produced : -1;
    }
    return -1;
}

struct compress_slot {
    int active;
    int32_t codec;
    uint32_t gen;
    z_stream zs;
    BrotliEncoderState *br;
    ZSTD_CCtx *zstd;
};

static struct compress_slot g_slots[COMPRESS_SLOTS];
static uint32_t g_next_gen = 1;
static int64_t g_active_count = 0;
static pthread_mutex_t g_slots_mu = PTHREAD_MUTEX_INITIALIZER;

static struct compress_slot *find_slot_locked(int64_t handle) {
    if (handle <= 0) return NULL;
    int idx = (int)(handle & 0xFFFF) - 1;
    uint32_t gen = (uint32_t)(handle >> 16);
    if (idx < 0 || idx >= COMPRESS_SLOTS || gen == 0) return NULL;
    struct compress_slot *s = &g_slots[idx];
    return (s->active && s->gen == gen) ? s : NULL;
}

int64_t silly_compress_stream_open(int32_t codec, int32_t quality) {
    if (!silly_compress_codec_available(codec)) return 0;
    pthread_mutex_lock(&g_slots_mu);
    int idx = -1;
    for (int i = 0; i < COMPRESS_SLOTS; i++) {
        if (!g_slots[i].active) { idx = i; break; }
    }
    if (idx < 0) { pthread_mutex_unlock(&g_slots_mu); return 0; }
    struct compress_slot *s = &g_slots[idx];
    memset(s, 0, sizeof(*s));
    int ok = 0;
    if (codec == SILLY_CODEC_GZIP) {
        int q = (quality < 0 || quality > 9) ? 1 : quality;
        ok = (deflateInit2(&s->zs, q, Z_DEFLATED, 15 + 16, 8, Z_DEFAULT_STRATEGY) == Z_OK);
    } else if (codec == SILLY_CODEC_BROTLI) {
        s->br = g_brotli.create(NULL, NULL, NULL);
        if (s->br) {
            uint32_t q = (quality < 0 || quality > 11) ? 1u : (uint32_t)quality;
            g_brotli.set_param(s->br, 1, q);
            g_brotli.set_param(s->br, 2, 20u);
            ok = 1;
        }
    } else if (codec == SILLY_CODEC_ZSTD) {
        s->zstd = g_zstd.create();
        if (s->zstd) {
            int q = (quality < 1 || quality > 22) ? 3 : quality;
            g_zstd.set_param(s->zstd, 100, q);
            g_zstd.set_param(s->zstd, 101, 20);
            ok = 1;
        }
    }
    if (!ok) { memset(s, 0, sizeof(*s)); pthread_mutex_unlock(&g_slots_mu); return 0; }
    uint32_t gen = g_next_gen++;
    if (g_next_gen == 0) g_next_gen = 1;
    s->active = 1;
    s->codec = codec;
    s->gen = gen;
    g_active_count++;
    int64_t handle = ((int64_t)gen << 16) | (int64_t)(idx + 1);
    pthread_mutex_unlock(&g_slots_mu);
    return handle;
}

static int32_t step_gzip(struct compress_slot *s, struct silly_bytes_in in,
                         struct silly_bytes_out out, int32_t flush_mode,
                         int64_t *consumed_out, int64_t *produced_out) {
    int zflush = (flush_mode == SILLY_FLUSH_FINISH) ? Z_FINISH
               : (flush_mode == SILLY_FLUSH_SYNC)   ? Z_SYNC_FLUSH : Z_NO_FLUSH;
    s->zs.next_in = (Bytef *)(uintptr_t)in.data;
    s->zs.avail_in = (uInt)in.len;
    s->zs.next_out = (Bytef *)out.data;
    s->zs.avail_out = (uInt)out.len;
    int rc = deflate(&s->zs, zflush);
    if (consumed_out) *consumed_out = in.len - (int64_t)s->zs.avail_in;
    if (produced_out) *produced_out = out.len - (int64_t)s->zs.avail_out;
    if (rc == Z_STREAM_END) return SILLY_STEP_DONE;
    if (rc != Z_OK && rc != Z_BUF_ERROR) return SILLY_STEP_ERROR;
    return (s->zs.avail_out == 0 || flush_mode == SILLY_FLUSH_FINISH)
         ? SILLY_STEP_MORE_OUTPUT : SILLY_STEP_OK;
}

static int32_t step_brotli(struct compress_slot *s, struct silly_bytes_in in,
                           struct silly_bytes_out out, int32_t flush_mode,
                           int64_t *consumed_out, int64_t *produced_out) {
    int op = (flush_mode == SILLY_FLUSH_FINISH) ? 2 : (flush_mode == SILLY_FLUSH_SYNC) ? 1 : 0;
    size_t avail_in = (size_t)in.len, avail_out = (size_t)out.len;
    const uint8_t *next_in = in.data;
    uint8_t *next_out = out.data;
    int ok = g_brotli.compress(s->br, op, &avail_in, &next_in, &avail_out, &next_out, NULL);
    if (consumed_out) *consumed_out = in.len - (int64_t)avail_in;
    if (produced_out) *produced_out = out.len - (int64_t)avail_out;
    if (!ok) return SILLY_STEP_ERROR;
    if (g_brotli.is_finished(s->br)) return SILLY_STEP_DONE;
    return (g_brotli.has_more(s->br) || avail_out == 0) ? SILLY_STEP_MORE_OUTPUT : SILLY_STEP_OK;
}

static int32_t step_zstd(struct compress_slot *s, struct silly_bytes_in in,
                         struct silly_bytes_out out, int32_t flush_mode,
                         int64_t *consumed_out, int64_t *produced_out) {
    int end_op = (flush_mode == SILLY_FLUSH_FINISH) ? 2 : (flush_mode == SILLY_FLUSH_SYNC) ? 1 : 0;
    struct silly_zstd_in ib = { in.data, (size_t)in.len, 0 };
    struct silly_zstd_out ob = { out.data, (size_t)out.len, 0 };
    size_t rc = g_zstd.compress2(s->zstd, &ob, &ib, end_op);
    if (consumed_out) *consumed_out = (int64_t)ib.pos;
    if (produced_out) *produced_out = (int64_t)ob.pos;
    if (g_zstd.is_error(rc)) return SILLY_STEP_ERROR;
    if (flush_mode == SILLY_FLUSH_FINISH && rc == 0) return SILLY_STEP_DONE;
    if ((rc > 0 && (flush_mode != SILLY_FLUSH_NONE || ob.pos == ob.size)) ||
        (ob.pos == ob.size && ib.pos < ib.size)) return SILLY_STEP_MORE_OUTPUT;
    return SILLY_STEP_OK;
}

int32_t silly_compress_stream_step(int64_t handle, struct silly_bytes_in in,
                                   struct silly_bytes_out out, int32_t flush_mode,
                                   int64_t *consumed_out, int64_t *produced_out) {
    if (consumed_out) *consumed_out = 0;
    if (produced_out) *produced_out = 0;
    if (!validate_slices(in, out)) return SILLY_STEP_ERROR;
    pthread_mutex_lock(&g_slots_mu);
    struct compress_slot *s = find_slot_locked(handle);
    int32_t res = SILLY_STEP_ERROR;
    if (s) {
        if (s->codec == SILLY_CODEC_GZIP) res = step_gzip(s, in, out, flush_mode, consumed_out, produced_out);
        else if (s->codec == SILLY_CODEC_BROTLI) res = step_brotli(s, in, out, flush_mode, consumed_out, produced_out);
        else if (s->codec == SILLY_CODEC_ZSTD) res = step_zstd(s, in, out, flush_mode, consumed_out, produced_out);
    }
    pthread_mutex_unlock(&g_slots_mu);
    return res;
}

void silly_compress_stream_close(int64_t handle) {
    pthread_mutex_lock(&g_slots_mu);
    struct compress_slot *s = find_slot_locked(handle);
    if (s) {
        if (s->codec == SILLY_CODEC_GZIP) deflateEnd(&s->zs);
        else if (s->codec == SILLY_CODEC_BROTLI && s->br) g_brotli.destroy(s->br);
        else if (s->codec == SILLY_CODEC_ZSTD && s->zstd) g_zstd.free_cctx(s->zstd);
        memset(s, 0, sizeof(*s));
        g_active_count--;
    }
    pthread_mutex_unlock(&g_slots_mu);
}

int64_t silly_compress_active_slots(void) {
    pthread_mutex_lock(&g_slots_mu);
    int64_t count = g_active_count;
    pthread_mutex_unlock(&g_slots_mu);
    return count;
}
