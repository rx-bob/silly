#include <dlfcn.h>
#include <pthread.h>
#include <stddef.h>
#include <stdint.h>
#include <string.h>
#include <zlib.h>

#define SILLY_CODEC_GZIP 1
#define SILLY_CODEC_ZSTD 2
#define SILLY_CODEC_BROTLI 3
#define SILLY_CODEC_GUNZIP 4
#define SILLY_FLUSH_NONE 0
#define SILLY_FLUSH_SYNC 1
#define SILLY_FLUSH_FINISH 2
#define SILLY_STEP_OK 0
#define SILLY_STEP_MORE_OUTPUT 1
#define SILLY_STEP_DONE 2
#define SILLY_STEP_ERROR (-1)
#define COMPRESS_SLOTS 256

struct silly_bytes_in {
    const uint8_t *data;
    int64_t len;
};

struct silly_bytes_out {
    uint8_t *data;
    int64_t len;
};

typedef struct BrotliEncoderStateStruct BrotliEncoderState;
typedef struct ZSTD_CCtx_s ZSTD_CCtx;

struct silly_zstd_in {
    const void *src;
    size_t size;
    size_t pos;
};

struct silly_zstd_out {
    void *dst;
    size_t size;
    size_t pos;
};

struct silly_sym_entry {
    const char *name;
    void *dst;
};

struct silly_codec_spec {
    int32_t codec;
    int32_t quality;
};

struct silly_step_counts {
    int64_t *consumed;
    int64_t *produced;
};

static int load_lib_syms(const char *const *paths, size_t path_count,
    const struct silly_sym_entry *syms, size_t sym_count) {
    void *lib = NULL;
    for (size_t i = 0; i < path_count; i++) {
        lib = dlopen(paths[i], RTLD_NOW | RTLD_LOCAL);
        if (lib) {
            break;
        }
    }
    if (!lib) {
        return 0;
    }
    for (size_t i = 0; i < sym_count; i++) {
        void *sym = dlsym(lib, syms[i].name);
        if (!sym) {
            dlclose(lib);
            return 0;
        }
        memcpy(syms[i].dst, (const void *)&sym, sizeof(sym));
    }
    return 1;
}

static struct {
    BrotliEncoderState *(*create)(void *(*)(void *, size_t), void (*)(void *, void *), void *);
    void (*destroy)(BrotliEncoderState *);
    int (*set_param)(BrotliEncoderState *, int, uint32_t);
    int (*compress)(
        BrotliEncoderState *, int, size_t *, const uint8_t **, size_t *, uint8_t **, size_t *);
    int (*is_finished)(BrotliEncoderState *);
    int (*has_more)(BrotliEncoderState *);
    int ready;
} g_brotli;

static pthread_once_t g_brotli_once = PTHREAD_ONCE_INIT;

static void init_brotli(void) {
    static const char *const paths[] = {
        "libbrotlienc.1.dylib",
        "/opt/homebrew/lib/libbrotlienc.1.dylib",
        "libbrotlienc.so.1",
        "libbrotlienc.so",
    };
    const struct silly_sym_entry syms[] = {
        { "BrotliEncoderCreateInstance", (void *)&g_brotli.create },
        { "BrotliEncoderDestroyInstance", (void *)&g_brotli.destroy },
        { "BrotliEncoderSetParameter", (void *)&g_brotli.set_param },
        { "BrotliEncoderCompressStream", (void *)&g_brotli.compress },
        { "BrotliEncoderIsFinished", (void *)&g_brotli.is_finished },
        { "BrotliEncoderHasMoreOutput", (void *)&g_brotli.has_more },
    };
    g_brotli.ready = load_lib_syms(paths, 4, syms, 6);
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
        "libzstd.1.dylib",
        "/opt/homebrew/lib/libzstd.1.dylib",
        "libzstd.so.1",
        "libzstd.so",
    };
    const struct silly_sym_entry syms[] = {
        { "ZSTD_createCCtx", (void *)&g_zstd.create },
        { "ZSTD_freeCCtx", (void *)&g_zstd.free_cctx },
        { "ZSTD_CCtx_setParameter", (void *)&g_zstd.set_param },
        { "ZSTD_compressStream2", (void *)&g_zstd.compress2 },
        { "ZSTD_isError", (void *)&g_zstd.is_error },
    };
    g_zstd.ready = load_lib_syms(paths, 4, syms, 5);
}

int32_t silly_compress_codec_available(int32_t codec) {
    if (codec == SILLY_CODEC_GZIP || codec == SILLY_CODEC_GUNZIP) {
        return 1;
    }
    if (codec == SILLY_CODEC_ZSTD) {
        pthread_once(&g_zstd_once, init_zstd);
        return g_zstd.ready;
    }
    if (codec == SILLY_CODEC_BROTLI) {
        pthread_once(&g_brotli_once, init_brotli);
        return g_brotli.ready;
    }
    return 0;
}

static int validate_slices(struct silly_bytes_in in, struct silly_bytes_out out) {
    return in.len >= 0 && out.len >= 0 && (in.len == 0 || in.data != NULL) &&
           (out.len == 0 || out.data != NULL);
}

static void set_counts(
    int64_t *consumed_out, int64_t consumed, int64_t *produced_out, int64_t produced) {
    if (consumed_out) {
        *consumed_out = consumed;
    }
    if (produced_out) {
        *produced_out = produced;
    }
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
    if (handle <= 0) {
        return NULL;
    }
    uint64_t uhandle = (uint64_t)handle;
    int idx = (int)(uhandle & 0xFFFFU) - 1;
    uint32_t gen = (uint32_t)(uhandle >> 16U);
    if (idx < 0 || idx >= COMPRESS_SLOTS || gen == 0) {
        return NULL;
    }
    struct compress_slot *s = &g_slots[idx];
    return (s->active && s->gen == gen) ? s : NULL;
}

static int init_stream_slot(struct compress_slot *s, struct silly_codec_spec spec) {
    s->codec = spec.codec;
    if (spec.codec == SILLY_CODEC_GZIP) {
        int q = (spec.quality < 0 || spec.quality > 9) ? 1 : spec.quality;
        return deflateInit2(&s->zs, q, Z_DEFLATED, 15 + 16, 8, Z_DEFAULT_STRATEGY) == Z_OK;
    }
    if (spec.codec == SILLY_CODEC_GUNZIP) {
        return inflateInit2(&s->zs, 15 + 16) == Z_OK;
    }
    if (spec.codec == SILLY_CODEC_BROTLI) {
        s->br = g_brotli.create(NULL, NULL, NULL);
        if (!s->br) {
            return 0;
        }
        uint32_t q = (spec.quality < 0 || spec.quality > 11) ? 1u : (uint32_t)spec.quality;
        g_brotli.set_param(s->br, 1, q);
        g_brotli.set_param(s->br, 2, 20u);
        return 1;
    }
    if (spec.codec == SILLY_CODEC_ZSTD) {
        s->zstd = g_zstd.create();
        if (!s->zstd) {
            return 0;
        }
        int q = (spec.quality < 1 || spec.quality > 22) ? 3 : spec.quality;
        g_zstd.set_param(s->zstd, 100, q);
        g_zstd.set_param(s->zstd, 101, 20);
        return 1;
    }
    return 0;
}

static void close_slot_resources(struct compress_slot *s) {
    if (s->codec == SILLY_CODEC_GZIP) {
        deflateEnd(&s->zs);
    } else if (s->codec == SILLY_CODEC_GUNZIP) {
        inflateEnd(&s->zs);
    } else if (s->codec == SILLY_CODEC_BROTLI && s->br) {
        g_brotli.destroy(s->br);
    } else if (s->codec == SILLY_CODEC_ZSTD && s->zstd) {
        g_zstd.free_cctx(s->zstd);
    }
    memset(s, 0, sizeof(*s));
}

static int32_t step_gzip(struct compress_slot *s, struct silly_bytes_in in,
    struct silly_bytes_out out, int32_t flush_mode, struct silly_step_counts counts) {
    int zflush = (flush_mode == SILLY_FLUSH_FINISH) ? Z_FINISH
                 : (flush_mode == SILLY_FLUSH_SYNC) ? Z_SYNC_FLUSH
                                                    : Z_NO_FLUSH;
    s->zs.next_in = (Bytef *)(uintptr_t)in.data;
    s->zs.avail_in = (uInt)in.len;
    s->zs.next_out = (Bytef *)out.data;
    s->zs.avail_out = (uInt)out.len;
    int rc = deflate(&s->zs, zflush);
    set_counts(counts.consumed, in.len - (int64_t)s->zs.avail_in, counts.produced,
        out.len - (int64_t)s->zs.avail_out);
    if (rc == Z_STREAM_END) {
        return SILLY_STEP_DONE;
    }
    if (rc != Z_OK && rc != Z_BUF_ERROR) {
        return SILLY_STEP_ERROR;
    }
    return (s->zs.avail_out == 0 || flush_mode == SILLY_FLUSH_FINISH) ? SILLY_STEP_MORE_OUTPUT
                                                                      : SILLY_STEP_OK;
}

static int32_t step_brotli(struct compress_slot *s, struct silly_bytes_in in,
    struct silly_bytes_out out, int32_t flush_mode, struct silly_step_counts counts) {
    int op = (flush_mode == SILLY_FLUSH_FINISH) ? 2 : (flush_mode == SILLY_FLUSH_SYNC) ? 1 : 0;
    size_t avail_in = (size_t)in.len;
    size_t avail_out = (size_t)out.len;
    const uint8_t *next_in = in.data;
    uint8_t *next_out = out.data;
    int ok = g_brotli.compress(s->br, op, &avail_in, &next_in, &avail_out, &next_out, NULL);
    set_counts(
        counts.consumed, in.len - (int64_t)avail_in, counts.produced, out.len - (int64_t)avail_out);
    if (!ok) {
        return SILLY_STEP_ERROR;
    }
    if (g_brotli.is_finished(s->br)) {
        return SILLY_STEP_DONE;
    }
    return (g_brotli.has_more(s->br) || avail_out == 0) ? SILLY_STEP_MORE_OUTPUT : SILLY_STEP_OK;
}

static int32_t step_zstd(struct compress_slot *s, struct silly_bytes_in in,
    struct silly_bytes_out out, int32_t flush_mode, struct silly_step_counts counts) {
    int end_op = (flush_mode == SILLY_FLUSH_FINISH) ? 2 : (flush_mode == SILLY_FLUSH_SYNC) ? 1 : 0;
    struct silly_zstd_in ib = { in.data, (size_t)in.len, 0 };
    struct silly_zstd_out ob = { out.data, (size_t)out.len, 0 };
    size_t rc = g_zstd.compress2(s->zstd, &ob, &ib, end_op);
    set_counts(counts.consumed, (int64_t)ib.pos, counts.produced, (int64_t)ob.pos);
    if (g_zstd.is_error(rc)) {
        return SILLY_STEP_ERROR;
    }
    if (flush_mode == SILLY_FLUSH_FINISH && rc == 0) {
        return SILLY_STEP_DONE;
    }
    if ((rc > 0 && (flush_mode != SILLY_FLUSH_NONE || ob.pos == ob.size)) ||
        (ob.pos == ob.size && ib.pos < ib.size)) {
        return SILLY_STEP_MORE_OUTPUT;
    }
    return SILLY_STEP_OK;
}

static int32_t step_gunzip(struct compress_slot *s, struct silly_bytes_in in,
    struct silly_bytes_out out, int32_t flush_mode, struct silly_step_counts counts) {
    if (in.len > INT32_MAX || out.len > INT32_MAX) {
        return SILLY_STEP_ERROR;
    }
    s->zs.next_in = (Bytef *)(uintptr_t)in.data;
    s->zs.avail_in = (uInt)in.len;
    s->zs.next_out = (Bytef *)out.data;
    s->zs.avail_out = (uInt)out.len;
    int rc = inflate(&s->zs, Z_NO_FLUSH);
    int64_t consumed = in.len - (int64_t)s->zs.avail_in;
    int64_t produced = out.len - (int64_t)s->zs.avail_out;
    set_counts(counts.consumed, consumed, counts.produced, produced);
    if (rc == Z_STREAM_END) {
        if (s->zs.avail_in > 0 || flush_mode != SILLY_FLUSH_FINISH) {
            if (inflateReset(&s->zs) != Z_OK) {
                return SILLY_STEP_ERROR;
            }
            return (s->zs.avail_in > 0 || s->zs.avail_out == 0) ? SILLY_STEP_MORE_OUTPUT
                                                                : SILLY_STEP_OK;
        }
        return SILLY_STEP_DONE;
    }
    if (rc == Z_OK) {
        if (consumed == 0 && produced == 0) {
            return SILLY_STEP_ERROR;
        }
        if (flush_mode == SILLY_FLUSH_FINISH && s->zs.avail_in == 0 && s->zs.avail_out > 0) {
            return SILLY_STEP_ERROR;
        }
        return (s->zs.avail_out == 0) ? SILLY_STEP_MORE_OUTPUT : SILLY_STEP_OK;
    }
    if (rc == Z_BUF_ERROR) {
        if (flush_mode == SILLY_FLUSH_FINISH) {
            return SILLY_STEP_ERROR;
        }
        return (s->zs.avail_out == 0) ? SILLY_STEP_MORE_OUTPUT : SILLY_STEP_OK;
    }
    return SILLY_STEP_ERROR;
}

static int32_t step_slot(struct compress_slot *s, struct silly_bytes_in in,
    struct silly_bytes_out out, int32_t flush_mode, struct silly_step_counts counts) {
    if (s->codec == SILLY_CODEC_GZIP) {
        return step_gzip(s, in, out, flush_mode, counts);
    }
    if (s->codec == SILLY_CODEC_GUNZIP) {
        return step_gunzip(s, in, out, flush_mode, counts);
    }
    if (s->codec == SILLY_CODEC_BROTLI) {
        return step_brotli(s, in, out, flush_mode, counts);
    }
    if (s->codec == SILLY_CODEC_ZSTD) {
        return step_zstd(s, in, out, flush_mode, counts);
    }
    return SILLY_STEP_ERROR;
}

int64_t silly_compress_oneshot(
    int32_t codec, int32_t quality, struct silly_bytes_in in, struct silly_bytes_out out) {
    if (!validate_slices(in, out) || !silly_compress_codec_available(codec)) {
        return -1;
    }
    struct compress_slot slot;
    memset(&slot, 0, sizeof(slot));
    struct silly_codec_spec spec = { codec, quality };
    if (!init_stream_slot(&slot, spec)) {
        close_slot_resources(&slot);
        return -1;
    }
    int64_t consumed = 0;
    int64_t produced = 0;
    struct silly_step_counts counts = { &consumed, &produced };
    int32_t rc = step_slot(&slot, in, out, SILLY_FLUSH_FINISH, counts);
    close_slot_resources(&slot);
    return (rc == SILLY_STEP_DONE && consumed == in.len) ? produced : -1;
}

int64_t silly_compress_stream_open(int32_t codec, int32_t quality) {
    if (!silly_compress_codec_available(codec)) {
        return 0;
    }
    pthread_mutex_lock(&g_slots_mu);
    int idx = -1;
    for (int i = 0; i < COMPRESS_SLOTS; i++) {
        if (!g_slots[i].active) {
            idx = i;
            break;
        }
    }
    if (idx < 0) {
        pthread_mutex_unlock(&g_slots_mu);
        return 0;
    }
    struct compress_slot *s = &g_slots[idx];
    memset(s, 0, sizeof(*s));
    struct silly_codec_spec spec = { codec, quality };
    if (!init_stream_slot(s, spec)) {
        close_slot_resources(s);
        pthread_mutex_unlock(&g_slots_mu);
        return 0;
    }
    uint32_t gen = g_next_gen++;
    if (g_next_gen == 0) {
        g_next_gen = 1;
    }
    s->active = 1;
    s->gen = gen;
    g_active_count++;
    uint64_t uhandle = ((uint64_t)gen << 16U) | (uint64_t)(uint32_t)(idx + 1);
    pthread_mutex_unlock(&g_slots_mu);
    return (int64_t)uhandle;
}

int32_t silly_compress_stream_step(int64_t handle, struct silly_bytes_in in,
    struct silly_bytes_out out, int32_t flush_mode, int64_t *consumed_out, int64_t *produced_out) {
    struct silly_step_counts counts = { consumed_out, produced_out };
    set_counts(consumed_out, 0, produced_out, 0);
    if (!validate_slices(in, out)) {
        return SILLY_STEP_ERROR;
    }
    pthread_mutex_lock(&g_slots_mu);
    struct compress_slot *s = find_slot_locked(handle);
    int32_t res = s ? step_slot(s, in, out, flush_mode, counts) : SILLY_STEP_ERROR;
    pthread_mutex_unlock(&g_slots_mu);
    return res;
}

void silly_compress_stream_close(int64_t handle) {
    pthread_mutex_lock(&g_slots_mu);
    struct compress_slot *s = find_slot_locked(handle);
    if (s) {
        close_slot_resources(s);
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
