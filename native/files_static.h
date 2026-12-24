#ifndef SILLY_FILES_STATIC_H
#define SILLY_FILES_STATIC_H

enum {
    FILES_SIDECAR_GZIP = 1,
    FILES_SIDECAR_ZSTD = 2,
    FILES_SIDECAR_BROTLI = 4,
    FILES_SIDECAR_ALL = 7,
    FILES_SIDECAR_COMPRESSED_ONLY = 8,
    FILES_SIDECAR_GUNZIP = 16,
    FILES_SIDECAR_MASK_MAX = 31
};

enum {
    FILES_ENC_IDENTITY = 0,
    FILES_ENC_GZIP = 1,
    FILES_ENC_ZSTD = 2,
    FILES_ENC_BROTLI = 3,
    FILES_ENC_GUNZIP = 4
};

struct files_sidecar_probe {
    int flag;
    const char *suffix;
    size_t suffix_len;
    int code;
};

static int files_sidecar_fresh(
    const struct files_slot *original, const struct files_slot *sidecar) {
    if (sidecar->modified_seconds > original->modified_seconds) {
        return 1;
    }
    uint64_t seconds = (uint64_t)original->modified_seconds - (uint64_t)sidecar->modified_seconds;
    if (seconds > 86401) {
        return 0;
    }
    int64_t lag = (int64_t)seconds * 1000000000 + original->modified_nanoseconds -
                  sidecar->modified_nanoseconds;
    return lag <= 0 || (original->freshness_ms > 0 && lag < original->freshness_ms * 1000000);
}

static int files_probe_sidecar(int root, struct files_slot *slot,
    const struct files_sidecar_probe *probe, int check_fresh, int64_t *size) {
    size_t length = strlen(slot->path);
    if (length > FILES_PATH - probe->suffix_len) {
        return -1;
    }
    int probe_root = fcntl(root, F_DUPFD_CLOEXEC, 0);
    if (probe_root < 0) {
        return -1;
    }
    char path[FILES_PATH + 1];
    memcpy(path, slot->path, length);
    memcpy(path + length, probe->suffix, probe->suffix_len + 1);
    struct files_slot candidate = { 0 };
    int64_t candidate_size = 0;
    int candidate_error = 0;
    int fd = files_walk(probe_root, path, &candidate_size, &candidate_error, &candidate);
    if (fd < 0) {
        return -1;
    }
    if (check_fresh && !files_sidecar_fresh(slot, &candidate)) {
        files_close(fd);
        return -1;
    }
    slot->modified_seconds = candidate.modified_seconds;
    slot->modified_nanoseconds = candidate.modified_nanoseconds;
    slot->device = candidate.device;
    slot->inode = candidate.inode;
    slot->observed_seconds = candidate.observed_seconds;
    slot->directory = 0;
    slot->compressed = probe->code;
    *size = candidate_size;
    return fd;
}

static int files_open_job(int root, struct files_slot *slot, int64_t *size, int *error) {
    if (!slot->static_mode || !slot->want_gzip) {
        return files_walk(root, slot->path, size, error, slot);
    }
    int copy = fcntl(root, F_DUPFD_CLOEXEC, 0);
    if (copy < 0) {
        *error = errno;
        files_close(root);
        return -1;
    }
    int original = files_walk(copy, slot->path, size, error, slot);
    static const struct files_sidecar_probe probes[4] = {
        { FILES_SIDECAR_BROTLI, ".br", 3, FILES_ENC_BROTLI },
        { FILES_SIDECAR_ZSTD, ".zst", 4, FILES_ENC_ZSTD },
        { FILES_SIDECAR_ZSTD, ".zstd", 5, FILES_ENC_ZSTD },
        { FILES_SIDECAR_GZIP, ".gz", 3, FILES_ENC_GZIP },
    };
    if (original >= 0) {
        if (slot->directory || (slot->want_gzip & FILES_SIDECAR_ALL) == 0) {
            files_close(root);
            return original;
        }
        for (int i = 0; i < 4; ++i) {
            if ((slot->want_gzip & probes[i].flag) == 0) {
                continue;
            }
            int fd = files_probe_sidecar(root, slot, &probes[i], 1, size);
            if (fd >= 0) {
                files_close(original);
                files_close(root);
                return fd;
            }
        }
        files_close(root);
        return original;
    }
    size_t length = strlen(slot->path);
    if (*error != ENOENT || (slot->want_gzip & FILES_SIDECAR_COMPRESSED_ONLY) == 0 || length == 0 ||
        slot->path[length - 1] == '/') {
        files_close(root);
        return -1;
    }
    for (int i = 0; i < 4; ++i) {
        if ((slot->want_gzip & probes[i].flag) == 0) {
            continue;
        }
        int fd = files_probe_sidecar(root, slot, &probes[i], 0, size);
        if (fd >= 0) {
            files_close(root);
            *error = 0;
            return fd;
        }
    }
    if ((slot->want_gzip & FILES_SIDECAR_GUNZIP) != 0 &&
        (slot->want_gzip & FILES_SIDECAR_GZIP) == 0) {
        static const struct files_sidecar_probe gunzip_probe = { FILES_SIDECAR_GUNZIP, ".gz", 3,
            FILES_ENC_GUNZIP };
        int fd = files_probe_sidecar(root, slot, &gunzip_probe, 0, size);
        if (fd >= 0) {
            files_close(root);
            *error = 0;
            return fd;
        }
    }
    files_close(root);
    *error = ENOENT;
    return -1;
}

static int files_list_job(int fd, struct files_slot *slot) {
    int copy = openat(fd, ".", O_RDONLY | O_DIRECTORY | O_CLOEXEC | O_NOFOLLOW);
    if (copy < 0) {
        return errno;
    }
    DIR *dir = fdopendir(copy);
    if (!dir) {
        int error = errno;
        files_close(copy);
        return error;
    }
    rewinddir(dir);
    int error = 0;
    int64_t scanned = 0;
    int64_t used = 0;
    for (;;) {
        errno = 0;
        struct dirent *entry = readdir(dir);
        if (!entry) {
            error = errno;
            break;
        }
        if (!strcmp(entry->d_name, ".") || !strcmp(entry->d_name, "..")) {
            continue;
        }
        if (++scanned > slot->entries_max) {
            error = EOVERFLOW;
            break;
        }
        size_t length = strlen(entry->d_name);
        if (!length || length > 255) {
            error = EOVERFLOW;
            break;
        }
        struct stat metadata;
        if (fstatat(fd, entry->d_name, &metadata, AT_SYMLINK_NOFOLLOW) < 0) {
            error = errno;
            break;
        }
        if (!S_ISREG(metadata.st_mode) && !S_ISDIR(metadata.st_mode)) {
            continue;
        }
        if ((int64_t)length + 3 > slot->listing_max - used) {
            error = EOVERFLOW;
            break;
        }
        uint8_t kind = 1;
        if (S_ISDIR(metadata.st_mode)) {
            kind = 2;
        }
        slot->listing[used++] = kind;
        slot->listing[used++] = (uint8_t)length;
        slot->listing[used++] = (uint8_t)(length >> 8);
        memcpy(slot->listing + used, entry->d_name, length);
        used += (int64_t)length;
    }
    closedir(dir);
    if (!error) {
        slot->listing_count = used;
        slot->listing_ready = 1;
    }
    return error;
}

#endif
