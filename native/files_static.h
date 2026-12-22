#ifndef SILLY_FILES_STATIC_H
#define SILLY_FILES_STATIC_H

enum {
    FILES_SIDECAR_GZIP = 1,
    FILES_SIDECAR_ZSTD = 2,
    FILES_SIDECAR_BROTLI = 4,
    FILES_SIDECAR_ALL = 7
};

enum {
    FILES_ENC_IDENTITY = 0,
    FILES_ENC_GZIP = 1,
    FILES_ENC_ZSTD = 2,
    FILES_ENC_BROTLI = 3
};

static int files_sidecar_fresh(const struct files_slot *original, const struct files_slot *sidecar) {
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
    size_t length = strlen(slot->path);
    if (original < 0 || slot->directory) {
        files_close(root);
        return original;
    }
    static const struct {
        int flag;
        const char *suffix;
        size_t suffix_len;
        int code;
    } probes[4] = {
        { FILES_SIDECAR_BROTLI, ".br", 3, FILES_ENC_BROTLI },
        { FILES_SIDECAR_ZSTD, ".zst", 4, FILES_ENC_ZSTD },
        { FILES_SIDECAR_ZSTD, ".zstd", 5, FILES_ENC_ZSTD },
        { FILES_SIDECAR_GZIP, ".gz", 3, FILES_ENC_GZIP },
    };
    char path[FILES_PATH + 1];
    for (int i = 0; i < 4; ++i) {
        if ((slot->want_gzip & probes[i].flag) == 0) {
            continue;
        }
        if (length > FILES_PATH - probes[i].suffix_len) {
            continue;
        }
        int probe_root = fcntl(root, F_DUPFD_CLOEXEC, 0);
        if (probe_root < 0) {
            break;
        }
        memcpy(path, slot->path, length);
        memcpy(path + length, probes[i].suffix, probes[i].suffix_len + 1);
        struct files_slot candidate = { 0 };
        int64_t candidate_size = 0;
        int candidate_error = 0;
        int fd = files_walk(probe_root, path, &candidate_size, &candidate_error, &candidate);
        if (fd < 0) {
            continue;
        }
        if (!files_sidecar_fresh(slot, &candidate)) {
            files_close(fd);
            continue;
        }
        files_close(original);
        files_close(root);
        slot->modified_seconds = candidate.modified_seconds;
        slot->modified_nanoseconds = candidate.modified_nanoseconds;
        slot->device = candidate.device;
        slot->inode = candidate.inode;
        slot->observed_seconds = candidate.observed_seconds;
        slot->compressed = probes[i].code;
        *size = candidate_size;
        return fd;
    }
    files_close(root);
    return original;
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
