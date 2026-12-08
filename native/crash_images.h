#ifndef SILLY_CRASH_IMAGES_H
#define SILLY_CRASH_IMAGES_H

#include <stdint.h>
#include <stddef.h>

#define SILLY_CRASH_IMAGE_PATH_MAX 511U

typedef struct {
    uintptr_t base;
    uintptr_t first;
    uintptr_t last;
    size_t path_length;
    char path[SILLY_CRASH_IMAGE_PATH_MAX + 1U];
} SillyCrashImage;

void silly_crash_images_capture(void);
const SillyCrashImage *silly_crash_image_for_pc(uintptr_t address);

#endif
