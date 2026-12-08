#define _GNU_SOURCE
#ifdef __APPLE__
#define _DARWIN_C_SOURCE
#endif

#include "crash_images.h"

#include <string.h>
#include <unistd.h>
#if defined(__APPLE__)
#include <mach-o/dyld.h>
#include <mach-o/loader.h>
#include <mach/vm_prot.h>
#elif defined(__linux__)
#include <link.h>
#endif

#define SILLY_CRASH_IMAGES_MAX 64U

static SillyCrashImage images[SILLY_CRASH_IMAGES_MAX];
static size_t image_count;

static void retain_image(const char *path, uintptr_t base, uintptr_t first, uintptr_t last) {
    if (!path || first >= last || image_count >= SILLY_CRASH_IMAGES_MAX) {
        return;
    }
    const size_t length = strnlen(path, SILLY_CRASH_IMAGE_PATH_MAX + 1U);
    if (length == 0 || length > SILLY_CRASH_IMAGE_PATH_MAX || memchr(path, '\n', length)) {
        return;
    }
    SillyCrashImage *entry = &images[image_count++];
    entry->base = base;
    entry->first = first;
    entry->last = last;
    entry->path_length = length;
    memcpy(entry->path, path, length);
    entry->path[length] = '\0';
}

static void extend_range(uintptr_t start, uintptr_t length, uintptr_t *first, uintptr_t *last) {
    if (length == 0 || length > UINTPTR_MAX - start) {
        return;
    }
    const uintptr_t end = start + length;
    if (start < *first) {
        *first = start;
    }
    if (end > *last) {
        *last = end;
    }
}

#if defined(__APPLE__)
static void capture_image(uint32_t index) {
    const struct mach_header *header = _dyld_get_image_header(index);
    if (!header || header->magic != MH_MAGIC_64) {
        return;
    }
    const struct mach_header_64 *image = (const struct mach_header_64 *)header;
    const intptr_t slide = _dyld_get_image_vmaddr_slide(index);
    const unsigned char *cursor = (const unsigned char *)(image + 1);
    size_t remaining = image->sizeofcmds;
    uintptr_t first = UINTPTR_MAX;
    uintptr_t last = 0;
    for (uint32_t command = 0; command < image->ncmds; ++command) {
        if (remaining < sizeof(struct load_command)) {
            break;
        }
        const struct load_command *load = (const struct load_command *)cursor;
        if (load->cmdsize < sizeof(*load) || load->cmdsize > remaining) {
            break;
        }
        if (load->cmd == LC_SEGMENT_64 && load->cmdsize >= sizeof(struct segment_command_64)) {
            const struct segment_command_64 *segment = (const struct segment_command_64 *)load;
            if ((unsigned int)segment->initprot & (unsigned int)VM_PROT_EXECUTE) {
                extend_range((uintptr_t)segment->vmaddr + (uintptr_t)slide,
                    (uintptr_t)segment->vmsize, &first, &last);
            }
        }
        cursor += load->cmdsize;
        remaining -= load->cmdsize;
    }
    retain_image(_dyld_get_image_name(index), (uintptr_t)header, first, last);
}

void silly_crash_images_capture(void) {
    image_count = 0;
    const uint32_t count = _dyld_image_count();
    for (uint32_t index = 0; index < count && image_count < SILLY_CRASH_IMAGES_MAX; ++index) {
        capture_image(index);
    }
}
#elif defined(__linux__)
static int capture_image(struct dl_phdr_info *info, size_t size, void *data) {
    (void)size;
    (void)data;
    if (image_count >= SILLY_CRASH_IMAGES_MAX) {
        return 1;
    }
    uintptr_t first = UINTPTR_MAX;
    uintptr_t last = 0;
    const uintptr_t base = (uintptr_t)info->dlpi_addr;
    for (ElfW(Half) index = 0; index < info->dlpi_phnum; ++index) {
        const ElfW(Phdr) *segment = &info->dlpi_phdr[index];
        if (segment->p_type == PT_LOAD && (segment->p_flags & PF_X) &&
            (uintptr_t)segment->p_vaddr <= UINTPTR_MAX - base) {
            extend_range(
                base + (uintptr_t)segment->p_vaddr, (uintptr_t)segment->p_memsz, &first, &last);
        }
    }
    const char *path = info->dlpi_name;
    char main_path[SILLY_CRASH_IMAGE_PATH_MAX + 2U];
    if (!path || !path[0]) {
        const ssize_t length = readlink("/proc/self/exe", main_path, sizeof(main_path) - 1);
        if (length <= 0 || (size_t)length >= sizeof(main_path) - 1) {
            return 0;
        }
        main_path[length] = '\0';
        path = main_path;
    }
    retain_image(path, base, first, last);
    return 0;
}

void silly_crash_images_capture(void) {
    image_count = 0;
    (void)dl_iterate_phdr(capture_image, NULL);
}
#else
void silly_crash_images_capture(void) {
    image_count = 0;
}
#endif

const SillyCrashImage *silly_crash_image_for_pc(uintptr_t address) {
    for (size_t index = 0; index < image_count; ++index) {
        const SillyCrashImage *image = &images[index];
        if (address >= image->first && address < image->last) {
            return image;
        }
    }
    return NULL;
}
