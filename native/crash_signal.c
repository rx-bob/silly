#define _POSIX_C_SOURCE 200809L
#define _XOPEN_SOURCE 700
#define _GNU_SOURCE
#ifdef __APPLE__
#define _DARWIN_C_SOURCE
#endif
#include "crash_fd.h"
#include <errno.h>
#include <fcntl.h>
#include <poll.h>
#include <pthread.h>
#include "crash_images.h"
#include <signal.h>
#include <stdatomic.h>
#include <stdint.h>
#include <string.h>
#include <sys/socket.h>
#include <sys/types.h>
#include <ucontext.h>
#include <unistd.h>

#if defined(__linux__)
#include <sys/syscall.h>
#endif

#define SILLY_CRASH_FRAME_LIMIT 32
#define SILLY_CRASH_REPORT_LIMIT 24576
#define SILLY_CRASH_STACK_WINDOW ((uintptr_t)8U * 1024U * 1024U)

static const int crash_signals[] = { SIGABRT, SIGBUS, SIGFPE, SIGILL, SIGSEGV };
static struct sigaction previous_actions[sizeof(crash_signals) / sizeof(crash_signals[0])];
static struct sigaction crash_action;
static int32_t report_fd = -1;
static int32_t wait_for_helper;
static int32_t scratch_read_fd = -1;
static int32_t scratch_write_fd = -1;
static volatile sig_atomic_t installed;
static _Atomic int crash_active;

_Static_assert(ATOMIC_INT_LOCK_FREE == 2, "crash reentrancy guard must be lock-free");
_Static_assert(SILLY_CRASH_REPORT_LIMIT >=
                   SILLY_CRASH_FRAME_LIMIT * (SILLY_CRASH_IMAGE_PATH_MAX + 128U) + 128U,
    "report buffer covers every bounded metadata and frame record");

static int scratch_open(int output[2]) {
    if (pipe(output) < 0) {
        return errno;
    }
    if (crash_fd_cloexec(output[0]) < 0 || crash_fd_cloexec(output[1]) < 0 ||
        crash_fd_nonblocking(output[0]) < 0 || crash_fd_nonblocking(output[1]) < 0) {
        int error = errno;
        crash_fd_close_pair(output);
        return error;
    }
    return 0;
}

static int copy_frame(uintptr_t address, uintptr_t pair[2]) {
    ssize_t amount = write(scratch_write_fd, (const void *)address, sizeof(uintptr_t) * 2U);
    if (amount != (ssize_t)(sizeof(uintptr_t) * 2U)) {
        return 0;
    }
    amount = read(scratch_read_fd, pair, sizeof(uintptr_t) * 2U);
    return amount == (ssize_t)(sizeof(uintptr_t) * 2U);
}

static uintptr_t interrupted_pc(void *context) {
    ucontext_t *machine = context;
#if defined(__linux__) && defined(__x86_64__)
    return (uintptr_t)machine->uc_mcontext.gregs[REG_RIP];
#elif defined(__linux__) && defined(__aarch64__)
    return (uintptr_t)machine->uc_mcontext.pc;
#elif defined(__APPLE__) && defined(__x86_64__)
    return (uintptr_t)machine->uc_mcontext->__ss.__rip;
#elif defined(__APPLE__) && defined(__aarch64__)
    return (uintptr_t)machine->uc_mcontext->__ss.__pc;
#else
    (void)machine;
    return 0;
#endif
}

static uintptr_t interrupted_fp(void *context) {
    ucontext_t *machine = context;
#if defined(__linux__) && defined(__x86_64__)
    return (uintptr_t)machine->uc_mcontext.gregs[REG_RBP];
#elif defined(__linux__) && defined(__aarch64__)
    return (uintptr_t)machine->uc_mcontext.regs[29];
#elif defined(__APPLE__) && defined(__x86_64__)
    return (uintptr_t)machine->uc_mcontext->__ss.__rbp;
#elif defined(__APPLE__) && defined(__aarch64__)
    return (uintptr_t)machine->uc_mcontext->__ss.__fp;
#else
    (void)machine;
    return 0;
#endif
}

static uintptr_t interrupted_sp(void *context) {
    ucontext_t *machine = context;
#if defined(__linux__) && defined(__x86_64__)
    return (uintptr_t)machine->uc_mcontext.gregs[REG_RSP];
#elif defined(__linux__) && defined(__aarch64__)
    return (uintptr_t)machine->uc_mcontext.sp;
#elif defined(__APPLE__) && defined(__x86_64__)
    return (uintptr_t)machine->uc_mcontext->__ss.__rsp;
#elif defined(__APPLE__) && defined(__aarch64__)
    return (uintptr_t)machine->uc_mcontext->__ss.__sp;
#else
    (void)machine;
    return 0;
#endif
}

static size_t append_text(char *buffer, size_t offset, const char *text, size_t length) {
    if (offset >= SILLY_CRASH_REPORT_LIMIT || length > SILLY_CRASH_REPORT_LIMIT - offset) {
        return offset;
    }
    for (size_t index = 0; index < length; ++index) {
        buffer[offset + index] = text[index];
    }
    return offset + length;
}

static size_t append_unsigned(char *buffer, size_t offset, uintptr_t value) {
    char digits[2U * sizeof(uintptr_t) + 1U];
    size_t count = 0;
    do {
        unsigned digit = (unsigned)(value & 15U);
        digits[count++] = (char)(digit < 10U ? '0' + digit : 'a' + digit - 10U);
        value >>= 4U;
    } while (value && count < sizeof(digits));
    offset = append_text(buffer, offset, "0x", 2U);
    while (count > 0) {
        count--;
        offset = append_text(buffer, offset, &digits[count], 1U);
    }
    return offset;
}

static size_t append_decimal(char *buffer, size_t offset, uintptr_t value) {
    char digits[3U * sizeof(uintptr_t)];
    size_t count = 0;
    do {
        digits[count++] = (char)('0' + value % 10U);
        value /= 10U;
    } while (value && count < sizeof(digits));
    while (count > 0) {
        offset = append_text(buffer, offset, &digits[--count], 1U);
    }
    return offset;
}

static uintptr_t strip_return_address(uintptr_t address) {
#if defined(__APPLE__) && defined(__arm64e__)
    return (uintptr_t)__builtin_ptrauth_strip((void *)address, 0);
#else
    return address;
#endif
}

static size_t capture_frames(uintptr_t frames[SILLY_CRASH_FRAME_LIMIT], void *context) {
    size_t count = 0;
    const uintptr_t pc = interrupted_pc(context);
    uintptr_t frame = interrupted_fp(context);
    const uintptr_t stack = interrupted_sp(context);
    if (pc != 0) {
        frames[count++] = pc;
    }
    const uintptr_t high = stack > UINTPTR_MAX - SILLY_CRASH_STACK_WINDOW
                               ? UINTPTR_MAX
                               : stack + SILLY_CRASH_STACK_WINDOW;
#if defined(__aarch64__)
    const uintptr_t alignment = 16U;
#else
    const uintptr_t alignment = sizeof(uintptr_t);
#endif
    while (count < SILLY_CRASH_FRAME_LIMIT && frame >= stack &&
           frame <= high - sizeof(uintptr_t) * 2U && (frame & (alignment - 1U)) == 0) {
        uintptr_t pair[2];
        if (!copy_frame(frame, pair) || pair[1] == 0) {
            break;
        }
        frames[count++] = strip_return_address(pair[1]);
        if (pair[0] <= frame || pair[0] > high || (pair[0] & (alignment - 1U)) != 0) {
            break;
        }
        frame = pair[0];
    }
    return count;
}

static size_t append_image(char *buffer, size_t offset, const SillyCrashImage *image) {
    offset = append_text(buffer, offset, "image ", 6U);
    if (!image) {
        return append_text(buffer, offset, "0x0 -\n", 6U);
    }
    offset = append_unsigned(buffer, offset, image->base);
    offset = append_text(buffer, offset, " ", 1U);
    offset = append_text(buffer, offset, image->path, image->path_length);
    return append_text(buffer, offset, "\n", 1U);
}

static size_t format_report(char *buffer, int signal_number, void *context) {
    size_t offset = 0;
    uintptr_t frames[SILLY_CRASH_FRAME_LIMIT];
    const size_t frame_count = capture_frames(frames, context);
    offset = append_text(buffer, offset, "fatal signal ", 13U);
    offset = append_decimal(buffer, offset, (uintptr_t)signal_number);
    offset = append_text(buffer, offset, " pid ", 5U);
    offset = append_decimal(buffer, offset, (uintptr_t)getpid());
    offset = append_text(buffer, offset, "\n", 1U);
    const SillyCrashImage *last_image = NULL;
    for (size_t index = 0; index < frame_count; ++index) {
        const uintptr_t address = frames[index];
        const SillyCrashImage *image = silly_crash_image_for_pc(address);
        if (index == 0 || image != last_image) {
            offset = append_image(buffer, offset, image);
        }
        last_image = image;
        offset = append_text(buffer, offset, "frame ", 6U);
        offset = append_decimal(buffer, offset, (uintptr_t)index);
        offset = append_text(buffer, offset, ": ", 2U);
        offset = append_unsigned(buffer, offset, address);
        offset = append_text(buffer, offset, "\n", 1U);
    }
    offset = append_text(buffer, offset, "trace truncated or unavailable\n", 31U);
    return append_text(buffer, offset, "end crash report\n", 17U);
}

static int write_all_nonblocking(int fd, const char *buffer, size_t length) {
    size_t written = 0;
    unsigned int interruptions = 0;
    while (written < length) {
        ssize_t amount;
#if defined(MSG_NOSIGNAL)
        amount = send(fd, buffer + written, length - written, MSG_NOSIGNAL);
#else
        amount = send(fd, buffer + written, length - written, 0);
#endif
        if (amount > 0) {
            written += (size_t)amount;
            continue;
        }
        if (amount < 0 && errno == EINTR && ++interruptions <= 8U) {
            continue;
        }
        return 0;
    }
    return 1;
}

static void write_fallback_stderr(const char *buffer, size_t length, int helper_failed) {
    // Best effort: even full or broken stderr must not change the fatal exit.
    const int flags = fcntl(STDERR_FILENO, F_GETFL);
    if (flags < 0) {
        return;
    }
    const int changed = ((unsigned int)flags & (unsigned int)O_NONBLOCK) == 0;
    if (changed &&
        fcntl(STDERR_FILENO, F_SETFL, (unsigned int)flags | (unsigned int)O_NONBLOCK) < 0) {
        return;
    }
    if (helper_failed) {
        static const char note[] =
            "crash reporter: helper delivery incomplete; raw worker trace follows\n";
        (void)write(STDERR_FILENO, note, sizeof(note) - 1U);
    }
    (void)write(STDERR_FILENO, buffer, length);
    if (changed) {
        (void)fcntl(STDERR_FILENO, F_SETFL, flags);
    }
}

static void wait_helper_close(int fd) {
    struct pollfd event = { .fd = fd, .events = POLLIN };
    for (;;) {
        const int ready = poll(&event, 1, -1);
        if (ready < 0) {
            if (errno == EINTR) {
                continue;
            }
            return;
        }
        if ((unsigned short)event.revents & (unsigned short)POLLNVAL) {
            return;
        }
        char discarded[32];
        const ssize_t amount = recv(fd, discarded, sizeof(discarded), 0);
        if (amount == 0) {
            return;
        }
        if (amount < 0 && errno != EINTR && errno != EAGAIN && errno != EWOULDBLOCK) {
            return;
        }
    }
}

static void restore_default_and_reraise(int signal_number) {
    struct sigaction action = { 0 };
    action.sa_handler = SIG_DFL;
    sigemptyset(&action.sa_mask);
    (void)sigaction(signal_number, &action, NULL);
    sigset_t unblocked;
    sigemptyset(&unblocked);
    sigaddset(&unblocked, signal_number);
    (void)pthread_sigmask(SIG_UNBLOCK, &unblocked, NULL);
    (void)raise(signal_number);
    _exit(128 + signal_number);
}

static void crash_handler(int signal_number, siginfo_t *info, void *context) {
    (void)info;
    int expected = 0;
    if (!atomic_compare_exchange_strong_explicit(
            &crash_active, &expected, 1, memory_order_relaxed, memory_order_relaxed)) {
        restore_default_and_reraise(signal_number);
    }
    char buffer[SILLY_CRASH_REPORT_LIMIT];
    size_t length = format_report(buffer, signal_number, context);
    int delivered = 0;
    if (report_fd >= 0) {
        delivered = write_all_nonblocking(report_fd, buffer, length);
        (void)shutdown(report_fd, SHUT_WR);
        if (delivered && wait_for_helper) {
            wait_helper_close(report_fd);
        }
    }
    if (!delivered) {
        write_fallback_stderr(buffer, length, report_fd >= 0);
    }
    restore_default_and_reraise(signal_number);
}

int32_t silly_crash_signal_install(int32_t fd, int32_t wait_pipe_close) {
    if (fd < -1 || (wait_pipe_close != 0 && wait_pipe_close != 1) || installed) {
        return EINVAL;
    }
    int scratch[2] = { -1, -1 };
    int error = scratch_open(scratch);
    if (error != 0) {
        return error;
    }
    silly_crash_images_capture();
    memset(&crash_action, 0, sizeof(crash_action));
    crash_action.sa_sigaction = crash_handler;
    crash_action.sa_flags = SA_SIGINFO | SA_ONSTACK;
    sigemptyset(&crash_action.sa_mask);
    sigaddset(&crash_action.sa_mask, SIGPIPE);
    for (size_t index = 0; index < sizeof(crash_signals) / sizeof(crash_signals[0]); ++index) {
        if (sigaction(crash_signals[index], NULL, &previous_actions[index]) < 0) {
            error = errno;
            crash_fd_close_pair(scratch);
            return error;
        }
    }
    report_fd = fd;
    wait_for_helper = wait_pipe_close;
    scratch_read_fd = scratch[0];
    scratch_write_fd = scratch[1];
    for (size_t index = 0; index < sizeof(crash_signals) / sizeof(crash_signals[0]); ++index) {
        if (sigaction(crash_signals[index], &crash_action, NULL) < 0) {
            error = errno;
            while (index > 0) {
                index--;
                (void)sigaction(crash_signals[index], &previous_actions[index], NULL);
            }
            report_fd = -1;
            wait_for_helper = 0;
            scratch_read_fd = scratch_write_fd = -1;
            crash_fd_close_pair(scratch);
            return error;
        }
    }
    atomic_store_explicit(&crash_active, 0, memory_order_relaxed);
    installed = 1;
    return 0;
}

int32_t silly_crash_signal_uninstall(void) {
    if (!installed) {
        return EINVAL;
    }
    int error = 0;
    for (size_t index = 0; index < sizeof(crash_signals) / sizeof(crash_signals[0]); ++index) {
        if (sigaction(crash_signals[index], &previous_actions[index], NULL) < 0 && error == 0) {
            error = errno;
        }
    }
    // If a restoration fails, any remaining crash action has only the raw
    // stderr fallback; never leave it pointing at descriptors being released.
    installed = 0;
    report_fd = -1;
    wait_for_helper = 0;
    int fds[2] = { scratch_read_fd, scratch_write_fd };
    scratch_read_fd = scratch_write_fd = -1;
    const int closed = crash_fd_close_pair(fds);
    return error != 0 ? error : closed;
}
