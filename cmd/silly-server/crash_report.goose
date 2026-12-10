namespace standalone;

import crash_annotation;

extern fn silly_crash_reserve_standard_streams() -> i32;

extern fn silly_crash_spawn(path: const u8[:], internal: i32, output: i64[:]) -> i32;

extern fn silly_crash_signal_install(fd: i32, wait_pipe_close: i32) -> i32;

extern fn silly_crash_signal_uninstall() -> i32;

extern fn silly_crash_channel_close(fd: i32) -> i32;

extern fn silly_crash_reap(child: i64, timeout_ms: i32) -> i32;

struct CrashReporter {
    fd: i32 = -1,
    child: i64 = 0,
    active: bool = false,
}

struct CrashReporterResult {
    reporter: CrashReporter,
    error: i32 = 0,
}

fn start_crash_reporter(path: const u8[:], internal: bool, wait_pipe_close: bool)
    -> CrashReporterResult {
    var child: i64[2] = [0, 0];
    let internal_flag: i32 = if internal {
        1
    } else {
        0
    };
    let wait_flag: i32 = if wait_pipe_close {
        1
    } else {
        0
    };
    let spawned = silly_crash_spawn(path, internal_flag, child);
    if spawned != 0 {
        let installed = silly_crash_signal_install(-1, wait_flag);
        if installed != 0 {
            return CrashReporterResult {
                reporter: CrashReporter {
                },
                error: installed,
            };
        }
        return CrashReporterResult {
            reporter: CrashReporter {
                active: true,
            },
            error: spawned,
        };
    }
    let installed = silly_crash_signal_install(child[0] as i32, wait_flag);
    if installed != 0 {
        let closed = silly_crash_channel_close(child[0] as i32);
        let reaped = silly_crash_reap(child[1], 1000);
        var error = installed;
        if closed != 0 {
            error = closed;
        } else if reaped != 0 {
            error = reaped;
        }
        return CrashReporterResult {
            reporter: CrashReporter {
            },
            error: error,
        };
    }
    return CrashReporterResult {
        reporter: CrashReporter {
            fd: child[0] as i32,
            child: child[1],
            active: true,
        },
    };
}

fn stop_crash_reporter(reporter: CrashReporter&) -> bool {
    if !reporter.active {
        return true;
    }
    let restored = silly_crash_signal_uninstall();
    var closed = 0;
    var reaped = 0;
    if reporter.fd >= 0 {
        closed = silly_crash_channel_close(reporter.fd);
    }
    if reporter.child > 0 {
        reaped = silly_crash_reap(reporter.child, 1000);
    }
    reporter.active = false;
    return restored == 0 && closed == 0 && reaped == 0;
}

fn run_crash_reporter() -> bool {
    return annotate_crash_report();
}
