// Canonical native argv/process boundary; no shell strings or borrowed data retained by C.
namespace check_process;

import std;

struct Result {
    pid: i64 = 0,
    state: i64 = 3,
    code: i64 = -1,
    error: i64 = 0,
}
extern fn native_spawn(argv: const u8[:], cwd: const u8[:], log: const u8[:], result: Result&) = "silly_check_spawn";

extern fn poll(result: Result&) = "silly_check_poll";

extern fn wait(result: Result&, timeout_ms: i64) = "silly_check_wait";

extern fn stop(result: Result&) = "silly_check_stop";

extern fn cleanup() = "silly_check_cleanup";

extern fn pid() -> i64 = "silly_check_pid";

extern fn cancelled() -> i64 = "silly_check_cancelled";

fn spawn(argv: (const u8[:])[:], cwd: u8[:], log: u8[:]) -> Result {
    var result = Result {
    };
    var packed: u8[>..] = [];
    for argument in argv {
        if argument.len + 1 > 65536 - packed.len {
            return result;
        }
        for byte in argument {
            if byte == 0 {
                return result;
            }
        }
        packed.append(argument);
        packed.push(0);
    }
    native_spawn(packed, cwd, log, result);
    return result;
}

fn run(argv: (const u8[:])[:], cwd: u8[:], log: u8[:], timeout_ms: i64 = 300000) -> Result {
    var result = spawn(argv, cwd, log);
    wait(result, timeout_ms);
    return result;
}

fn ok(result: Result) -> bool {
    return result.state == 1 && result.code == 0;
}

// Writable output exists only during this synchronous read; no C pointer is retained.
extern fn native_read_log(path: const u8[:], output: u8[:], tail: i64) -> i64 = "silly_check_read_log";

fn read_log(path: u8[:], output: u8[>..]&, tail: bool = false) -> bool {
    let cap = if tail {
        4096
    } else {
        16 * 1024 * 1024
    };
    output.resize(cap, 0);
    let count = native_read_log(path, output, if tail {
            1
        } else {
            0
        });
    if count < 0 {
        output.clear();
        return false;
    }
    output.resize(count, 0);
    return true;
}
