namespace idle_retention_subject;

import std;

extern fn silly_idle_replay(fields: i64[:], event: i64, args: const i64[:]) -> i64;

fn observed(output: u8[>..]&, label: u8[:], action: u8[:], fields: i64[:]) {
    format(output, label, "\t", action, "\t{\"status\":\"accepted\",\"state\":{\"state\":",
        fields[0], ",\"owner\":", fields[1], ",\"member\":", fields[2], ",\"socket\":", fields[3],
        ",\"ticket\":", fields[4], ",\"released\":", fields[5], ",\"expires\":", fields[6],
        ",\"accepted\":", fields[7] != 0, "}}\n");
}

fn step(output: u8[>..]&, fields: i64[:], label: u8[:], event: i64, args: i64[:]) {
    assert(silly_idle_replay(fields, event, args) == 0);
    let names = ["recycle", "release", "acquire", "expire", "close", "cleanup"];
    var action = str("{\"name\":\"", names[event], "\",\"args\":[");
    for index in args.len {
        if index > 0 {
            action.push(',');
        }
        action.append(str(args[index]));
    }
    action.append("]}");
    observed(output, label, action, fields);
}

fn trace() -> u8[>..] {
    var output: u8[>..] = [];
    var first: i64[8] = [0; 8];
    observed(output, "init", "[]", first);
    step(output, first, "fresh", 0, [1, 1, 101]);
    step(output, first, "release", 1, [1, 1, 101, 1000, 100]);
    step(output, first, "duplicate-release", 1, [1, 1, 101, 1001, 1000]);
    step(output, first, "wrong-owner", 2, [2, 1, 101, 2, 1001, 100]);
    step(output, first, "wrong-member", 2, [1, 2, 101, 2, 1001, 100]);
    step(output, first, "wrong-socket", 2, [1, 1, 102, 2, 1001, 100]);
    step(output, first, "zero-caller", 2, [1, 1, 101, 2, 1001, 0]);
    step(output, first, "shorter-equality", 2, [1, 1, 101, 2, 1010, 10]);
    step(output, first, "deadline-minus-one", 2, [1, 1, 101, 2, 1099, 100]);
    step(output, first, "duplicate-acquire", 2, [1, 1, 101, 2, 1099, 100]);
    step(output, first, "active-does-not-expire", 3, [3, 1200]);
    step(output, first, "rearm", 1, [1, 1, 101, 1200, 100]);
    step(output, first, "stale-ticket-acquire", 2, [1, 1, 101, 2, 1299, 100]);
    step(output, first, "stale-expiry", 3, [2, 1299]);
    step(output, first, "due-but-stale-expiry", 3, [2, 1300]);
    step(output, first, "deadline-equality", 2, [1, 1, 101, 4, 1300, 1000]);
    step(output, first, "deadline-plus-one", 2, [1, 1, 101, 4, 1301, 1000]);
    step(output, first, "expire-plus-one", 3, [4, 1301]);
    step(output, first, "duplicate-expire", 3, [4, 1301]);
    step(output, first, "recycle", 0, [1, 1, 102]);
    step(output, first, "replacement-release", 1, [1, 1, 102, 1400, 100]);
    step(output, first, "stale-close", 4, [4]);
    step(output, first, "current-close", 4, [7]);
    step(output, first, "duplicate-close", 4, [7]);
    step(output, first, "zero-fresh", 0, [1, 1, 103]);
    step(output, first, "zero-release", 1, [1, 1, 103, 1500, 0]);
    step(output, first, "after-zero", 2, [1, 1, 103, 10, 1500, 100]);
    step(output, first, "cancel-fresh", 0, [1, 1, 104]);
    step(output, first, "stale-active-cleanup", 5, [7]);
    step(output, first, "cancel-active", 5, [11]);
    step(output, first, "duplicate-cleanup", 5, [11]);
    var second: i64[8] = [0; 8];
    observed(output, "init", "[]", second);
    step(output, second, "sibling-fresh", 0, [1, 2, 201]);
    step(output, second, "sibling-active-tick", 3, [1, 2500]);
    step(output, second, "sibling-release", 1, [1, 2, 201, 2500, 80]);
    step(output, second, "sibling-before-deadline", 3, [2, 2579]);
    step(output, second, "sibling-expire-equality", 3, [2, 2580]);
    step(output, second, "sibling-fresh-again", 0, [1, 2, 202]);
    step(output, second, "sibling-release-again", 1, [1, 2, 202, 2600, 80]);
    step(output, second, "shutdown-idle", 5, [5]);
    return output;
}
