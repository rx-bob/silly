// Runnable finite SSE producer with owned state, heartbeat timers and cancellation cleanup.
// The shared example uses the production step and six-argument serve contracts.

import examples from "../examples";
import quill from "../vendors/quill";
import silly from "..";

import std;

import examples.events_routes;

fn::main() {
    let result = events_example::run(8083);
    if !result.ok {
        print(result.message);
        exit(1);
    }
}
