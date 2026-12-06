import examples from "../examples";
import quill from "../vendors/quill";
import silly from "..";

import std;

import examples.events_routes;
import examples.examples;

fn::main() {
    let result = events_example::run(8083);
    if !result.ok {
        exit(1);
    }
}
