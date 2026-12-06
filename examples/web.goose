import quill from "../vendors/quill";
import silly from "..";

import std;

import.web_routes;
import silly;

fn::main() {
    var app = web_example::App {
    };
    let result = silly::serve<web_example::Route, web_example::App>(silly::ServerOptions {
            port: 8083,
            limits: silly::Limits {
                body_bytes_max: 1024,
                output_bytes_max: 4096,
                ..
            },
            ..
        }, app, web_example::routes, web_example::handle);
    if !result.ok {
        exit(1);
    }
}
