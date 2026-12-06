import quill from "../vendors/quill";
import silly from "..";

import std;

import.form_routes;
import silly;

fn::main() {
    var app = form_example::App {
    };
    let result = silly::serve<form_example::Route, form_example::App>(silly::ServerOptions {
            port: 8082,
            limits: silly::Limits {
                body_bytes_max: 1024,
                ..
            },
            ..
        }, app, form_example::routes, form_example::handle);
    if !result.ok {
        exit(1);
    }
}
