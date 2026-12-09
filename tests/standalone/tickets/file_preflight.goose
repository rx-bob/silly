import cli from "../../../cmd/silly-server";
import client from "../../../packages/client";
import quill from "../../../vendors/quill";
import silly from "../../..";
import tls from "../../../packages/tls";

import os;

import cli.ticket_file;
import tls.file_set;

fn::main() {
    let arguments = args();
    if arguments.len != 2 {
        exit(2);
    }
    let stage = standalone::load_ticket_file(arguments[1]);
    if stage == 0 {
        exit(1);
    }
    silly_tls::silly_tls_ticket_file_set_free(stage);
}
