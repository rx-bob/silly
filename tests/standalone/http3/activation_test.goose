import cli from "../../../cmd/silly-server";
import client from "../../../packages/client";
import quic from "../../../packages/quic";
import quill from "../../../vendors/quill";
import silly from "../../..";
import tls from "../../../packages/tls";

import std;

import cli.descriptor_budget;

fn test_fd_budget_delta() {
    let exec_opts = standalone::standalone_executor_options();
    let disabled = standalone::descriptor_budget(1, 16, 1, false, exec_opts, 0, 0);
    let enabled = standalone::descriptor_budget(1, 16, 1, false, exec_opts, 0, 1);
    assert(disabled.valid);
    assert(enabled.valid);
    assert(enabled.additional - disabled.additional == 1);
}

fn::main() {
    test_fd_budget_delta();
    write_stdout("PASS: http3_activation_test\n");
}
