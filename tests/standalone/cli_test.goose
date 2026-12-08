import cli from "../../cmd/silly-server";

import std;

import cli.cli;

fn::main() {
    let empty: (const u8[:])[0] = [];
    let default = standalone::parse_invocation(empty);
    assert(default.path == "silly.conf");
    assert(default.mode == standalone::Mode.Worker);
    let valid = [
        ["-c", "other", "-m", "test"],
        ["--conf", "other", "--mode", "test"],
        ["--conf=other", "--mode=test", "-t", "--test"],
    ];
    for arguments in valid {
        let case = standalone::parse_invocation(arguments);
        assert(case.error.len == 0);
        assert(case.path == "other");
        assert(case.mode == standalone::Mode.Test);
    }
    assert(standalone::parse_invocation(["--check-bind", "-t"]).check_bind);
    assert(standalone::parse_invocation(["-t", "--check-bind"]).error.len == 0);
    assert(standalone::parse_invocation(["--check-bind", "--mode=test"]).error.len == 0);
    assert(standalone::parse_invocation(["--check-bind"]).error.len > 0);
    assert(standalone::parse_invocation(["-t", "--check-bind", "--help"]).error.len > 0);
    for arg in["-c", "--conf=", "--bad", "foo"] {
        assert(standalone::parse_invocation([arg]).error.len > 0);
    }
    for arguments in[["-m", "bogus"], ["--help", "--bad"]] {
        assert(standalone::parse_invocation(arguments).error.len > 0);
    }
    assert(standalone::parse_invocation(["--mode=master"]).mode == standalone::Mode.Master);
    assert(standalone::parse_invocation(["-m", "daemon"]).mode == standalone::Mode.Daemon);
    assert(standalone::parse_invocation(["-m", "worker", "-t"]).error.len > 0);
    for arg in["-h", "--help", "-v", "--version", "--list-directives"] {
        let arguments = [arg];
        let case = standalone::parse_invocation(arguments);
        assert(case.error.len == 0);
        assert(case.report != standalone::Report.None);
    }
}
