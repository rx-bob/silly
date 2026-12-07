namespace virtual_hosts_fixture;

import quill from "../../../../vendors/quill";
import silly from "../../../..";
import tls from "../../../../packages/tls";

import std;

import.virtual_hosts_fixture_modes;
import.virtual_hosts_fixture_stream;

fn::main() {
    let argv = args();
    assert(argv.len >= 2);
    if argv[1] == "mixed" || argv[1] == "dual" {
        virtual_hosts_fixture::run_mixed_mode(argv);
    } else if argv[1] == "rpk" {
        virtual_hosts_fixture::run_rpk_mode(argv);
    } else if argv[1] == "auth" || argv[1] == "auth-nodefault" {
        virtual_hosts_fixture::run_auth_mode(argv);
    } else if argv[1] == "stream" {
        virtual_hosts_fixture::run_stream_mode(argv);
    } else if argv[1] == "legacy" {
        virtual_hosts_fixture::run_legacy_mode(argv);
    } else {
        assert(false);
    }
}
