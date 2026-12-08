import cli from "../../cmd/silly-server";
import quill from "../../vendors/quill";
import silly from "../..";
import tls from "../../packages/tls";

import os;
import std;

import cli.prepare;
import cli.site;

fn prepare_once(path: const u8[:], expected: bool) {
    var entries: silly::RouteEntry<standalone::Route>[>..] = [];
    var segments: silly::RouteSegment[>..] = [];
    var bytes: u8[>..] = [];
    var router = silly::Router<standalone::Route> {
        entries: entries,
        segments: segments,
        bytes: bytes,
        ..
    };
    var prepared = standalone::PreparedSite {
    };
    let plan, result = standalone::prepare_site(path, prepared, router);
    assert(result.ok == expected);
    if expected {
        assert(plan.issue.error == silly::RouteError.None);
        assert(prepared.app.mounts.len == 2);
        assert(prepared.owns_roots);
    } else {
        assert(prepared.app.mounts.len == 1);
        assert(!prepared.owns_roots);
    }
    assert(standalone::close_prepared_site(prepared));
    for mount in prepared.app.mounts {
        assert(mount.root.fd == -1);
    }
}

fn next_root_descriptor() -> i32 {
    var opened = silly::open_file_root(".");
    assert(opened.ok);
    let fd = opened.root.fd;
    assert(silly::close_file_root(opened.root).ok);
    return fd;
}

fn::main() {
    let path = str("/tmp/silly-prepare-", time_ns(), ".yml");
    let prefix = "listen: 8080\nhosts:\n  local.test:\n    paths:\n      /:\n        - file.dir: /\n";
    let invalid = str(prefix, "        - file.dir: ", path, "\n");
    let valid = str(prefix, "        - file.dir: /\n");
    let descriptor = next_root_descriptor();
    for _ in 8 {
        assert(write_file(path, invalid));
        prepare_once(path, false);
        assert(next_root_descriptor() == descriptor);
        assert(write_file(path, valid));
        prepare_once(path, true);
        assert(next_root_descriptor() == descriptor);
    }
    assert(delete_file(path));
}
