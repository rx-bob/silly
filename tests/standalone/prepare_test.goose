import cli from "../../cmd/silly-server";
import client from "../../packages/client";
import quic from "../../packages/quic";
import quill from "../../vendors/quill";
import silly from "../..";
import tls from "../../packages/tls";

import os;
import std;

import cli.configuration.types;
import cli.prepare;
import cli.site;

fn prepare_once(path: const u8[:], expected: bool, included_listener: const u8[:] = "") {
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
        if included_listener.len > 0 {
            assert(prepared.listen_kind == standalone::ListenKind.Unix);
            assert(prepared.unix_path == "missing-parent/run.sock");
            assert(prepared.unix_owner == "unresolved-owner");
            assert(prepared.unix_group == "unresolved-group");
            assert(prepared.unix_permission == 416);
            assert(prepared.unix_owner_origin.line == 3);
            assert(prepared.unix_group_origin.line == 4);
            assert(prepared.unix_permission_origin.line == 5);
            assert(prepared.unix_path_origin.source == included_listener);
            assert(prepared.unix_path_origin.parent_source == path);
        }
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
    check_max_connections();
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
    let included_listener = str(path, ".listen");
    let listener = str("type: unix\nport: missing-parent/run.sock\nowner: unresolved-owner\n",
        "group: unresolved-group\npermission: 640\n");
    assert(write_file(included_listener, listener));
    let included = str("listen: !file ", included_listener, "\n",
        "hosts: {local.test: {paths: {/: [{file.dir: /}, {file.dir: /}]}}}");
    assert(write_file(path, included));
    prepare_once(path, true, included_listener);
    assert(next_root_descriptor() == descriptor);
    assert(delete_file(included_listener));
    assert(delete_file(path));
}

fn check_max_connections() {
    let path = str("/tmp/silly-prepare-connections-", time_ns(), ".yml");
    for maximum in[1, 8, 16] {
        check_connection_options(path, maximum);
    }
    check_included_connection_options(path);
    check_included_connection_error(path);
    check_connection_budget_error(path, "listen: 8080", 1022);
    check_connection_budget_error(path, "listen: {host: 127.0.0.1, port: 8080}", 256);
    assert(delete_file(path));
}

fn check_connection_options(path: const u8[:], maximum: i64) {
    let config = str("listen: 8080\nmax-connections: ", maximum, "\n",
        "hosts: {local.test: {paths: {/: {file.dir: /}}}}\n");
    assert(write_file(path, config));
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
    assert(result.ok);
    assert(plan.issue.error == silly::RouteError.None);
    let options = standalone::site_options(prepared);
    assert(options.connections_max == maximum);
    assert(options.accepts_per_turn == maximum);
    assert(standalone::close_prepared_site(prepared));
}

fn check_included_connection_options(path: const u8[:]) {
    let include_path = str(path, ".max-connections");
    assert(write_file(include_path, "8\n"));
    let included = str("listen: 8080\nmax-connections: !file ", include_path,
        "\nhosts: {local.test: {paths: {/: {file.dir: /}}}}\n");
    assert(write_file(path, included));
    var included_entries: silly::RouteEntry<standalone::Route>[>..] = [];
    var included_segments: silly::RouteSegment[>..] = [];
    var included_bytes: u8[>..] = [];
    var included_router = silly::Router<standalone::Route> {
        entries: included_entries,
        segments: included_segments,
        bytes: included_bytes,
        ..
    };
    var included_prepared = standalone::PreparedSite {
    };
    let included_plan, included_result = standalone::prepare_site(path, included_prepared, included_router);
    assert(included_result.ok);
    assert(included_plan.issue.error == silly::RouteError.None);
    let included_options = standalone::site_options(included_prepared);
    assert(included_options.connections_max == 8);
    assert(included_options.accepts_per_turn == 8);
    assert(standalone::close_prepared_site(included_prepared));
    assert(delete_file(include_path));
}

fn check_included_connection_error(path: const u8[:]) {
    let include_path = str(path, ".max-connections");
    assert(write_file(include_path, "0\n"));
    let included = str("listen: 8080\nmax-connections: !file ", include_path,
        "\nhosts: {local.test: {paths: {/: {file.dir: /}}}}\n");
    assert(write_file(path, included));
    var invalid_entries: silly::RouteEntry<standalone::Route>[>..] = [];
    var invalid_segments: silly::RouteSegment[>..] = [];
    var invalid_bytes: u8[>..] = [];
    var invalid_router = silly::Router<standalone::Route> {
        entries: invalid_entries,
        segments: invalid_segments,
        bytes: invalid_bytes,
        ..
    };
    var invalid_prepared = standalone::PreparedSite {
    };
    let invalid_plan, invalid_result = standalone::prepare_site(path, invalid_prepared, invalid_router);
    assert(!invalid_result.ok);
    assert(invalid_result.source == include_path);
    assert(invalid_result.parent_source == path);
    assert(invalid_result.parent_line == 2);
    assert(standalone::close_prepared_site(invalid_prepared));
    assert(delete_file(include_path));
}

fn check_connection_budget_error(path: const u8[:], listener: const u8[:], maximum: i64) {
    let over_budget = str(listener, "\nmax-connections: ", maximum, "\n",
        "hosts: {local.test: {paths: {/: {file.dir: /}}}}\n");
    assert(write_file(path, over_budget));
    var budget_entries: silly::RouteEntry<standalone::Route>[>..] = [];
    var budget_segments: silly::RouteSegment[>..] = [];
    var budget_bytes: u8[>..] = [];
    var budget_router = silly::Router<standalone::Route> {
        entries: budget_entries,
        segments: budget_segments,
        bytes: budget_bytes,
        ..
    };
    var budget_prepared = standalone::PreparedSite {
    };
    let budget_plan, budget_result = standalone::prepare_site(path, budget_prepared, budget_router);
    assert(!budget_result.ok);
    assert(budget_result.source == path);
    assert(budget_result.line == 2);
    assert(budget_result.error == "max-connections exceeds application or poll capacity");
    assert(budget_prepared.app.mounts.len == 0);
    assert(standalone::close_prepared_site(budget_prepared));
}
