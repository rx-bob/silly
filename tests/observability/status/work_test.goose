import quill from "../../../vendors/quill";
import silly from "../../..";

import std;

fn storage_demand() {
    var options = silly::ServerOptions {
    };
    let disabled = silly::status_storage_demand(options, 12);
    assert(disabled.sources == 0);
    assert(disabled.h1_ages == 0);
    assert(disabled.h2_ages == 0);
    assert(disabled.h1_phases == 0);
    assert(disabled.h2_phases == 0);
    let ordinary = silly::server_required_buffer_bytes(options);
    options.status_modules = silly::STATUS_SSL;
    let ssl = silly::status_storage_demand(options, 12);
    assert(ssl.sources == 1);
    assert(ssl.h1_ages == 0);
    assert(ssl.h2_ages == 0);
    assert(ssl.h1_phases == 0);
    assert(ssl.h2_phases == 0);
    let reserved = silly::server_required_buffer_bytes(options);
    assert(ordinary.ok);
    assert(reserved.ok);
    assert(reserved.bytes > ordinary.bytes);
    options.status_modules = silly::STATUS_REQUESTS;
    let ages = silly::status_storage_demand(options, 12);
    assert(ages.h1_ages == options.connections_max);
    assert(ages.h2_ages == 12);
    assert(ages.h1_phases == 0);
    assert(ages.h2_phases == 0);
    options.status_duration_stats = true;
    let timed = silly::status_storage_demand(options, 12);
    assert(timed.h1_phases == options.connections_max);
    assert(timed.h2_phases == 12);
    let required = silly::server_required_buffer_bytes(options);
    assert(required.ok);
    options.buffer_bytes_max = required.bytes;
    assert(silly::valid_server_options(options));
    options.buffer_bytes_max -= 1;
    assert(!silly::valid_server_options(options));
}

fn histograms() {
    var a = silly::StatusHistogram {
    };
    var b = silly::StatusHistogram {
    };
    for sample in[0, 1, 2, 3] {
        silly::status_histogram_add(a, sample);
    }
    for sample in[4, 5, 8, 9000000] {
        silly::status_histogram_add(b, sample);
    }
    silly::status_histogram_merge(a, b);
    assert(a.count == 8);
    assert(a.minimum == 0);
    assert(a.maximum == 9000000);
    assert(silly::status_percentile(a, 25) == 1);
    assert(silly::status_percentile(a, 50) == 4);
    assert(silly::status_percentile(a, 75) == 8);
    assert(silly::status_percentile(a, 99) == 9000000);
    var full = silly::StatusHistogram {
        count: silly::STATUS_INTEGER_MAX,
        maximum: 9000000,
        ..
    };
    full.bins[0] = silly::STATUS_INTEGER_MAX;
    silly::status_histogram_add(full, 2);
    assert(full.count == silly::STATUS_INTEGER_MAX);
    assert(silly::status_add(silly::STATUS_INTEGER_MAX, 1) == silly::STATUS_INTEGER_MAX);
    assert(silly::status_percentile(full, 99) == 0);
}

fn publication() {
    silly::initialize_status_mailboxes(2);
    defer silly::reclaim_status_mailboxes(2);
    var first = silly::StatusSource {
        modules: silly::STATUS_ALL,
        owner: 0,
        expected: 2,
        epoch: 7,
        now: 1000,
        ..
    };
    var second = silly::StatusSource {
        modules: silly::STATUS_ALL,
        owner: 1,
        expected: 2,
        epoch: 7,
        now: 1000,
        ..
    };
    for seq in 1..8 {
        first.frames[0] = silly::StatusFrame {
            epoch: 7,
            owner: 0,
            sequence: seq,
            sampled: 1000,
            ..
        };
        first.frames[0].counters.delivered = seq;
        silly::status_publish(first);
    }
    silly::status_receive(second);
    assert(second.frames[0].sequence == 7);
    assert(second.frames[0].counters.delivered == 7);
    let old = second.frames[0];
    assert(!silly::status_ingest(second, old));
    assert(silly::status_present(second, 0));
    second.now = 2001;
    assert(!silly::status_present(second, 0));
    first.frames[0].sequence = 8;
    first.frames[0].sampled = 2001;
    silly::status_publish(first);
    silly::status_receive(second);
    assert(silly::status_present(second, 0));
    assert(first.work.messages == 8);
    assert(second.work.peer_polls == 2);
}

fn projection() {
    var connections: silly::Connection[2] = [silly::Connection {
        }; 2];
    connections[0].phase = silly::ConnectionPhase.Reading;
    connections[1].phase = silly::ConnectionPhase.ReadingBody;
    connections[1].completion_pending = true;
    var bytes: u8[0] = [];
    var ints: i32[0] = [];
    var hooks = silly::HookState {
    };
    var storage = silly::ServerStorage {
        connections: connections,
        input: bytes,
        head: bytes,
        body: bytes,
        request: bytes,
        staging: bytes,
        fds: ints,
        interests: ints,
        events: ints,
        hooks: hooks,
        ..
    };
    var options = silly::ServerOptions {
        connections_max: 2,
        ..
    };
    silly::status_tick(storage, options, 1000);
    assert(silly::status_wait(storage, 1000, 1000) == 1000);
    assert(hooks.status_source == null);
    var timing: silly::StatusTiming[2] = [silly::StatusTiming {
        }; 2];
    var source = silly::StatusSource {
        modules: silly::STATUS_MAIN | silly::STATUS_REQUESTS,
        h1_timing: timing,
        ..
    };
    hooks.status_source .= source;
    silly::status_tick(storage, options, 1000);
    assert(source.work.samples == 1);
    assert(source.work.scanned_connections == 2);
    assert(source.frames[0].h1 == 2);
    assert(source.frames[0].rows.len == 1);
    silly::status_timing_begin(source, 1, false, connections[1].generation, connections[1].request_generation);
    silly::status_tick(storage, options, 1249);
    assert(source.work.samples == 1);
    assert(source.work.duration_clocks == 0);
    silly::status_tick(storage, options, 1250);
    assert(source.work.samples == 2);
    assert(source.frames[0].rows[0].age == 250);
    assert(source.work.messages == 0);
    assert(source.work.peer_polls == 0);
    silly::status_tick(storage, options, 1251, true);
    assert(source.work.samples == 3);
    assert(source.work.scanned_connections == 6);
}

fn::main() {
    storage_demand();
    histograms();
    publication();
    projection();
    print("status storage, disabled guards, cadence, latest-value pressure, stale recovery and quantiles passed");
}
