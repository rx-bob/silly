namespace rotation_subject;

import silly from "../../../..";
import tls from "../../../../packages/tls";

import std;

import.metadata;
import silly.src.transport.ticket_rotation;
import tls.ticket_rotation;
import tls.tls;

extern fn ticket_fixture_new(lifetime: i64) -> i64;

extern fn ticket_fixture_free(handle: i64);

extern fn ticket_fixture_publish(handle: i64, fields: i64[:]) -> i64;

extern fn ticket_fixture_snapshot(handle: i64, output: i64[:]) -> i64;

extern fn ticket_fixture_select(handle: i64, epoch: i64, now: i64, issuing: i64) -> i64;

extern fn ticket_fixture_count(cap: i64, requested: i64, resumed: i64, available: i64) -> i64;

struct Snapshot {
    due: bool = false,
    start: i64 = 0,
    issue_end: i64 = 0,
    accept_end: i64 = 0,
    count: i64 = 0,
    version: i64 = 0,
    latest: i64 = 0,
    latest_issue_end: i64 = 0,
    latest_accept_end: i64 = 0,
    committed: bool = false,
    decision: i64 = 0,
    tickets: i64 = 0,
    metadata_allowed: bool = false,
}

struct WindowCase {
    now: i64 = 1000,
    previous: i64 = -1,
    lifetime: i64 = 1000,
    delta: i64 = 250,
    candidate: i64 = 1000,
    steps: i64 = 0,
    expected: bool = true,
    label: const u8[:] = "plan",
}

struct PublicationCase {
    now: i64,
    expected: i64,
    start: i64,
    issue_end: i64,
    accept_end: i64,
    retained: i64,
    provider_ok: bool = true,
    admissible: bool = true,
}

struct SelectionCase {
    now: i64,
    epoch: i64,
    present: bool,
    end: i64,
    current: bool,
    current_start: i64,
    issuing: bool = false,
}

fn row(data: u8[>..]&, label: const u8[:], action: const u8[:], snapshot: Snapshot) {
    format(data, label, "\t", action,
        "\t{\"status\":\"accepted\",\"state\":{\"due\":", snapshot.due, ",\"start\":", snapshot.start,
        ",\"issue_end\":", snapshot.issue_end, ",\"accept_end\":", snapshot.accept_end,
        ",\"count\":", snapshot.count, ",\"version\":", snapshot.version,
        ",\"latest\":", snapshot.latest, ",\"latest_issue_end\":", snapshot.latest_issue_end,
        ",\"latest_accept_end\":", snapshot.latest_accept_end, ",\"committed\":", snapshot.committed,
        ",\"decision\":", snapshot.decision, ",\"tickets\":", snapshot.tickets,
        ",\"metadata_allowed\":", snapshot.metadata_allowed, "}}\n");
}

fn observe_plan(data: u8[>..]&, snapshot: Snapshot&, spec: WindowCase) {
    let window = silly_tls_rotation::next_window(silly_tls_rotation::RotationState {
            now: spec.now,
            start: spec.previous,
            lifetime: spec.lifetime
        });
    let transport = silly_ticket_rotation::next_window(silly_ticket_rotation::RotationState {
            now: spec.now,
            start: spec.previous,
            lifetime: spec.lifetime
        });
    assert(transport.due == window.due);
    assert(transport.start == window.start);
    assert(transport.issue_end == window.issue_end);
    assert(transport.accept_end == window.accept_end);
    snapshot.due = window.due;
    snapshot.start = max(0, window.start);
    snapshot.issue_end = max(0, window.issue_end);
    snapshot.accept_end = max(0, window.accept_end);
    if spec.expected {
        row(data, spec.label, str("{\"name\":\"plan\",\"args\":[", spec.now, ",", spec.previous >= 0,
            ",", max(0, spec.previous), ",", spec.lifetime, ",", spec.delta, ",", spec.candidate,
            ",", spec.steps, "]}"), snapshot);
    } else {
        row(data, spec.label, "{\"name\":\"decline\",\"args\":[]}", snapshot);
    }
}

fn observe_publication(data: u8[>..]&, snapshot: Snapshot&, handle: i64, spec: PublicationCase) {
    var fields: i64[6] = [spec.expected, spec.start, spec.issue_end, spec.accept_end, spec.now,
        if spec.provider_ok {
            1
        } else {
            0
        }];
    let committed = ticket_fixture_publish(handle, fields);
    assert(committed >= 0);
    snapshot.committed = committed != 0;
    var observed: i64[5] = [0; 5];
    assert(ticket_fixture_snapshot(handle, observed) == 1);
    snapshot.count = observed[0];
    snapshot.version = observed[1];
    snapshot.latest = observed[2];
    snapshot.latest_issue_end = observed[3];
    snapshot.latest_accept_end = observed[4];
    row(data, "publication", str("{\"name\":\"publish\",\"args\":[", max(0, spec.expected), ",", spec.start,
        ",", spec.issue_end, ",", spec.accept_end, ",", spec.retained, ",", spec.provider_ok, ",",
        spec.admissible, "]}"), snapshot);
}

fn observe_selection(data: u8[>..]&, snapshot: Snapshot&, handle: i64, spec: SelectionCase) {
    snapshot.decision = ticket_fixture_select(handle, spec.epoch, spec.now, if spec.issuing {
            1
        } else {
            0
        });
    assert(snapshot.decision >= 0);
    row(data, "select", str("{\"name\":\"select\",\"args\":[", spec.now, ",", spec.present, ",", spec.epoch,
        ",", spec.end, ",", spec.current, ",", spec.current_start, ",", spec.issuing, "]}"), snapshot);
}

fn observe_counts(data: u8[>..]&, snapshot: Snapshot&) {
    for cap in[0, 1, 4, 16] {
        for requested in[0, 1, 4, 255] {
            for resumed in[false, true] {
                for available in[false, true] {
                    snapshot.tickets = ticket_fixture_count(cap, requested,
                        if resumed {
                            1
                        } else {
                            0
                        }, if available {
                            1
                        } else {
                            0
                        });
                    row(data, "count", str("{\"name\":\"count_tickets\",\"args\":[", cap, ",", requested, ",",
                        resumed, ",", available, "]}"), snapshot);
                }
            }
        }
    }
}

fn plan_cases() -> WindowCase[] {
    return [
        WindowCase {
            label: "initial_window"
        },
        WindowCase {
            previous: 1000,
            candidate: 1250,
            steps: 1
        },
        WindowCase {
            now: 1249,
            previous: 1000,
            candidate: 1250,
            steps: 1
        },
        WindowCase {
            now: 1250,
            previous: 1000,
            candidate: 1250,
            steps: 1
        },
        WindowCase {
            now: 2000,
            previous: 1000,
            candidate: 2000,
            steps: 4
        },
        WindowCase {
            lifetime: 1001,
            delta: 251
        },
        WindowCase {
            lifetime: 604800000,
            delta: 151200000
        },
        WindowCase {
            now: 9223372036854774557,
            candidate: 9223372036854774557
        },
        WindowCase {
            now: 9223372036854774558,
            expected: false
        },
        WindowCase {
            now: -1,
            expected: false
        },
        WindowCase {
            lifetime: 999,
            expected: false
        },
        WindowCase {
            lifetime: 604800001,
            expected: false
        },
        WindowCase {
            now: 999,
            previous: 1000,
            expected: false
        },
    ];
}

fn publications(data: u8[>..]&, snapshot: Snapshot&, handle: i64) {
    observe_publication(data, snapshot, handle, PublicationCase {
            now: 1000,
            expected: -1,
            start: 1000,
            issue_end: 1250,
            accept_end: 2250,
            retained: 0
        });
    observe_selection(data, snapshot, handle, SelectionCase {
            now: 999,
            epoch: 1000,
            present: true,
            end: 2250,
            current: false,
            current_start: 0
        });
    observe_selection(data, snapshot, handle, SelectionCase {
            now: 1000,
            epoch: 0,
            present: false,
            end: 0,
            current: true,
            current_start: 1000,
            issuing: true
        });
    observe_publication(data, snapshot, handle, PublicationCase {
            now: 1001,
            expected: 1000,
            start: 1250,
            issue_end: 1500,
            accept_end: 2500,
            retained: 1
        });
    observe_selection(data, snapshot, handle, SelectionCase {
            now: 1249,
            epoch: 1000,
            present: true,
            end: 2250,
            current: true,
            current_start: 1000
        });
    observe_selection(data, snapshot, handle, SelectionCase {
            now: 1249,
            epoch: 1250,
            present: true,
            end: 2500,
            current: true,
            current_start: 1000
        });
    observe_selection(data, snapshot, handle, SelectionCase {
            now: 1250,
            epoch: 1000,
            present: true,
            end: 2250,
            current: true,
            current_start: 1250
        });
    rejected_publications(data, snapshot, handle);
}

fn rejected_publications(data: u8[>..]&, snapshot: Snapshot&, handle: i64) {
    observe_publication(data, snapshot, handle, PublicationCase {
            now: 1250,
            expected: 1250,
            start: 1500,
            issue_end: 1750,
            accept_end: 2750,
            retained: 2,
            provider_ok: false
        });
    observe_publication(data, snapshot, handle, PublicationCase {
            now: 1250,
            expected: 1250,
            start: 1250,
            issue_end: 1500,
            accept_end: 2500,
            retained: 2
        });
    observe_publication(data, snapshot, handle, PublicationCase {
            now: 1250,
            expected: 1000,
            start: 1500,
            issue_end: 1750,
            accept_end: 2750,
            retained: 2
        });
    observe_publication(data, snapshot, handle, PublicationCase {
            now: 1250,
            expected: 1250,
            start: 1500,
            issue_end: 1750,
            accept_end: 2750,
            retained: 2
        });
}

fn expiry(data: u8[>..]&, snapshot: Snapshot&, handle: i64) {
    let epochs = [
        PublicationCase {
            now: 1500,
            expected: 1500,
            start: 1750,
            issue_end: 2000,
            accept_end: 3000,
            retained: 3
        },
        PublicationCase {
            now: 1750,
            expected: 1750,
            start: 2000,
            issue_end: 2250,
            accept_end: 3250,
            retained: 4
        },
        PublicationCase {
            now: 2000,
            expected: 2000,
            start: 2250,
            issue_end: 2500,
            accept_end: 3500,
            retained: 5
        },
    ];
    for epoch in epochs {
        observe_publication(data, snapshot, handle, epoch);
    }
    observe_selection(data, snapshot, handle, SelectionCase {
            now: 2249,
            epoch: 1000,
            present: true,
            end: 2250,
            current: true,
            current_start: 2000
        });
    observe_selection(data, snapshot, handle, SelectionCase {
            now: 2250,
            epoch: 1000,
            present: true,
            end: 2250,
            current: true,
            current_start: 2250
        });
    jump(data, snapshot, handle);
}

fn jump(data: u8[>..]&, snapshot: Snapshot&, handle: i64) {
    observe_publication(data, snapshot, handle, PublicationCase {
            now: 2250,
            expected: 2250,
            start: 2500,
            issue_end: 2750,
            accept_end: 3750,
            retained: 5
        });
    observe_selection(data, snapshot, handle, SelectionCase {
            now: 8000,
            epoch: 0,
            present: false,
            end: 0,
            current: false,
            current_start: 0,
            issuing: true
        });
    observe_publication(data, snapshot, handle, PublicationCase {
            now: 10000,
            expected: 2500,
            start: 10000,
            issue_end: 10250,
            accept_end: 11250,
            retained: 0
        });
    observe_selection(data, snapshot, handle, SelectionCase {
            now: 10000,
            epoch: 1000,
            present: false,
            end: 0,
            current: true,
            current_start: 10000
        });
}

fn trace(data: u8[>..]&, chain: const u8[:], key: const u8[:]) {
    var snapshot = Snapshot {
    };
    row(data, "init", "[]", snapshot);
    for spec in plan_cases() {
        observe_plan(data, snapshot, spec);
    }
    let handle = ticket_fixture_new(1);
    assert(handle != 0);
    defer ticket_fixture_free(handle);
    publications(data, snapshot, handle);
    expiry(data, snapshot, handle);
    observe_counts(data, snapshot);
    observe_metadata(data, snapshot);
    let context, error = silly_tls::prepare_with_policy(chain, key,
        silly_tls::Policy {
            tickets: silly_tls::Tickets.Off
        });
    assert(context.handle != 0);
    assert(error.field == silly_tls::PolicyField.None);
    defer silly_tls::free_context(context);
    var state = silly_tls_rotation::RotationState {
    };
    assert(silly_tls_rotation::tls_ticket_rotation_state(context.handle, state) == 0);
    snapshot.due = false;
    snapshot.start = 0;
    snapshot.issue_end = 0;
    snapshot.accept_end = 0;
    row(data, "guard", "{\"name\":\"decline\",\"args\":[]}", snapshot);
}
