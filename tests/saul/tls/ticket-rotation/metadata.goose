namespace rotation_subject;

import std;

import.subject;

extern fn ticket_fixture_metadata(scope_equal: i64, clock_ok: i64, now: i64, issued: u64, lifetime: i64) -> i64;

struct MetadataCase {
    scope_equal: bool = true,
    clock_ok: bool = true,
    now: i64 = 1000,
    issued: u64 = 1000,
    lifetime: i64 = 1000,
    label: const u8[:] = "metadata",
}

fn observe_metadata(data: u8[>..]&, snapshot: Snapshot&) {
    let cases = [
        MetadataCase {
            scope_equal: false
        },
        MetadataCase {
            clock_ok: false
        },
        MetadataCase {
            now: 0,
            issued: 0
        },
        MetadataCase {
            now: 1999
        },
        MetadataCase {
            now: 2000,
            label: "metadata_cutoff"
        },
        MetadataCase {
            now: 2001
        },
        MetadataCase {
            issued: 1001
        },
        MetadataCase {
            now: -1
        },
        MetadataCase {
            lifetime: 0
        },
        MetadataCase {
            lifetime: -1
        },
        MetadataCase {
            now: 9223372036854775807,
            issued: 9223372036854774808
        },
        MetadataCase {
            now: 9223372036854775807,
            issued: 18446744073709551615
        },
    ];
    for spec in cases {
        snapshot.metadata_allowed = ticket_fixture_metadata(
            if spec.scope_equal {
                1
            } else {
                0
            }, if spec.clock_ok {
                1
            } else {
                0
            },
            spec.now, spec.issued, spec.lifetime) != 0;
        row(data, spec.label, str("{\"name\":\"metadata\",\"args\":[", spec.scope_equal, ",",
            spec.clock_ok, ",", spec.now, ",", spec.issued, ",", spec.lifetime, "]}"), snapshot);
    }
}
