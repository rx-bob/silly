namespace updater_subject;

import cli from "../../../../cmd/silly-server";

import std;

import cli.ocsp.scheduler;

fn row(data: u8[>..]&, label: const u8[:], action: const u8[:],
    lease: standalone::OcspLease, completion: standalone::OcspCompletion = standalone::OcspCompletion {
    }) {
    format(data, label, "\t", action, "\t{\"status\":\"accepted\",\"state\":{\"token\":", lease.token,
        ",\"next_ms\":", lease.next_ms, ",\"failures\":", lease.failures, ",\"stopped\":", lease.stopped,
        ",\"clear\":", completion.clear, ",\"released\":", completion.released, "}}\n");
}

fn admit(data: u8[>..]&, lease: standalone::OcspLease&, now: i64, token: i64, active: i64, cap: i64) {
    standalone::ocsp_admit(lease, now, token, active, cap);
    row(data, "admit", str("{\"name\":\"admit\",\"args\":[", now, ",", token, ",", active, ",", cap, "]}"), lease);
}

fn complete(data: u8[>..]&, lease: standalone::OcspLease&, label: const u8[:], token: i64,
    outcome: standalone::OcspJobResult, now: i64) {
    let result = standalone::ocsp_complete(lease, token, outcome, now, 10, 1);
    let value = if outcome == standalone::OcspJobResult.Success {
        0
    } else if outcome == standalone::OcspJobResult.Temporary {
        1
    } else {
        2
    };
    row(data, label, str("{\"name\":\"complete\",\"args\":[", token, ",", value, ",", now, ",10,1]}"), lease, result);
}

fn trace(data: u8[>..]&) {
    var lease = standalone::OcspLease {
    };
    row(data, "init", "[]", lease);
    admit(data, lease, 0, 1, 2, 1);
    admit(data, lease, 0, 1, 1, 1);
    admit(data, lease, 0, 1, 0, 1);
    admit(data, lease, 0, 2, 0, 1);
    complete(data, lease, "first_failure", 1, standalone::OcspJobResult.Temporary, 5);
    complete(data, lease, "duplicate_completion", 1, standalone::OcspJobResult.Temporary, 5);
    admit(data, lease, 14, 2, 0, 1);
    admit(data, lease, 15, 2, 0, 1);
    complete(data, lease, "disallowed_failure", 2, standalone::OcspJobResult.Temporary, 20);
    admit(data, lease, 30, 3, 0, 1);
    complete(data, lease, "recovery", 3, standalone::OcspJobResult.Success, 31);
    admit(data, lease, 41, 4, 0, 1);
    complete(data, lease, "permanent", 4, standalone::OcspJobResult.Permanent, 42);
    admit(data, lease, 52, 5, 0, 1);
}
