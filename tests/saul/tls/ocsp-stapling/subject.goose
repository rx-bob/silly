namespace stapling_subject;

import tls from "../../../../packages/tls";

import std;

import tls.ocsp;

fn status_number(status: silly_tls::OcspStatus) -> i64 {
    return if status == silly_tls::OcspStatus.Good {
        0
    } else if status == silly_tls::OcspStatus.Revoked {
        1
    } else {
        2
    };
}

fn outcome_number(outcome: silly_tls::OcspOutcome) -> i64 {
    return if outcome == silly_tls::OcspOutcome.Accepted {
        0
    } else if outcome == silly_tls::OcspOutcome.Withdrawn {
        1
    } else if outcome == silly_tls::OcspOutcome.Temporary {
        2
    } else {
        3
    };
}

fn row(data: u8[>..]&, label: const u8[:], action: const u8[:], state: silly_tls::OcspTransition, deliverable: bool) {
    let publication = state.state;
    format(data, label, "\t", action, "\t{\"status\":\"accepted\",\"state\":{\"enabled\":", publication.enabled,
        ",\"revision\":", publication.revision, ",\"observed\":", publication.has_observation, ",\"newest\":",
        max(0, publication.newest_this_update), ",\"status\":", status_number(publication.status),
        ",\"expiry\":", max(0, publication.valid_until), ",\"outcome\":", outcome_number(state.outcome),
        ",\"deliverable\":", deliverable, "}}\n");
}

fn publish(data: u8[>..]&, current: silly_tls::OcspTransition&, label: const u8[:], revision: i64,
    observation: silly_tls::VerifiedOcsp, now: i64) {
    current = silly_tls::ocsp_transition(current.state, revision, observation, now);
    row(data, label, str("{\"name\":\"observe\",\"args\":[", revision, ",", observation.authenticated, ",",
        observation.identity, ",", status_number(observation.status), ",", observation.this_update, ",",
        observation.next_update, ",", observation.certificate_expiry, ",", now, "]}"), current, false);
}

fn select(data: u8[>..]&, current: silly_tls::OcspTransition, label: const u8[:], revision: i64, now: i64) {
    row(data, label, str("{\"name\":\"select\",\"args\":[", revision, ",", now, "]}"), current,
        silly_tls::ocsp_current(current.state, revision, now));
}

fn trace(data: u8[>..]&, enabled: bool) {
    var current = silly_tls::OcspTransition {
        state: silly_tls::OcspPublicationState {
            enabled: enabled,
            revision: 1
        },
    };
    row(data, "init", str("[", enabled, ",1]"), current, false);
    var record = silly_tls::VerifiedOcsp {
        authenticated: true,
        status: silly_tls::OcspStatus.Good,
        this_update: 10,
        next_update: 30,
        certificate_expiry: 20,
        identity: 1,
    };
    publish(data, current, "accepted", 1, record, 12);
    record.certificate_expiry = 25;
    record.next_update = 35;
    publish(data, current, "equal_time_no_extension", 1, record, 12);
    record.certificate_expiry = 20;
    record.next_update = 30;
    select(data, current, "current", 1, 19);
    select(data, current, "expired", 1, 20);
    select(data, current, "wrong_revision", 2, 19);
    record.this_update = 11;
    publish(data, current, "foreign_revision", 2, record, 12);
    record.authenticated = false;
    publish(data, current, "unverified", 1, record, 12);
    record.authenticated = true;
    record.status = silly_tls::OcspStatus.Revoked;
    publish(data, current, "revoked", 1, record, 12);
    select(data, current, "revoked_miss", 1, 13);
    record.status = silly_tls::OcspStatus.Unknown;
    publish(data, current, "contradictory_equal_time", 1, record, 13);
    record.status = silly_tls::OcspStatus.Good;
    publish(data, current, "same_time", 1, record, 13);
    record.this_update = 12;
    publish(data, current, "recovered", 1, record, 13);
    select(data, current, "recovery", 1, 13);
}
