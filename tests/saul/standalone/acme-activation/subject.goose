namespace acme_subject;

import cli from "../../../../cmd/silly-server";

import std;

import cli.acme.activation;

struct Outcome {
    trace: i64 = 0,
    recovered: i64 = 0,
    previous: i64 = 0,
    rollback_resume: i64 = 0,
}

fn row(data: u8[>..]&, label: const u8[:], action: const u8[:],
    selected: standalone::AcmeSelection&, outcome: Outcome) {
    format(data, label, "\t", action, "\t{\"status\":\"accepted\",\"state\":{\"revision\":", selected.revision,
        ",\"selected\":", selected.version, ",\"previous\":", outcome.previous, ",\"trace\":", outcome.trace,
        ",\"recovered\":", outcome.recovered, ",\"rollback_resume\":", outcome.rollback_resume, "}}\n");
}

struct Scenario {
    previous: i64,
    revision: i64,
    version: i64,
    complete: bool,
    valid: bool,
    prepared: bool,
    paused: bool,
    persisted: bool,
    granted: bool,
    restored: bool,
    resumed: bool,
}

fn observe_activation(data: u8[>..]&, selected: standalone::AcmeSelection&, scenario: Scenario,
    outcome: Outcome&) {
    outcome.trace = 0;
    outcome.rollback_resume = 0;
    outcome.previous = selected.version;
    fn prepare() -> bool {
        outcome.trace = outcome.trace * 10 + 1;
        return scenario.prepared;
    }

    fn pause() -> bool {
        outcome.trace = outcome.trace * 10 + 2;
        return scenario.paused;
    }

    fn persist(candidate: i64) -> bool {
        assert(candidate == scenario.version);
        outcome.trace = outcome.trace * 10 + 3;
        return scenario.persisted;
    }

    fn grant() -> bool {
        outcome.trace = outcome.trace * 10 + 4;
        return scenario.granted;
    }

    fn abort() {
        outcome.trace = outcome.trace * 10 + 5;
    }

    fn restore(candidate: i64) -> bool {
        assert(candidate == scenario.previous);
        outcome.trace = outcome.trace * 10 + 6;
        return scenario.restored;
    }

    fn resume() -> bool {
        if outcome.trace % 10 == 6 {
            outcome.rollback_resume = 1;
        }
        outcome.trace = outcome.trace * 10 + 7;
        return scenario.resumed;
    }

    fn retire() {
        outcome.trace = outcome.trace * 10 + 8;
    }
    standalone::activate_acme_set(selected, standalone::AcmeSubmission {
            revision: scenario.revision,
            version: scenario.version,
            complete: scenario.complete,
            validated: scenario.valid,
        }, scenario.previous > 0, prepare, pause, persist, grant, abort, restore, resume, retire);
    row(data, if scenario.version == scenario.previous {
            "duplicate"
        } else {
            "activate"
        },
        str("{\"name\":\"activate\",\"args\":[", scenario.revision, ",", scenario.version, ",",
        scenario.complete, ",", scenario.valid,
        ",", scenario.prepared, ",", scenario.paused, ",", scenario.persisted, ",", scenario.granted, ",", scenario.restored, ",", scenario.resumed, "]}"), selected, outcome);
}

fn trace(data: u8[>..]&, scenario: Scenario) {
    var selected = standalone::AcmeSelection {
        revision: 2,
        version: scenario.previous
    };
    var outcome = Outcome {
        previous: scenario.previous,
        ..
    };
    row(data, "init", str("[2,", scenario.previous, "]"), selected, outcome);
    observe_activation(data, selected, scenario, outcome);
    // A failed persist with successful rollback and resume is retried on
    // the same production state and must commit the same candidate.
    if scenario.previous == 1 && scenario.revision == 2 && scenario.version == 2
        && scenario.complete && scenario.valid && scenario.prepared && scenario.paused
        && !scenario.persisted && scenario.granted && scenario.restored && scenario.resumed {
        var corrected = scenario;
        corrected.persisted = true;
        observe_activation(data, selected, corrected, outcome);
        assert(selected.version == 2);
    }
    outcome.recovered = standalone::acme_recoverable_version(scenario.version, scenario.complete, scenario.valid);
    row(data, "recover", str("{\"name\":\"recover\",\"args\":[",
        scenario.version, ",", scenario.complete, ",", scenario.valid, "]}"),
        selected, outcome);
}
