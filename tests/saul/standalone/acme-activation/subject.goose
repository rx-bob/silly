namespace acme_subject;

import cli from "../../../../cmd/silly-server";

import std;

import cli.acme.activation;

struct Outcome {
    trace: i64 = 0,
    recovered: i64 = 0,
    previous: i64 = 0,
}

fn row(data: u8[>..]&, label: const u8[:], action: const u8[:],
    selected: standalone::AcmeSelection&, outcome: Outcome) {
    format(data, label, "\t", action, "\t{\"status\":\"accepted\",\"state\":{\"revision\":", selected.revision,
        ",\"selected\":", selected.version, ",\"previous\":", outcome.previous, ",\"trace\":", outcome.trace,
        ",\"recovered\":", outcome.recovered, "}}\n");
}

struct Scenario {
    previous: i64,
    revision: i64,
    version: i64,
    complete: bool,
    valid: bool,
    persisted: bool,
    granted: bool,
    restored: bool,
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
    fn persist(candidate: i64) -> bool {
        assert(candidate == scenario.version);
        outcome.trace = outcome.trace * 10 + 1;
        return scenario.persisted;
    }

    fn grant(candidate: i64) -> bool {
        assert(candidate == scenario.version);
        outcome.trace = outcome.trace * 10 + 2;
        return scenario.granted;
    }

    fn restore(candidate: i64) -> bool {
        assert(candidate == scenario.previous);
        outcome.trace = outcome.trace * 10 + 3;
        return scenario.restored;
    }
    standalone::activate_acme_set(selected, standalone::AcmeSubmission {
            revision: scenario.revision,
            version: scenario.version,
            complete: scenario.complete,
            validated: scenario.valid,
        }, persist, grant, restore);
    row(data, if scenario.version == scenario.previous {
            "duplicate"
        } else {
            "activate"
        },
        str("{\"name\":\"activate\",\"args\":[", scenario.revision, ",", scenario.version, ",",
        scenario.complete, ",", scenario.valid,
        ",", scenario.persisted, ",", scenario.granted, ",", scenario.restored, "]}"), selected, outcome);
    outcome.recovered = standalone::acme_recoverable_version(scenario.version, scenario.complete, scenario.valid);
    row(data, "recover", str("{\"name\":\"recover\",\"args\":[",
        scenario.version, ",", scenario.complete, ",", scenario.valid, "]}"),
        selected, outcome);
}
