namespace generation_subject;

import cli from "../../../../cmd/silly-server";
import silly from "../../../..";

import std;

import cli.managed.generation;
import silly.src.streaming.stream_flow.admission;

enum Failure {
    None,
    Prepare,
    PauseNotSent,
    PauseAckLost,
    GrantNotSent,
    GrantAckLost,
    PreviousExited,
}

struct Scenario {
    previous: bool,
    failure: Failure,
}

struct Observed {
    previous: bool,
    old: silly::StreamAdmission = silly::StreamAdmission.Waiting,
    candidate: silly::StreamAdmission = silly::StreamAdmission.Waiting,
    stage: i64 = 0,
    ready: bool = false,
    discarded: bool = false,
    retired: bool = false,
    finish_request: bool = false,
    selected: bool = false,
}

fn row(data: u8[>..]&, label: const u8[:], action: const u8[:], state: Observed&) {
    format(data, label, "\t", action, "\t{\"status\":\"accepted\",\"state\":{\"previous\":", state.previous,
        ",\"stage\":", state.stage, ",\"ready\":", state.ready, ",\"old_accepts\":",
        state.old == silly::StreamAdmission.Accepting, ",\"candidate_accepts\":",
        state.candidate == silly::StreamAdmission.Accepting, ",\"discarded\":", state.discarded,
        ",\"retired\":", state.retired, ",\"finish_request\":", state.finish_request,
        ",\"selected\":", state.selected, "}}\n");
}

fn trace(data: u8[>..]&, spec: Scenario) {
    var state = Observed {
        previous: spec.previous,
        ..
    };
    if spec.previous {
        state.old = silly::stream_admission_command(state.old, 'G');
    }
    row(data, "init", str("[", spec.previous, "]"), state);
    fn prepare() -> bool {
        state.ready = spec.failure != Failure.Prepare;
        state.stage = if state.ready {
            1
        } else {
            4
        };
        let label = if state.ready {
            "prepared"
        } else {
            "unready"
        };
        row(data, label, str("{\"name\":\"prepare\",\"args\":[", state.ready, "]}"), state);
        return state.ready;
    }

    fn pause() -> bool {
        return observe_pause(data, spec, state);
    }

    fn grant() -> bool {
        return observe_grant(data, spec, state);
    }

    fn abort() {
        assert(!state.discarded);
        state.candidate = silly::stream_admission_command(state.candidate, 'X');
        state.discarded = true;
        state.stage = 5;
        row(data, "reaped", "{\"name\":\"abort_candidate\",\"args\":[]}", state);
    }

    fn resume() -> bool {
        let live = spec.failure != Failure.PreviousExited;
        state.old = if live {
            silly::stream_admission_command(state.old, 'U')
        } else {
            silly::stream_admission_command(state.old, 'X')
        };
        state.stage = 6;
        row(data, "resume", str("{\"name\":\"resume_previous\",\"args\":[", live, "]}"), state);
        return state.old == silly::StreamAdmission.Accepting;
    }

    fn retire() {
        state.old = silly::stream_admission_command(state.old, 'D');
        state.retired = state.old == silly::StreamAdmission.Draining;
        state.stage = 7;
        row(data, "retire", "{\"name\":\"retire_previous\",\"args\":[]}", state);
    }
    state.selected = standalone::handoff_generation(spec.previous, prepare, pause, grant, abort, resume, retire);
    state.stage = 8;
    row(data, "transaction", str("{\"name\":\"finish\",\"args\":[", state.selected, "]}"), state);
    if state.retired {
        request_cases(data, state);
    }
}

fn observe_pause(data: u8[>..]&, spec: Scenario, state: Observed&) -> bool {
    let applied = spec.failure != Failure.PauseNotSent;
    if applied {
        state.old = silly::stream_admission_command(state.old, 'P');
    }
    let acknowledged = applied && spec.failure != Failure.PauseAckLost
        && state.old == silly::StreamAdmission.Paused;
    state.stage = if acknowledged {
        2
    } else {
        4
    };
    row(data, "pause", str("{\"name\":\"pause\",\"args\":[", applied, ",", acknowledged, "]}"), state);
    return acknowledged;
}

fn observe_grant(data: u8[>..]&, spec: Scenario, state: Observed&) -> bool {
    let applied = spec.failure != Failure.GrantNotSent && spec.failure != Failure.PreviousExited;
    if applied {
        state.candidate = silly::stream_admission_command(state.candidate, 'G');
    }
    let acknowledged = applied && spec.failure != Failure.GrantAckLost
        && state.candidate == silly::StreamAdmission.Accepting;
    state.stage = if acknowledged {
        3
    } else {
        4
    };
    row(data, "grant", str("{\"name\":\"grant\",\"args\":[", applied, ",", acknowledged, "]}"), state);
    return acknowledged;
}

fn request_cases(data: u8[>..]&, state: Observed&) {
    let phases = [silly::ConnectionPhase.Reading, silly::ConnectionPhase.Writing,
        silly::ConnectionPhase.Closing, silly::ConnectionPhase.ReadingBody, silly::ConnectionPhase.Executing,
        silly::ConnectionPhase.Handshake, silly::ConnectionPhase.Continue];
    for index in phases.len {
        for mask in 8 {
            let producer = (mask & 1) != 0;
            let prefix = (mask & 2) != 0;
            let expired = (mask & 4) != 0;
            let now: i64 = if expired {
                200
            } else {
                199
            };
            state.finish_request = !silly::managed_drain_expired(now, 200)
                && silly::managed_h1_finishes(phases[index], producer, prefix);
            row(data, "request", str("{\"name\":\"request\",\"args\":[", index, ",", producer,
                ",", prefix, ",", expired, "]}"), state);
        }
    }
}
