namespace shutdown_report_test;

import quill from "../../../vendors/quill";
import silly from "../../..";

import std;

thread_fn early_owner(start: silly::WorkerStart, seed: i64) {
    var wake = silly_transport::Descriptor {
        fd: start.wake
    };
    silly_transport::close(wake);
    silly::publish_worker_report(start.report_wake, silly::WorkerReport {
            owner: start.owner,
            ok: true,
            ..
        });
}

thread_fn early_ready_owner(start: silly::WorkerStart, seed: i64) {
    var wake = silly_transport::Descriptor {
        fd: start.wake
    };
    silly_transport::close(wake);
    silly::publish_worker_report(start.report_wake, silly::WorkerReport {
            owner: start.owner,
            ready: true,
            ok: true,
            ..
        });
    silly::publish_worker_report(start.report_wake, silly::WorkerReport {
            owner: start.owner,
            ok: true,
            ..
        });
}

fn run(ready: bool) {
    var listener = silly_transport::listen("127.0.0.1", 0, 4);
    assert(listener.status == silly_transport::IoStatus.Ready);
    var wake = silly_transport::wake_pair();
    assert(wake.status == silly_transport::IoStatus.Ready);
    let result = if ready {
        silly::run_runtime(silly::RuntimeOptions {
            }, listener.descriptor, wake.reader, 0, early_ready_owner)
    } else {
        silly::run_runtime(silly::RuntimeOptions {
            }, listener.descriptor, wake.reader, 0, early_owner)
    };
    listener.descriptor.fd = -1;
    wake.reader.fd = -1;
    assert(!result.ok);
    let expected_error = if ready {
        silly::ServerError.WorkerExited
    } else {
        silly::ServerError.WorkerExited
    };
    let expected_stage = if ready {
        silly::ServerStage.Service
    } else {
        silly::ServerStage.Startup
    };
    assert(result.error == expected_error);
    assert(result.stage == expected_stage);
    assert(result.drain == silly::DrainStatus.Complete);
    assert(result.unrecovered_owners == 0);
    assert(!result.pending.active);
    assert(!silly::runtime_control_poisoned());
    silly_transport::close(wake.writer);
}

fn::main() {
    for attempt in 32 {
        shutdown_report_test::run(false);
        shutdown_report_test::run(true);
    }
    print("reported early owner exits remain recoverable across repeated monitor races");
}
