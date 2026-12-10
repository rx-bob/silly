namespace listener_subject;

import silly from "../../../..";

import std;

struct Case {
    rows: i64[..16] = [],
    fail: i64 = 0,
    check: bool = false,
    cleanup_error: bool = false,
    name: const u8[:] = "",
}

fn endpoint(key: i64) -> silly_transport::Endpoint {
    var e = silly_transport::Endpoint {
        family: 6,
        port: 8080,
        ..
    };
    e.address[15] = 1;
    if key == 1 {
        e.family = 4;
        e.address[0] = 127;
    } else if key == 3 {
        e.scope = 1;
    } else if key == 4 {
        e.port = 8081;
    } else if key == 5 {
        e.address[15] = 2;
    }
    return e;
}

fn key_of(e: silly_transport::Endpoint) -> i64 {
    for k in 5 {
        let expected = endpoint(k + 1);
        if expected.family == e.family && expected.port == e.port && expected.scope == e.scope
            && expected.address == e.address {
            return k + 1;
        }
    }
    assert(false);
    return 0;
}

struct Counts {
    ready: bool = false,
    failed: bool = false,
    pending: i64 = 0,
    published: i64 = 0,
    released: i64 = 0,
}

fn row(data: u8[>..]&, label: const u8[:], action: const u8[:], plan: silly_transport::EndpointPlan&,
    counts: Counts) {
    var keys: i64[4] = [0; 4];
    for index in plan.endpoints.len {
        keys[index] = key_of(plan.endpoints[index]);
    }
    format(data, label, "\t", action, "\t{\"status\":\"accepted\",\"state\":{\"count\":", plan.endpoints.len,
        ",\"first\":", keys[0], ",\"second\":", keys[1], ",\"third\":", keys[2], ",\"fourth\":", keys[3],
        ",\"failed\":", counts.failed, ",\"ready\":", counts.ready, ",\"pending\":", counts.pending,
        ",\"published\":", counts.published, ",\"released\":", counts.released, "}}\n");
}

fn trace(data: u8[>..]&, spec: Case) {
    var plan = silly_transport::EndpointPlan {
    };
    row(data, "init", "[]", plan, Counts {
        });
    for key in spec.rows {
        let ok = silly_transport::observe_endpoint(plan, endpoint(key));
        row(data, "observe", str("{\"name\":\"observe\",\"args\":[", key, "]}"), plan,
            Counts {
                failed: plan.error != silly_transport::ActivationError.None,
                ..
            });
        if !ok {
            break;
        }
    }
    silly_transport::finish_endpoint_plan(plan);
    let ready = plan.ready;
    row(data, "finish", "{\"name\":\"finish\",\"args\":[]}", plan, Counts {
            ready: ready,
            failed: !ready,
            ..
        });
    trace_acquisition(data, spec, plan);
}

fn trace_acquisition(data: u8[>..]&, spec: Case, plan: silly_transport::EndpointPlan&) {
    var owned: i32[..4] = [];
    var closed: i32[..4] = [];
    var attempts = 0;
    fn acquire(e: silly_transport::Endpoint, stage: i32[:]) -> silly_transport::OpenResult {
        assert(key_of(e) == key_of(plan.endpoints[attempts]));
        attempts += 1;
        if attempts == spec.fail {
            stage[0] = 2;
            return silly_transport::OpenResult {
                status: silly_transport::IoStatus.SystemError,
                error: 98,
                ..
            };
        }
        let fd = (100 + attempts) as i32;
        owned.push(fd);
        return silly_transport::OpenResult {
            status: silly_transport::IoStatus.Ready,
            descriptor: silly_transport::Descriptor {
                fd: fd
            },
            ..
        };
    }

    fn closer(fd: silly_transport::Descriptor&) -> silly_transport::IoResult {
        assert(owned.contains(fd.fd));
        assert(!closed.contains(fd.fd));
        closed.push(fd.fd);
        fd.fd = -1;
        return close_outcome(spec.cleanup_error);
    }

    fn observe(result: silly_transport::Activation&, finished: bool, success: bool) {
        assert(result.released == closed.len);
        assert(result.acquired == owned.len);
        for descriptor in result.listeners {
            assert(owned.contains(descriptor.fd));
            assert(!closed.contains(descriptor.fd));
        }
        if finished {
            row(data, spec.name, str("{\"name\":\"handoff\",\"args\":[", spec.check, "]}"),
                plan, Counts {
                    ready: true,
                    published: result.listeners.len,
                    released: closed.len,
                    ..
                });
        } else {
            row(data, "acquire", str("{\"name\":\"acquire\",\"args\":[", success, "]}"),
                plan, Counts {
                    ready: true,
                    failed: !success,
                    pending: result.listeners.len,
                    released: closed.len,
                    ..
                });
        }
    }
    let result = silly_transport::activate_endpoints_observed(plan, spec.check, acquire, closer, observe);
    assert(owned.len == result.listeners.len + closed.len);
    verify_outcome(plan, result, spec, attempts);
}

fn close_outcome(failed: bool) -> silly_transport::IoResult {
    return silly_transport::IoResult {
        status: if failed {
            silly_transport::IoStatus.SystemError
        } else {
            silly_transport::IoStatus.Ready
        },
        error: 5,
        ..
    };
}

fn verify_outcome(plan: silly_transport::EndpointPlan&, result: silly_transport::Activation,
    spec: Case, attempts: i64) {
    if plan.error != silly_transport::ActivationError.None {
        assert(attempts == 0);
    } else if spec.fail > 0 {
        assert(result.error == silly_transport::ActivationError.Bind);
        assert(result.system_error == 98);
    } else {
        assert(result.error == silly_transport::ActivationError.None);
    }
}
