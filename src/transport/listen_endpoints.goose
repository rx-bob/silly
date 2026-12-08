namespace silly_transport;

import src.transport.transport;

const ENDPOINT_MAX = 4;

struct Endpoint {
    family: i32 = 0,
    port: i32 = 0,
    scope: i32 = 0,
    address: u8[16] = [0; 16],
}

enum ActivationError {
    None,
    Resolution,
    Empty,
    Capacity,
    Probe,
    Setup,
    Bind,
    Cleanup,
}

struct EndpointPlan {
    ready: bool = false,
    endpoints: Endpoint[..ENDPOINT_MAX] = [],
    error: ActivationError = ActivationError.None,
    system_error: i32 = 0,
    resolver_error: i32 = 0,
}

struct Activation {
    listeners: Descriptor[..ENDPOINT_MAX] = [],
    error: ActivationError = ActivationError.None,
    system_error: i32 = 0,
    endpoint: Endpoint = Endpoint {
    },
    acquired: i64 = 0,
    total: i64 = 0,
    released: i64 = 0,
}

extern fn silly_native_resolve(host: const u8[:], port: i32, errors: i32[:]) -> i64;

extern fn silly_native_resolve_free(handle: i64);

extern fn silly_native_resolve_next(handle: i64, fields: i32[:], bytes: u8[:]) -> i64;

extern fn silly_native_family_probe(family: i32) -> i64;

extern fn silly_native_endpoint_open(fields: i32[:], bytes: u8[:], backlog: i32, stage: i32[:]) -> i64;

extern fn silly_native_endpoint_text(family: i32, bytes: u8[:], output: u8[:]) -> i64;

fn observe_endpoint(plan: EndpointPlan&, endpoint: Endpoint) -> bool {
    if plan.ready || plan.error != ActivationError.None {
        return false;
    }
    for existing in plan.endpoints {
        if existing.family == endpoint.family && existing.port == endpoint.port
            && existing.scope == endpoint.scope && existing.address == endpoint.address {
            return true;
        }
    }
    if plan.endpoints.len == ENDPOINT_MAX {
        plan.error = ActivationError.Capacity;
        return false;
    }
    plan.endpoints.push(endpoint);
    return true;
}

fn finish_endpoint_plan(plan: EndpointPlan&) {
    if plan.error == ActivationError.None {
        if plan.endpoints.len == 0 {
            plan.error = ActivationError.Empty;
        } else {
            plan.ready = true;
        }
    }
}

fn resolve_endpoints_with<Probe, Resolve, Next, Free>(host: const u8[:], port: i32, has_address: bool) -> EndpointPlan {
    var plan = EndpointPlan {
    };
    if !has_address {
        for family in[4 as i32, 6] {
            let result = decoded(Probe(family));
            if result.status != IoStatus.Ready {
                plan.error = ActivationError.Probe;
                plan.system_error = result.error;
                return plan;
            }
            if result.count != 0 {
                observe_endpoint(plan, Endpoint {
                        family: family,
                        port: port,
                        ..
                    });
            }
        }
    } else {
        var errors: i32[2] = [0; 2];
        let head = Resolve(host, port, errors);
        if errors[0] != 0 {
            plan.error = ActivationError.Resolution;
            plan.resolver_error = errors[0];
            plan.system_error = errors[1];
            return plan;
        }
        var row = head;
        while row != 0 {
            var fields: i32[3] = [0; 3];
            var endpoint = Endpoint {
            };
            row = Next(row, fields, endpoint.address);
            endpoint.family = fields[0];
            endpoint.port = fields[1];
            endpoint.scope = fields[2];
            if endpoint.family != 0 && !observe_endpoint(plan, endpoint) {
                break;
            }
        }
        Free(head);
    }
    finish_endpoint_plan(plan);
    return plan;
}

fn resolve_endpoints(host: const u8[:], port: i32, has_address: bool) -> EndpointPlan {
    return resolve_endpoints_with(host, port, has_address, silly_native_family_probe,
        silly_native_resolve, silly_native_resolve_next, silly_native_resolve_free);
}

fn acquire_endpoint(endpoint: Endpoint, stage: i32[:]) -> OpenResult {
    var fields: i32[3] = [endpoint.family, endpoint.port, endpoint.scope];
    return opened(silly_native_endpoint_open(fields, endpoint.address, 128, stage));
}

fn release_activation_with<Close>(activation: Activation&) {
    for index in activation.listeners.len {
        let result = Close(activation.listeners[index]);
        activation.released += 1;
        if result.status != IoStatus.Ready && activation.error == ActivationError.None {
            activation.error = ActivationError.Cleanup;
            activation.system_error = result.error;
        }
    }
    activation.listeners.clear();
}

fn release_activation(activation: Activation&) {
    release_activation_with(activation, close);
}

fn ignore_activation_step(activation: Activation&, finished: bool, success: bool) {
}

fn activate_endpoints_observed<Acquire, Close, Observe>(plan: EndpointPlan&, check_only: bool) -> Activation {
    var result = Activation {
        error: plan.error,
        system_error: plan.system_error,
        total: plan.endpoints.len,
        ..
    };
    if result.error != ActivationError.None {
        return result;
    }
    if !plan.ready || plan.endpoints.len == 0 {
        result.error = ActivationError.Empty;
        return result;
    }
    for endpoint in plan.endpoints {
        var stage: i32[1] = [0];
        let opened = Acquire(endpoint, stage);
        if opened.status != IoStatus.Ready {
            result.error = if stage[0] == 2 {
                ActivationError.Bind
            } else {
                ActivationError.Setup
            };
            result.system_error = opened.error;
            result.endpoint = endpoint;
            release_activation_with(result, Close);
            Observe(result, false, false);
            return result;
        }
        result.listeners.push(opened.descriptor);
        result.acquired += 1;
        Observe(result, false, true);
    }
    if check_only {
        release_activation_with(result, Close);
    }
    Observe(result, true, true);
    return result;
}

fn activate_endpoints_with<Acquire, Close>(plan: EndpointPlan&, check_only: bool) -> Activation {
    return activate_endpoints_observed(plan, check_only, Acquire, Close, ignore_activation_step);
}

fn activate_endpoints(plan: EndpointPlan&, check_only: bool) -> Activation {
    return activate_endpoints_with(plan, check_only, acquire_endpoint, close);
}

fn endpoint_text(endpoint: Endpoint, output: u8[:]) -> i64 {
    return silly_native_endpoint_text(endpoint.family, endpoint.address, output);
}
