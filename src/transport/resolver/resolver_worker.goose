namespace silly;

import std;

import src.transport.listen_endpoints;
import src.transport.resolver.resolver_host;
import src.transport.resolver.resolver_types;
import src.transport.transport;

fn resolve_native_host(host: const u8[:], port: i32) -> ResolveOutput {
    var out = ResolveOutput {
    };
    if !validate_resolver_host(host) {
        out.status = ResolverStatus.InvalidHost;
        return out;
    }
    if port < 1 || port > 65535 {
        out.status = ResolverStatus.InvalidPort;
        return out;
    }
    var errors: i32[2] = [0; 2];
    let head = silly_transport::silly_native_resolve(host, port, errors);
    if errors[0] != 0 {
        out.status = ResolverStatus.ResolutionFailed;
        out.resolver_error = errors[0];
        out.system_error = errors[1];
        return out;
    }
    var row = head;
    while row != 0 {
        var fields: i32[3] = [0; 3];
        var ep = silly_transport::Endpoint {
        };
        row = silly_transport::silly_native_resolve_next(row, fields, ep.address);
        ep.family = fields[0];
        ep.port = fields[1];
        ep.scope = fields[2];
        if ep.family != 0 {
            append_unique_endpoint(out.endpoints, ep, out.truncated);
        }
    }
    silly_transport::silly_native_resolve_free(head);
    if out.endpoints.len == 0 {
        out.status = ResolverStatus.EmptyResult;
    }
    return out;
}

fn resolver_worker_loop<Tag, Resolve>(start: ResolverWorkerStart) {
    while true {
        let task = qget<ResolverTask<Tag>>();
        if task.stop {
            return;
        }
        if task.epoch != start.epoch {
            continue;
        }
        var comp = ResolverCompletion<Tag> {
            epoch: task.epoch,
            slot_id: task.slot_id,
            generation: task.generation,
            ..
        };
        let now = silly_transport::monotonic_ms();
        if now.status == silly_transport::IoStatus.Ready && now.count >= task.deadline_ms {
            comp.status = ResolverStatus.Timeout;
        } else {
            let res = Resolve(task.host[..], task.port);
            comp.status = res.status;
            comp.resolver_error = res.resolver_error;
            comp.system_error = res.system_error;
            comp.endpoints = res.endpoints;
            comp.truncated = res.truncated;
        }
        assert(qput(comp));
        if start.wake_writer_fd >= 0 {
            let _ = silly_transport::notify(silly_transport::Descriptor {
                fd: start.wake_writer_fd,
            });
        }
    }
}

thread_fn default_resolver_worker(start: ResolverWorkerStart) {
    resolver_worker_loop<DefaultResolverTag>(start, resolve_native_host);
}
