namespace standalone;

import silly from "../../..";

import access_log.prepare;
import site;

struct WorkerAccessLog {
    registry: i64 = 0,
    sink_ids: i64[256] = [0; 256],
}

fn open_worker_access_log(plan: silly::RoutePlan<Route>) -> WorkerAccessLog {
    var ctx = WorkerAccessLog {
    };
    ctx.registry = open_shared_access_log_registry(plan.access_log, ctx.sink_ids);
    return ctx;
}

fn close_worker_access_log(ctx: WorkerAccessLog&) {
    if ctx.registry > 0 {
        close_shared_access_log_registry(ctx.registry);
        ctx.registry = 0;
    }
}

fn apply_worker_access_log_options(options: silly::ServerOptions&, ctx: WorkerAccessLog&) {
    if ctx.registry != 0 {
        options.access_log_registry = ctx.registry;
        options.owned_access_log_registry = false;
    }
}
