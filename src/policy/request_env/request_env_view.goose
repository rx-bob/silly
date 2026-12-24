namespace silly;

import .request_env_types;
import src.handlers.context;
import src.handlers.state;
import src.policy.header_rewrite.header_rewrite;
import src.policy.header_rewrite.header_rewrite_types;
import src.request.forms.request;
import src.routing.server.route_driver;
import src.routing.types.route_types;
import src.runtime.lifecycle.lifecycle_driver;
import src.streaming.core.stream_driver;

fn request_env_view(plan: HeaderRewritePlanView, leaf: i64) -> RequestEnvView {
    if leaf < 0 || leaf >= plan.selections.len {
        return RequestEnvView {
        };
    }
    let span = plan.selections[leaf].env;
    if span.count == 0 {
        return RequestEnvView {
        };
    }
    return RequestEnvView {
        commands: plan.commands[span.start..span.start + span.count],
        bytes: plan.bytes,
    };
}

fn request_env_view<R>(plan: RoutePlan<R>, leaf: i64) -> RequestEnvView {
    return request_env_view(header_rewrite_view(plan), leaf);
}

fn request_env_view(driver: NoState&, leaf: i64) -> RequestEnvView {
    return RequestEnvView {
    };
}

fn request_env_view<R, A>(driver: RouteDriver<R, A> & , leaf: i64) -> RequestEnvView {
    return request_env_view(driver.plan, leaf);
}

fn request_env_view<R, A>(driver: LifecycleDriver<R, A> & , leaf: i64) -> RequestEnvView {
    return request_env_view(driver.plan, leaf);
}

fn request_env_view<R, A, S>(driver: StreamDriver<R, A, S> & , leaf: i64) -> RequestEnvView {
    return request_env_view(driver.lifecycle.plan, leaf);
}

fn request_env<A, S>(ctx: Context<A, S> & ) -> RequestEnvView {
    let offer = ctx.informational_output;
    guard offer else {
        return RequestEnvView {
        };
    }
    return offer.request_env;
}

fn env<A, S>(ctx: Context<A, S> & , name: const u8[:]) -> FieldValue {
    return request_env_get(request_env(ctx), name);
}
