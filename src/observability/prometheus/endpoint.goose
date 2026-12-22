namespace silly;

import src.handlers.context;
import src.handlers.endpoint;
import src.observability.prometheus.options;
import src.observability.prometheus.render;
import src.observability.status.counters;
import src.observability.status.options;
import src.observability.status.view.selection;
import src.response.response;

fn serve_prometheus<A, S>(ctx: Context<A, S> & ) -> ResponseError {
    let source = ctx.status_source;
    if ctx.status_view != StatusView.Prometheus || !source {
        return ResponseError.InvalidState;
    }
    let modules, error = status_selected_modules(ctx.request.target, ctx.status_modules);
    if error != 0 {
        return respond_text(ctx, error, "Invalid status query");
    }
    let limit = min(PROMETHEUS_BYTES_MAX, ctx.response.limits.output_bytes_max);
    let begun = begin_response(ctx.response, 200);
    if begun != ResponseError.None {
        return begun;
    }
    let content = add_header(ctx.response, "Content-Type", PROMETHEUS_CONTENT_TYPE);
    if content != ResponseError.None {
        return content;
    }
    let cache = add_header(ctx.response, "Cache-Control", "no-cache, no-store");
    if cache != ResponseError.None {
        return cache;
    }
    let now = status_clock();
    if now < 0 {
        return fail_response(ctx.response, ResponseError.InvalidState);
    }
    source.now = now;
    var body: u8[>..] = [];
    if !status_prometheus(source, modules, body, limit) {
        return fail_response(ctx.response, ResponseError.OutputLimit);
    }
    if body.len > limit {
        return fail_response(ctx.response, ResponseError.OutputLimit);
    }
    ctx.response.output.append(body);
    return prepare_response(ctx.response);
}
