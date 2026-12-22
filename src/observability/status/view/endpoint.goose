namespace silly;

import src.handlers.context;
import src.handlers.endpoint;
import src.observability.status.counters;
import src.observability.status.snapshot;
import src.observability.status.view.dashboard;
import src.observability.status.view.selection;
import src.response.response;

fn serve_status<A, S>(ctx: Context<A, S> & ) -> ResponseError {
    let source = ctx.status_source;
    if ctx.status_view == StatusView.None || ctx.status_view == StatusView.Prometheus || !source {
        return ResponseError.InvalidState;
    }
    let modules, error = status_selected_modules(ctx.request.target, ctx.status_modules);
    if error != 0 {
        return respond_text(ctx, error, "Invalid status query");
    }
    let limit = min(STATUS_BYTES_MAX, ctx.response.limits.output_bytes_max);
    let begun = begin_response(ctx.response, 200);
    if begun != ResponseError.None {
        return begun;
    }
    let media = if ctx.status_view == StatusView.Json {
        "application/json"
    } else {
        "text/html; charset=utf-8"
    };
    let content = add_header(ctx.response, "Content-Type", media);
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
    var json: u8[>..] = [];
    if !status_json(source, modules, json, STATUS_BYTES_MAX) {
        return fail_response(ctx.response, ResponseError.OutputLimit);
    }
    if ctx.status_view == StatusView.Json {
        if json.len > limit {
            return fail_response(ctx.response, ResponseError.OutputLimit);
        }
        ctx.response.output.append(json);
    } else if !status_dashboard(ctx.response.output, limit, json, ctx.status_path, modules) {
        return fail_response(ctx.response, ResponseError.OutputLimit);
    }
    return prepare_response(ctx.response);
}
