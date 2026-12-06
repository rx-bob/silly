import src.streaming.core.stream_context;

fn stream<A, S>(ctx: silly::Context<A, S> & , status: i32, state: S,
    options: silly::StreamOptions = silly::StreamOptions {
    }) -> silly::ResponseError {
    return silly::stream(ctx, status, state, options);
}

fn stream_input<A, S>(ctx: silly::Context<A, S> & , status: i32, state: S,
    options: silly::StreamOptions = silly::StreamOptions {
    }) -> silly::ResponseError {
    return silly::stream_input(ctx, status, state, options);
}
