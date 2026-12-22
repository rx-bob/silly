import .endpoint;

fn serve_prometheus<A, S>(ctx: silly::Context<A, S> & ) -> silly::ResponseError {
    return silly::serve_prometheus(ctx);
}
