import.endpoint;

fn serve_status<A, S>(ctx: silly::Context<A, S> & ) -> silly::ResponseError {
    return silly::serve_status(ctx);
}
