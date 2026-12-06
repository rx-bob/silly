import.html;

fn html<A, S, F>(ctx: silly::Context<A, S> & , status: i32) {
    silly::html(ctx, status, F);
}
