import src.request.forms.request;

fn param<A, S>(ctx: silly::Context<A, S> & , name: u8[:]) -> silly::FieldValue {
    return silly::param(ctx, name);
}
