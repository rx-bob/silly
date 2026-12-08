import.informational;
import.response;
import.responses;
import.responses_types;

fn early_hints<A, S>(ctx: silly::Context<A, S> & , fields: silly::HeaderView[:]) -> silly::InformationalResult {
    return silly::early_hints(ctx, fields);
}

fn informational<A, S>(ctx: silly::Context<A, S> & , status: i32,
    fields: silly::HeaderView[:]) -> silly::InformationalResult {
    return silly::informational(ctx, status, fields);
}

fn text<A, S>(ctx: silly::Context<A, S> & , status: i32, payload: u8[:]) {
    silly::text(ctx, status, payload);
}

fn empty<A, S>(ctx: silly::Context<A, S> & , status: i32) {
    silly::empty(ctx, status);
}

fn bytes<A, S>(ctx: silly::Context<A, S> & , status: i32, payload: u8[:],
    options: silly::BodyOptions = silly::BodyOptions {
    }) {
    silly::bytes(ctx, status, payload, options);
}

fn attachment<A, S>(ctx: silly::Context<A, S> & , status: i32, payload: u8[:], attachment: silly::Attachment) {
    silly::attachment(ctx, status, payload, attachment);
}

fn redirect<A, S>(ctx: silly::Context<A, S> & , status: i32, location: u8[:]) {
    silly::redirect(ctx, status, location);
}

fn respond_bytes<A, S>(ctx: silly::Context<A, S> & , status: i32, payload: u8[:],
    options: silly::BodyOptions = silly::BodyOptions {
    }) -> silly::ResponseError {
    return silly::respond_bytes(ctx, status, payload, options);
}

fn respond_attachment<A, S>(ctx: silly::Context<A, S> & , status: i32, payload: u8[:],
    attachment: silly::Attachment) -> silly::ResponseError {
    return silly::respond_attachment(ctx, status, payload, attachment);
}

fn respond_redirect<A, S>(ctx: silly::Context<A, S> & , status: i32, location: u8[:]) -> silly::ResponseError {
    return silly::respond_redirect(ctx, status, location);
}

fn trailer<A, S>(ctx: silly::Context<A, S> & , name: u8[:], value: u8[:]) {
    silly::trailer(ctx, name, value);
}

fn declare_trailer<A, S>(ctx: silly::Context<A, S> & , name: u8[:]) {
    silly::declare_trailer(ctx, name);
}

fn informational(out: silly::ChunkWriter&, status: i32, fields: silly::HeaderView[:]) -> silly::InformationalResult {
    return silly::informational(out, status, fields);
}

fn early_hints(out: silly::ChunkWriter&, fields: silly::HeaderView[:]) -> silly::InformationalResult {
    return silly::early_hints(out, fields);
}
