namespace silly;

import json;

fn body<A, S>(ctx: Context<A, S> & ) -> const u8[:] {
    match body_view(ctx.request) {
        Available available => {
            return available.bytes;
        },
        Failed _ => {
            reject_empty(ctx, 400);
            return "";
        },
    }
}

fn json_reader<A, S>(ctx: Context<A, S> & ) -> json::Reader {
    return json::reader(body(ctx));
}
