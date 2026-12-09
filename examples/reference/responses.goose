namespace response_reference;

import quill from "../../vendors/quill";
import silly from "../..";

import std;

type Context = silly::Context<silly::NoState, silly::NoStream>;

fn page(ctx: Context&) {
    const fields: silly::HeaderView[1] = [
        silly::HeaderView {
            name: "Link",
            value: "</app.css>; rel=preload; as=style",
        },
    ];
    ctx.early_hints(fields);
    var scratch: u8[>..] = [];
    let name = silly::query(ctx, "name", scratch);
    ctx.html(200) {
        out =>
        silly::append(out, "<!doctype html><title>Hello</title><h1>Hello ");
        silly::html_text(out, if name.present {
                name.value
            } else {
                "visitor"
            });
        silly::append(out, "</h1>");
    };
}

fn input_field(ctx: Context&, value: u8[:]) {
    ctx.html(200) {
        out =>
        silly::append(out, "<input name=\"name\" value=\"");
        silly::html_attribute(out, value);
        silly::append(out, "\">");
    };
}

fn submit_form<C>(ctx: C&) {
    var scratch: u8[>..] = [];
    let form = silly::require_form(ctx, scratch);
    let name = form.get("name");
    if !name.present {
        ctx.reject_text(400, "Name is required");
    }

    ctx.redirect(303, "/thanks");
}

fn unauthorized(ctx: Context&) {
    ctx.bytes(401, "Missing token or session", silly::BodyOptions {
        });
}

fn legacy_json(ctx: Context&, status: i32, payload: u8[:]) {
    ctx.json_bytes(status, payload);
}

fn download(ctx: Context&, archive: u8[:]) {
    ctx.attachment(200, archive, silly::Attachment {
            filename: "workspace.zip",
            content_type: "application/zip",
        });
}

fn reject_missing_token<C>(ctx: C&) {
    let authorization = ctx.header_raw("Authorization");
    if !authorization.present {
        ctx.reject_text(401, "Missing Authorization header");
    }
}

enum Route {
    Page,
    Input,
    Submit,
    Unauthorized,
    LegacyJson,
    Download,
    Guarded,
    Finished,
}

fn routes(router: silly::Router<Route>&) {
    router.rewrite_header(silly::HeaderRewrite.Set, "X-Site", "public");
    router.scope("/api") {
        api =>
        api.rewrite_header(silly::HeaderRewrite.Merge, "Vary", "Origin");
        api.get("/info", Route.LegacyJson);
    };
    router.get("/", Route.Page);
    router.get("/input", Route.Input);
    router.post("/submit", Route.Submit);
    router.get("/unauthorized", Route.Unauthorized);
    router.get("/legacy", Route.LegacyJson);
    router.get("/download", Route.Download);
    router.get("/guarded", Route.Guarded);
    router.get("/finished", Route.Finished);
}

fn handle<C>(ctx: C&, route: Route) {
    match route {
        Page => page(ctx),
        Input => input_field(ctx, "safe <value>"),
        Submit => submit_form(ctx),
        Unauthorized => unauthorized(ctx),
        LegacyJson => legacy_json(ctx, 200, "{\"fixture\":true}"),
        Download => download(ctx, "PK\x00\xff"),
        Finished => {
            ctx.text(200, "ok");
            ctx.trailer("X-Job-Result", "ready");
        },
        Guarded => {
            reject_missing_token(ctx);
            ctx.text(200, "Header present; application authentication remains required");
        },
    }
}

fn::main() {
    let result = silly::serve<response_reference::Route>(silly::ServerOptions {
            port: 8082,
            ..
        }, response_reference::routes, response_reference::handle);
    if !result.ok {
        exit(1);
    }
}
