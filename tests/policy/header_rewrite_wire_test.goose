namespace header_rewrite_wire_test;

import quill from "../../vendors/quill";
import silly from "../..";
import test_helpers from "../support/shared";

import std;

import test_helpers.web.body_socket_fixture;

type Context = silly::Context<silly::NoState, silly::NoStream>;
enum Route {
    Reply,
    Early,
    Plain,
}
struct Stopped {
    ok: bool,
}

fn define(router: silly::Router<Route>&) {
    router.scope("/filtered") {
        filtered =>
        filtered.rewrite_header(silly::HeaderRewrite.Set, "X-Published", "filtered");
        filtered.rewrite_header(silly::HeaderRewrite.Set, "X-Early", "routed", silly::HeaderRewritePhase.Early);
        filtered.get("/reply", Route.Reply);
        filtered.get("/early", Route.Early);
    };
    router.get("/plain", Route.Plain);
}

fn handle(ctx: Context&, route: Route) {
    if route == Route.Early {
        const early_fields: silly::HeaderView[1] = [silly::HeaderView {
                name: "Link",
                value: "</early.css>; rel=preload",
            }];
        assert(ctx.informational(103, early_fields) == silly::InformationalResult.Accepted);
    }
    assert(silly::begin_response(ctx.response, 200) == silly::ResponseError.None);
    assert(silly::add_header(ctx.response, "X-Published", "application") == silly::ResponseError.None);
    assert(silly::add_header(ctx.response, "X-Published", "duplicate") == silly::ResponseError.None);
    assert(silly::add_header(ctx.response, "Set-Cookie", "a=1") == silly::ResponseError.None);
    assert(silly::add_header(ctx.response, "Set-Cookie", "b=2") == silly::ResponseError.None);
    assert(silly::append_body(ctx.response, "ok") == silly::ResponseError.None);
    assert(silly::prepare_response(ctx.response) == silly::ResponseError.None);
}

thread_fn serve(listener: i32, wake: i32) {
    var entries: silly::RouteEntry<Route>[>..] = [];
    var segments: silly::RouteSegment[>..] = [];
    var bytes: u8[>..] = [];
    var router = silly::Router<Route> {
        entries: entries,
        segments: segments,
        bytes: bytes,
        ..
    };
    header_rewrite_wire_test::define(router);
    let plan = silly::prepare(router);
    assert(plan.issue.error == silly::RouteError.None);
    let result = silly::run_prepared_server(silly::ServerOptions {
            send_informational: silly::SendInformational.All,
            ..
        }, silly_transport::Descriptor {
            fd: listener
        }, silly_transport::Descriptor {
            fd: wake
        }, plan,
        header_rewrite_wire_test::handle);
    assert(qput(Stopped {
            ok: result.ok
        }));
}

fn request(port: i32, path: u8[:] = "/filtered/reply") -> u8[>..] {
    var socket = body_socket::connect(port);
    body_socket::send_bytes(socket,
        str("GET ", path, " HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n"));
    let response = body_socket::receive_closed(socket);
    silly_transport::close(socket);
    return response;
}

fn h1_publication() {
    qlimit<Stopped>(1);
    var listener = silly_transport::listen("127.0.0.1", 0, 8);
    assert(listener.status == silly_transport::IoStatus.Ready);
    let port = silly_transport::local_port(listener.descriptor);
    assert(port.status == silly_transport::IoStatus.Ready);
    var wake = silly_transport::wake_pair();
    assert(wake.status == silly_transport::IoStatus.Ready);
    let worker = thread_spawn(header_rewrite_wire_test::serve, listener.descriptor.fd, wake.reader.fd);
    listener.descriptor.fd = -1;
    wake.reader.fd = -1;
    let response = header_rewrite_wire_test::request(port.count as i32);
    assert(starts_with(response, "HTTP/1.1 200 "));
    assert(find(response, "x-published: filtered\r\n") >= 0);
    assert(find(response, "x-published: application\r\n") < 0);
    assert(find(response, "x-published: duplicate\r\n") < 0);
    assert(find(response, "Set-Cookie: a=1\r\n") >= 0);
    assert(find(response, "Set-Cookie: b=2\r\n") >= 0);
    let interim = header_rewrite_wire_test::request(port.count as i32, "/filtered/early");
    assert(starts_with(interim, "HTTP/1.1 103 Early Hints\r\n"));
    assert(find(interim, "x-early: routed\r\n") >= 0);
    assert(find(interim, "Link: </early.css>; rel=preload\r\n") >= 0);
    assert(find(interim, "HTTP/1.1 200 ") > 0);
    let plain = header_rewrite_wire_test::request(port.count as i32, "/plain");
    assert(starts_with(plain, "HTTP/1.1 200 "));
    assert(find(plain, "x-published:") < 0);
    assert(silly_transport::notify(wake.writer).status == silly_transport::IoStatus.Ready);
    let stopped, present = qget<Stopped>(10000);
    assert(present);
    assert(stopped.ok);
    assert(thread_wait(worker));
    silly_transport::close(wake.writer);
}

fn decoded_header(fields: hpack::HpackFields&, name: u8[:]) -> u8[:] {
    for field in fields.fields {
        let current_name = fields.bytes[field.name_offset..field.name_offset + field.name_length];
        if current_name == name {
            return fields.bytes[field.value_offset..field.value_offset + field.value_length];
        }
    }
    return "";
}

fn h2_publication() {
    var fields: silly::HeaderField[>..] = [];
    var bytes: u8[>..] = [];
    var output: u8[>..] = [];
    var response = silly::Response {
        limits: silly::Limits {
        },
        header_fields: fields,
        header_bytes: bytes,
        output: output,
    };
    assert(silly::begin_response(response, 200) == silly::ResponseError.None);
    assert(silly::add_header(response, "X-Published", "application") == silly::ResponseError.None);
    assert(silly::add_header(response, "X-Published", "duplicate") == silly::ResponseError.None);
    assert(silly::add_header(response, "Set-Cookie", "a=1") == silly::ResponseError.None);
    assert(silly::add_header(response, "Set-Cookie", "b=2") == silly::ResponseError.None);
    assert(silly::append_body(response, "ok") == silly::ResponseError.None);
    assert(silly::prepare_response(response) == silly::ResponseError.None);
    var command: silly::HeaderRewriteCommand[1] = [silly::HeaderRewriteCommand {
            operation: silly::HeaderRewrite.Set,
            name_start: 0,
            name_bytes: 11,
            value_start: 11,
            value_bytes: 8,
        }];
    const rewrite_bytes: u8[:] = "X-Publishedfiltered";
    var program = silly::HeaderRewriteProgram {
        commands: command,
        bytes: rewrite_bytes,
    };
    assert(silly::apply_header_rewrite(response, program) == silly::ResponseError.None);
    var encoded: u8[..silly::H2_HEADER_BLOCK_MAX] = [];
    let plan = silly::h2_encode_response(response, silly::ResponseWireOptions {
        }, 16384, encoded);
    assert(plan.error == silly::ResponseError.None);
    var decoder = hpack::HpackDecoder {
    };
    var decoded = hpack::HpackFields {
    };
    assert(hpack::decode(decoder, encoded, decoded) == hpack::HpackResult.Ok);
    assert(header_rewrite_wire_test::decoded_header(decoded, "x-published") == "filtered");
    assert(header_rewrite_wire_test::decoded_header(decoded, "set-cookie") == "a=1");
    var matches = 0;
    for field in decoded.fields {
        if decoded.bytes[field.name_offset..field.name_offset + field.name_length] == "x-published" {
            matches += 1;
        }
    }
    assert(matches == 1);
}

fn early_publication(http2: bool) {
    var storage: u8[512] = [0; 512];
    var state = silly::InformationalOutput {
        cap: storage.len,
        count_max: 32,
        bytes_max: 512,
        line_max: 256,
        minor: 1,
        http2: http2,
        eligible: true,
        peer_limit: 4096,
        ..
    };
    var commands: silly::HeaderRewriteCommand[1] = [silly::HeaderRewriteCommand {
            operation: silly::HeaderRewrite.Set,
            name_start: 0,
            name_bytes: 7,
            value_start: 7,
            value_bytes: 6,
        }];
    const rewrite_bytes: u8[:] = "X-Earlyrouted";
    var offer = silly::InformationalOffer {
        state: state,
        bytes: storage,
        rewrite_early: silly::HeaderRewriteProgram {
            commands: commands,
            bytes: rewrite_bytes,
        },
    };
    const request_fields: silly::HeaderView[1] = [silly::HeaderView {
            name: "Link",
            value: "</asset.css>; rel=preload",
        }];
    let result = silly::publish_informational(offer, 103, request_fields, 32);
    assert(result == silly::InformationalResult.Accepted);
    if http2 {
        var decoder = hpack::HpackDecoder {
        };
        var decoded = hpack::HpackFields {
        };
        assert(hpack::decode(decoder, storage[..state.used], decoded) == hpack::HpackResult.Ok);
        assert(header_rewrite_wire_test::decoded_header(decoded, "x-early") == "routed");
        assert(header_rewrite_wire_test::decoded_header(decoded, "link") == "</asset.css>; rel=preload");
    } else {
        assert(find(storage[..state.used], "X-Early: routed\r\n") >= 0);
        assert(find(storage[..state.used], "Link: </asset.css>; rel=preload\r\n") >= 0);
    }
}

fn h2_disabled_publication() {
    for _ in 64 {
        var fields: silly::HeaderField[>..] = [];
        var bytes: u8[>..] = [];
        var output: u8[>..] = [];
        var response = silly::Response {
            limits: silly::Limits {
            },
            header_fields: fields,
            header_bytes: bytes,
            output: output,
        };
        assert(silly::begin_response(response, 200) == silly::ResponseError.None);
        assert(silly::add_header(response, "X-Plain", "unfiltered") == silly::ResponseError.None);
        assert(silly::prepare_response(response) == silly::ResponseError.None);
        assert(silly::apply_header_rewrite(response, silly::HeaderRewriteProgram {
            }) == silly::ResponseError.None);
        var encoded: u8[..silly::H2_HEADER_BLOCK_MAX] = [];
        let plan = silly::h2_encode_response(response, silly::ResponseWireOptions {
            }, 16384, encoded);
        assert(plan.error == silly::ResponseError.None);
        var decoder = hpack::HpackDecoder {
        };
        var decoded = hpack::HpackFields {
        };
        assert(hpack::decode(decoder, encoded, decoded) == hpack::HpackResult.Ok);
        assert(header_rewrite_wire_test::decoded_header(decoded, "x-plain") == "unfiltered");
    }
}

fn empty_after_unset() {
    var storage: u8[512] = [0; 512];
    var state = silly::InformationalOutput {
        cap: storage.len,
        minor: 1,
        eligible: true,
        ..
    };
    var commands: silly::HeaderRewriteCommand[1] = [silly::HeaderRewriteCommand {
            operation: silly::HeaderRewrite.Unset,
            name_start: 0,
            name_bytes: 4,
            value_start: 4,
            value_bytes: 0,
        }];
    const rewrite_bytes: u8[:] = "Link";
    var offer = silly::InformationalOffer {
        state: state,
        bytes: storage,
        rewrite_early: silly::HeaderRewriteProgram {
            commands: commands,
            bytes: rewrite_bytes,
        },
    };
    const fields: silly::HeaderView[1] = [silly::HeaderView {
            name: "Link",
            value: "</removed.css>; rel=preload",
        }];
    assert(silly::publish_informational(offer, 103, fields, 32) == silly::InformationalResult.Suppressed);
    assert(state.blocks == 0);
    assert(state.used == 0);
}

fn early_add_empty(http2: bool) {
    var storage: u8[512] = [0; 512];
    var state = silly::InformationalOutput {
        cap: storage.len,
        minor: 1,
        http2: http2,
        eligible: true,
        peer_limit: 4096,
        ..
    };
    var commands: silly::HeaderRewriteCommand[1] = [silly::HeaderRewriteCommand {
            operation: silly::HeaderRewrite.Add,
            name_start: 0,
            name_bytes: 7,
            value_start: 7,
            value_bytes: 5,
        }];
    const rewrite_bytes: u8[:] = "X-Earlyempty";
    var offer = silly::InformationalOffer {
        state: state,
        bytes: storage,
        rewrite_early: silly::HeaderRewriteProgram {
            commands: commands,
            bytes: rewrite_bytes,
        },
    };
    const fields: silly::HeaderView[0] = [];
    assert(silly::publish_informational(offer, 103, fields, 32) == silly::InformationalResult.Accepted);
    if http2 {
        var decoder = hpack::HpackDecoder {
        };
        var decoded = hpack::HpackFields {
        };
        assert(hpack::decode(decoder, storage[..state.used], decoded) == hpack::HpackResult.Ok);
        assert(header_rewrite_wire_test::decoded_header(decoded, "x-early") == "empty");
    } else {
        assert(find(storage[..state.used], "X-Early: empty\r\n") >= 0);
    }
}

fn::main() {
    header_rewrite_wire_test::h1_publication();
    header_rewrite_wire_test::h2_publication();
    header_rewrite_wire_test::early_publication(false);
    header_rewrite_wire_test::early_publication(true);
    header_rewrite_wire_test::h2_disabled_publication();
    header_rewrite_wire_test::empty_after_unset();
    header_rewrite_wire_test::early_add_empty(false);
    header_rewrite_wire_test::early_add_empty(true);
    print("response header rewrite H1 and decoded H2 wire checks passed");
}
