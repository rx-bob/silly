namespace informational_test;

import quill from "../../vendors/quill";
import silly from "../..";
import std;

fn ordinary(driver: silly::NoState&, ctx: silly::BufferedContext&) {
    ctx.respond_text(200, "ordinary");
}

fn idle_request() {
    var connection = silly::Connection {};
    var driver = silly::NoState {};
    var input: u8[0] = [];
    var head: u8[256] = [0; 256];
    var body: u8[256] = [0; 256];
    var bytes: u8[256] = [0; 256];
    var hooks = silly::HookState {};
    let options = silly::ServerOptions {
        send_informational: silly::SendInformational.All,
        response_head_bytes_max: 256,
        ..
    };
    let request = silly::Request { method: "GET", target: "/", .. };
    let result = silly::application_reply(connection, silly::ConnectionBuffers {
        input: input, head: head, body: body, request: input, staging: input, hooks: hooks,
        informational: bytes,
    }, options, request, silly::ResponseWireOptions {}, driver, ordinary, silly::no_server_observer);
    assert(result.error == silly::ResponseError.None);
    assert(!connection.informational.checked && connection.informational.blocks == 0);
    assert(connection.informational.used == 0 && connection.informational.sent == 0);
    assert(connection.head_bytes > 0 && connection.body_bytes == 8);
    for byte in bytes { assert(byte == 0); }
}

fn registration() {
    var entries: silly::RouteEntry<i32>[>..] = [];
    var segments: silly::RouteSegment[>..] = [];
    var bytes: u8[>..] = [];
    var router = silly::Router<i32> { entries: entries, segments: segments, bytes: bytes };
    router.get("/page", 1);
    var name: u8[4] = ['L', 'i', 'n', 'k'];
    var value: u8[3] = ['a', 'b', 'c'];
    var fields: silly::HeaderView[1] = [silly::HeaderView { name: name, value: value }];
    router.configure_early_hints(fields);
    name[0] = 'X';
    value[0] = 'z';
    let plan = silly::prepare(router);
    assert(plan.issue.error == silly::RouteError.None);
    assert(plan.entries[0].early_count == 1);
    let field = plan.early_fields[0];
    assert(plan.bytes[field.name_start..field.name_start + field.name_bytes] == "Link");
    assert(plan.bytes[field.value_start..field.value_start + field.value_bytes] == "abc");
}

fn bounded_offer() {
    var bytes: u8[512] = [0; 512];
    var state = silly::InformationalOutput {
        cap: bytes.len,
        minor: 1,
        eligible: true,
        ..
    };
    var offer = silly::InformationalOffer { state: state, bytes: bytes };
    const empty_fields: silly::HeaderView[0] = [];
    assert(silly::publish_informational(offer, 103, empty_fields, 128) == silly::InformationalResult.Suppressed);
    assert(silly::publish_informational(offer, 100, empty_fields, 128) == silly::InformationalResult.Invalid);
    const forbidden: silly::HeaderView[1] = [silly::HeaderView { name: "Content-Length", value: "0" }];
    assert(silly::publish_informational(offer, 103, forbidden, 128) == silly::InformationalResult.Invalid);
    assert(state.blocks == 0 && state.used == 0);
    for index in silly::INFORMATIONAL_BLOCKS_MAX {
        assert(silly::publish_informational(offer, 102, empty_fields, 128) == silly::InformationalResult.Accepted);
    }
    let before = state.used;
    assert(silly::publish_informational(offer, 102, empty_fields, 128) == silly::InformationalResult.Limit);
    assert(state.used == before && state.blocks == silly::INFORMATIONAL_BLOCKS_MAX);
    let exact = state.ends[0];
    state = silly::InformationalOutput { cap: exact, minor: 1, eligible: true };
    assert(silly::publish_informational(offer, 102, empty_fields, 128) == silly::InformationalResult.Accepted);
    assert(state.used == exact);
    state = silly::InformationalOutput { cap: exact - 1, minor: 1, eligible: true };
    assert(silly::publish_informational(offer, 102, empty_fields, 128) == silly::InformationalResult.Limit);
    assert(state.used == 0 && state.blocks == 0);
}

fn::main() {
    informational_test::idle_request();
    informational_test::registration();
    informational_test::bounded_offer();
    print("informational production idle and admission checks passed");
}
