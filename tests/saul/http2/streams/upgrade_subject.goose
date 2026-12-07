namespace http2_upgrade_subject;

import silly from "../../../../";

import std;

const UPGRADE_METHOD = "GET / HTTP/1.1\r\nHost: localhost\r\nUpgrade: h2c\r\n";
const UPGRADE_FIELDS = "Connection: Upgrade, HTTP2-Settings\r\nHTTP2-Settings: \r\n\r\n";

struct UpgradeTrace {
    owner: silly::H2OwnerStorage&,
    connection: silly::Connection&,
    turn: silly::H2Turn&,
    buffers: silly::ConnectionBuffers,
    dispatches: i64 = 0,
    completions: i64 = 0,
    output: u8[>..] = [],
}

fn snapshot(state: UpgradeTrace&) -> u8[>..] {
    let phase = if state.owner.streams.active == 0 {
        0
    } else if state.connection.h2_active {
        2
    } else {
        1
    };
    return str("{\"status\":\"accepted\",\"state\":{\"generation\":", state.connection.generation,
        ",\"lease\":", state.owner.streams.active > 0, ",\"phase\":", phase,
        ",\"dispatches\":", state.dispatches, ",\"completions\":", state.completions, "}}");
}

fn append(state: UpgradeTrace&, label: u8[:], action: u8[:]) {
    format(state.output, label, "\t", action, "\t", snapshot(state), "\n");
}

fn reserve(state: UpgradeTrace&, driver: silly::NoState&) -> silly::H2StreamKey {
    var fields: silly::HeaderView[>..] = [];
    let input = str(UPGRADE_METHOD, UPGRADE_FIELDS);
    let parsed = silly::parse_head(input, fields, state.turn.options.limits);
    assert(parsed.result == silly::HeadResult.Complete);
    assert(silly::h2c_reserve(state.owner, state.connection, state.buffers,
        state.turn.options, silly::H2UpgradeHead {
            parsed: parsed,
            fields: fields
        }, driver) == silly::H2UpgradeResult.Reserved);
    return state.owner.connections[0].live_keys[0];
}

fn execute_trace(state: UpgradeTrace&) -> u8[>..] {
    var driver = silly::NoState {
    };
    fn handle(unused: silly::NoState&, ctx: silly::BufferedContext&) {
        state.dispatches += 1;
        assert(silly::begin_response(ctx.response, 200) == silly::ResponseError.None);
        assert(silly::append_body(ctx.response, "ok") == silly::ResponseError.None);
        assert(silly::prepare_response(ctx.response) == silly::ResponseError.None);
    }

    fn observe(unused: silly::NoState&, event: silly::ServerEvent) -> silly::HookResult {
        match event {
            TransferFinished _ => {
                state.completions += 1;
            },
            _ => {
            },
        };
        return silly::HookResult.Ok;
    }
    append(state, "init", "[]");
    let first = reserve(state, driver);
    append(state, "reserve", "{\"name\":\"reserve\",\"args\":[]}");
    // Only the transport boundary is faked: a complete 101 and the full
    // validated preface have advanced the connection cursor.
    state.connection.phase = silly::ConnectionPhase.Reading;
    state.connection.input_bytes = 25;
    silly::h2c_commit(state.owner, state.connection, state.turn, driver, handle,
        silly::default_response_error, observe);
    append(state, "handoff", "{\"name\":\"handoff\",\"args\":[]}");
    silly::h2c_commit(state.owner, state.connection, state.turn, driver, handle,
        silly::default_response_error, observe);
    append(state, "duplicate-handoff", "{\"name\":\"handoff\",\"args\":[]}");
    silly::h2_force_complete_request(state.owner, state.owner.connections[0], first, driver,
        state.turn.hooks, silly::TransferOutcome.Delivered, observe);
    append(state, "complete", "{\"name\":\"complete\",\"args\":[]}");
    silly::h2_force_complete_request(state.owner, state.owner.connections[0], first, driver,
        state.turn.hooks, silly::TransferOutcome.Delivered, observe);
    append(state, "duplicate-completion", "{\"name\":\"complete\",\"args\":[]}");
    silly::h2_cancel_connection(state.owner, 0, driver, state.turn.hooks, observe);
    state.connection = silly::Connection {
        h2_allowed: true,
        allow_h2c_upgrade: true,
        generation: 2,
        slot: 0,
        phase: silly::ConnectionPhase.Reading,
        ..
    };
    append(state, "reuse", "{\"name\":\"reuse\",\"args\":[]}");
    let second = reserve(state, driver);
    assert(second.slot_generation > first.slot_generation);
    append(state, "reserve-again", "{\"name\":\"reserve\",\"args\":[]}");
    silly::h2_force_complete_request(state.owner, state.owner.connections[0], first, driver,
        state.turn.hooks, silly::TransferOutcome.Cancelled, observe);
    append(state, "stale", "{\"name\":\"stale_release\",\"args\":[1]}");
    silly::h2_cancel_connection(state.owner, 0, driver, state.turn.hooks, observe);
    append(state, "abort", "{\"name\":\"complete\",\"args\":[]}");
    return copy(state.output);
}

fn trace() -> u8[>..] {
    var sessions: silly::H2ConnectionState[1] = [silly::H2ConnectionState {
        }];
    var requests: silly::H2RequestSlot[1] = [silly::H2RequestSlot {
        }];
    var slots: silly::H2StreamSlot[1] = [silly::H2StreamSlot {
        }];
    var input: u8[64] = [0; 64];
    var response: u8[64] = [0; 64];
    var owner = silly::H2OwnerStorage {
        connections: sessions,
        requests: requests,
        request_payload: input,
        response_payload: response,
        ..
    };
    silly::h2_stream_owner_init(owner.streams, slots);
    var connection = silly::Connection {
        h2_allowed: true,
        allow_h2c_upgrade: true,
        generation: 1,
        slot: 0,
        phase: silly::ConnectionPhase.Reading,
        ..
    };
    var hooks = silly::HookState {
    };
    var turn = silly::H2Turn {
        options: silly::ServerOptions {
        },
        hooks: hooks,
        ..
    };
    let buffers = silly::ConnectionBuffers {
        input: input,
        head: response,
        body: response,
        request: input,
        staging: input,
        hooks: hooks
    };
    var state = UpgradeTrace {
        owner: owner,
        connection: connection,
        turn: turn,
        buffers: buffers
    };
    return execute_trace(state);
}
