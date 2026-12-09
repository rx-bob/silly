namespace informational_subject;

import silly from "../../../..";

import std;

import.h2_driver;
import.subject_common;

fn h2_trace(output: u8[>..]&, cancel: bool, enabled: bool = true) {
    row(output, "init", "[]", Projection {
        });
    var pair = silly_transport::wake_pair();
    assert(pair.status == silly_transport::IoStatus.Ready);
    defer silly_transport::close(pair.reader);
    defer silly_transport::close(pair.writer);
    var connection = silly::Connection {
        socket: pair.writer,
        generation: 1,
        ..
    };
    var hooks = silly::HookState {
    };
    var sessions: silly::H2ConnectionState[1] = [silly::H2ConnectionState {
            generation: 1,
            ..
        }];
    var requests: silly::H2RequestSlot[1] = [silly::H2RequestSlot {
        }];
    var slots: silly::H2StreamSlot[1] = [silly::H2StreamSlot {
        }];
    var request_bytes: u8[2] = [0; 2];
    var response_bytes: u8[2] = [0; 2];
    var informational_bytes: u8[silly::INFORMATIONAL_BYTES_MAX] = [0; silly::INFORMATIONAL_BYTES_MAX];
    var streams = silly::H2StreamOwner {
    };
    silly::h2_stream_owner_init(streams, slots);
    var physical: silly::Connection[0] = [];
    var bytes: u8[0] = [];
    var poll: i32[0] = [];
    var storage = silly::ServerStorage {
        connections: physical,
        input: bytes,
        head: bytes,
        body: bytes,
        request: bytes,
        staging: bytes,
        fds: poll,
        interests: poll,
        events: poll,
        hooks: hooks,
        http2: silly::H2OwnerStorage {
            connections: sessions,
            requests: requests,
            request_payload: request_bytes,
            response_payload: response_bytes,
            informational_payload: informational_bytes,
            streams: copy(streams),
            ..
        },
        ..
    };
    h2_run(output, storage, connection, pair.reader, cancel, enabled);
}

fn h2_run(output: u8[>..]&, storage: silly::ServerStorage&, connection: silly::Connection&,
    reader: silly_transport::Descriptor, cancel: bool, enabled: bool) {
    let owner .= storage.http2;
    let session .= owner.connections[0];
    session.settings.max_frame_size = 4;
    let key = silly::h2_stream_open(owner.streams, session.streams, 0, 1, 1);
    assert(key.slot == 0);
    h2_initialize(owner, session, key, enabled);
    var outcome = Outcome {
    };
    start(output, h2_projection(owner, key, 0, outcome), 2, if enabled {
            0
        } else {
            2
        }, 0);
    h2_offers(output, owner, key, outcome, enabled);
    stage_h2(owner, session, key);
    selected(output, h2_projection(owner, key, 0, outcome));
    var drive = H2Drive {
        owner: owner,
        connection: connection,
        hooks: storage.hooks,
        reader: reader,
        key: key,
        cancel: cancel,
        enabled: enabled,
    };
    drive_h2(output, drive);
    h2_reuse(output, storage, key);
}

fn stage_h2(owner: silly::H2OwnerStorage&, session: silly::H2ConnectionState&, key: silly::H2StreamKey) {
    var fields: silly::HeaderField[>..] = [];
    var storage: u8[>..] = [];
    var payload: u8[>..] = [];
    var response = silly::Response {
        limits: silly::Limits {
        },
        header_fields: fields,
        header_bytes: storage,
        output: payload,
        ..
    };
    assert(silly::begin_response(response, 200) == silly::ResponseError.None);
    assert(silly::prepare_response(response) == silly::ResponseError.None);
    assert(silly::h2_stage_buffered_response(owner, session, key, response, "GET"));
    silly::h2_mark_ready(owner, session, key);
}

fn h2_reuse(output: u8[>..]&, storage: silly::ServerStorage&, old: silly::H2StreamKey) {
    let owner .= storage.http2;
    let session .= owner.connections[0];
    let key = silly::h2_stream_open(owner.streams, session.streams, 0, 1, 3);
    assert(key.slot == old.slot);
    assert(key.slot_generation == old.slot_generation + 1);
    owner.requests[key.slot] = silly::H2RequestSlot {
        completion: silly::CompletionData {
            execution: silly::ExecutionOutcome.Queued,
            ..
        },
        execution_deadline: 100,
        head_valid: true,
        informational: silly::InformationalOutput {
            cap: 512,
            policy: silly::SendInformational.ExceptH1,
            http2: true,
            ..
        },
        ..
    };
    let request = silly::Request {
        method: "GET",
        target: "/",
        ..
    };
    silly::check_informational_eligibility(owner.requests[key.slot].informational, request);
    silly::h2_track_open(session, key);
    let outcome = Outcome {
    };
    start(output, h2_projection(owner, key, 0, outcome), 2, 0, 0);
    var executor = silly::ExecutorOwner {
        owner: 0,
        ..
    };
    var reply = silly::ExecReply<silly::IoOwner0> {
        key: silly::TransferKey {
            owner: 0,
            slot: old.slot,
            connection_generation: old.connection_generation,
            request_generation: old.slot_generation,
            stream_id: old.stream_id,
        },
        informational: true,
        ..
    };
    reply.head.append([32, 8, 3, '1', '0', '2']);
    var empty_entries: silly::RouteEntry<silly::NoState>[>..] = [];
    var empty_segments: silly::RouteSegment[>..] = [];
    var empty_bytes: u8[>..] = [];
    var empty_router = silly::Router<silly::NoState> {
        entries: empty_entries,
        segments: empty_segments,
        bytes: empty_bytes,
        ..
    };
    var empty_plan = silly::prepare(empty_router);
    assert(!silly::apply_h2_executor_reply<silly::IoOwner0, silly::NoState>(storage, silly::ServerOptions {
        }, executor, reply, 0, empty_plan, silly::default_response_error));
    assert(silly::h2_stream_current(owner.streams, key));
    assert(owner.requests[key.slot].informational.used == 0);
    offer(output, h2_projection(owner, key, 0, outcome), old.slot_generation as i64, 102, 0, SECOND_H2_BYTES);
}

fn h2_initialize(owner: silly::H2OwnerStorage&, session: silly::H2ConnectionState&,
    key: silly::H2StreamKey, enabled: bool) {
    owner.requests[0].head_valid = true;
    silly::h2_track_open(session, key);
    assert(!silly::h2_stream_end(owner.streams, session.streams, key, true));
    owner.requests[0].informational = silly::InformationalOutput {
        cap: silly::INFORMATIONAL_BYTES_MAX,
        policy: if enabled {
            silly::SendInformational.ExceptH1
        } else {
            silly::SendInformational.None
        },
        http2: true,
        peer_limit: 4096,
        ..
    };
    let request = silly::Request {
        method: "GET",
        target: "/",
        ..
    };
    silly::check_informational_eligibility(owner.requests[0].informational, request);
}

fn h2_offers(output: u8[>..]&, owner: silly::H2OwnerStorage&, key: silly::H2StreamKey,
    outcome: Outcome, enabled: bool) {
    {
        var target = silly::InformationalOffer {
            state: owner.requests[0].informational,
            bytes: owner.informational_payload
        };
        let result = silly::publish_informational(target, 103, HINTS, 128);
        let wanted = if enabled {
            silly::InformationalResult.Accepted
        } else {
            silly::InformationalResult.Suppressed
        };
        assert(result == wanted);
    }
    offer(output, h2_projection(owner, key, 0, outcome), 1, 103, 1, FIRST_H2_BYTES);
    {
        var target = silly::InformationalOffer {
            state: owner.requests[0].informational,
            bytes: owner.informational_payload
        };
        let result = silly::publish_informational(target, 102, EMPTY, 128);
        let wanted = if enabled {
            silly::InformationalResult.Accepted
        } else {
            silly::InformationalResult.Suppressed
        };
        assert(result == wanted);
    }
    offer(output, h2_projection(owner, key, 0, outcome), 1, 102, 0, SECOND_H2_BYTES);
}
