namespace silly;

import std;

import src.runtime.execution.executor_response;
import src.runtime.worker.worker_message;

fn publish_lane_reply<Tag>(wake: i32, reply: LaneReply) {
    assert(qput(ExecReply<Tag> {
            key: reply.key,
            informational: reply.informational,
            rewrite_failed: reply.rewrite_failed,
            outcome: reply.outcome,
            head: reply.head,
            body: reply.body,
            completion: reply.completion,
            close_after_reply: reply.close_after_reply,
            header_list_bytes: reply.header_list_bytes,
            terminal_bytes: reply.terminal_bytes,
            terminal_header_list: reply.terminal_header_list,
            timing: reply.timing,
            timing_pending: reply.timing_pending,
            timing_cap: reply.timing_cap,
        }));
    silly_transport::notify(silly_transport::Descriptor {
            fd: wake
        });
}

fn deliver_lane_reply(start: LaneStart, reply: LaneReply) {
    let owner = reply.key.owner;
    assert(owner >= 0);
    assert(owner < 4);
    publish_owner_reply(owner, start.owner_writers[owner], reply);
}

fn publish_owner_reply(owner: i64, wake: i32, reply: LaneReply) {
    if owner == 0 {
        publish_lane_reply<IoOwner0>(wake, reply);
    } else if owner == 1 {
        publish_lane_reply<IoOwner1>(wake, reply);
    } else if owner == 2 {
        publish_lane_reply<IoOwner2>(wake, reply);
    } else if owner == 3 {
        publish_lane_reply<IoOwner3>(wake, reply);
    }
}

fn publish_lane_informational(key: TransferKey, wake: i32, bytes: u8[:], list_bytes: i64) {
    let reply = LaneReply {
        key: key,
        informational: true,
        head: bytes,
        header_list_bytes: list_bytes
    };
    assert(key.owner >= 0);
    assert(key.owner < 4);
    publish_owner_reply(key.owner, wake, reply);
}

fn retain_lane_informational(target: InformationalOutput&, bytes: u8[:], encoded: u8[:], list_bytes: i64 = 0) -> bool {
    if target.blocks >= INFORMATIONAL_BLOCKS_MAX || encoded.len == 0
        || encoded.len > bytes.len - target.used {
        return false;
    }
    copy_server_bytes(bytes[target.used..], encoded);
    target.used += encoded.len;
    target.ends[target.blocks] = target.used;
    target.list_sizes[target.blocks] = list_bytes;
    target.blocks += 1;
    return true;
}
