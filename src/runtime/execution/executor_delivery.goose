namespace silly;

import std;

import src.runtime.execution.executor_response;
import src.runtime.worker.worker_message;

fn publish_lane_reply<Tag>(wake: i32, reply: LaneReply) {
    assert(qput(ExecReply<Tag> {
            key: reply.key,
            outcome: reply.outcome,
            head: reply.head,
            body: reply.body,
            completion: reply.completion,
            close_after_reply: reply.close_after_reply,
            header_list_bytes: reply.header_list_bytes,
            terminal_bytes: reply.terminal_bytes,
            terminal_header_list: reply.terminal_header_list,
        }));
    silly_transport::notify(silly_transport::Descriptor {
            fd: wake
        });
}

fn deliver_lane_reply(start: LaneStart, reply: LaneReply) {
    let owner = reply.key.owner;
    assert(owner >= 0);
    assert(owner < 4);
    if owner == 0 {
        publish_lane_reply<IoOwner0>(start.owner_writers[0], reply);
    } else if owner == 1 {
        publish_lane_reply<IoOwner1>(start.owner_writers[1], reply);
    } else if owner == 2 {
        publish_lane_reply<IoOwner2>(start.owner_writers[2], reply);
    } else if owner == 3 {
        publish_lane_reply<IoOwner3>(start.owner_writers[3], reply);
    }
}
