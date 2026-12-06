namespace silly;

import std;

fn publish_completion<Owner>(expected_owner: i64, wake: silly_transport::Descriptor,
    completion: WorkCompletion<Owner>) -> PublishResult {
    if completion.key.owner != expected_owner {
        return PublishResult.WrongOwner;
    }
    if !qput(completion) {
        return PublishResult.Full;
    }
    let result = silly_transport::notify(wake);
    match result.status {
        Ready => {
            return PublishResult.Queued;
        },
        WouldBlock => {
            return PublishResult.Queued;
        },
        Interrupted => {
            return PublishResult.QueuedNeedsWake;
        },
        _ => {
            return PublishResult.QueuedOwnerGone;
        },
    }
}

fn retry_completion_wake(wake: silly_transport::Descriptor) -> PublishResult {
    let result = silly_transport::notify(wake);
    match result.status {
        Ready => {
            return PublishResult.Queued;
        },
        WouldBlock => {
            return PublishResult.Queued;
        },
        Interrupted => {
            return PublishResult.QueuedNeedsWake;
        },
        _ => {
            return PublishResult.QueuedOwnerGone;
        },
    }
}

fn discard_completions<Owner>(capacity: i64) -> i64 {
    var discarded = 0;
    for index in max(0, capacity) {
        let completion, present = qpoll<WorkCompletion<Owner>>();
        if !present {
            break;
        }
        discarded += 1;
    }
    return discarded;
}
