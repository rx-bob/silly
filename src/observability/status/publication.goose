namespace silly;

import std;

import src.observability.status.types;

struct StatusMessage<S, D> {
    frame: StatusFrame,
}

fn status_send<S, D>(frame: StatusFrame) {
    if !qput(StatusMessage<S, D> {
            frame: frame
        }) {
        let old,
        present = qpoll<StatusMessage<S,
        D>>();
        qput(StatusMessage<S, D> {
                frame: frame
            });
    }
}

fn status_ingest(source: StatusSource&, frame: StatusFrame) -> bool {
    if frame.epoch != source.epoch || frame.owner < 0 || frame.owner >= source.expected
        || frame.owner == source.owner || frame.sampled < 0 || frame.sequence <= source.frames[frame.owner].sequence {
        return false;
    }
    source.frames[frame.owner] = frame;
    return true;
}

fn status_read<S, D>(source: StatusSource&) {
    let message, present = qpoll<StatusMessage<S, D>>();
    if present {
        status_ingest(source, message.frame);
    }
}

fn status_publish_to<S>(source: StatusSource&) {
    let frame .= source.frames[source.owner];
    if source.owner != 0 {
        status_send<S, IoOwner0>(frame);
    }
    if source.expected > 1 && source.owner != 1 {
        status_send<S, IoOwner1>(frame);
    }
    if source.expected > 2 && source.owner != 2 {
        status_send<S, IoOwner2>(frame);
    }
    if source.expected > 3 && source.owner != 3 {
        status_send<S, IoOwner3>(frame);
    }
}

fn status_read_from<D>(source: StatusSource&) {
    if source.owner != 0 {
        status_read<IoOwner0, D>(source);
    }
    if source.expected > 1 && source.owner != 1 {
        status_read<IoOwner1, D>(source);
    }
    if source.expected > 2 && source.owner != 2 {
        status_read<IoOwner2, D>(source);
    }
    if source.expected > 3 && source.owner != 3 {
        status_read<IoOwner3, D>(source);
    }
}

fn status_publish(source: StatusSource&) {
    if source.expected <= 1 {
        return;
    }
    source.work.messages = status_add(source.work.messages, source.expected - 1);
    if source.owner == 0 {
        status_publish_to<IoOwner0>(source);
    } else if source.owner == 1 {
        status_publish_to<IoOwner1>(source);
    } else if source.owner == 2 {
        status_publish_to<IoOwner2>(source);
    } else {
        status_publish_to<IoOwner3>(source);
    }
}

fn status_receive(source: StatusSource&) {
    if source.expected <= 1 {
        return;
    }
    source.work.peer_polls = status_add(source.work.peer_polls, source.expected - 1);
    if source.owner == 0 {
        status_read_from<IoOwner0>(source);
    } else if source.owner == 1 {
        status_read_from<IoOwner1>(source);
    } else if source.owner == 2 {
        status_read_from<IoOwner2>(source);
    } else {
        status_read_from<IoOwner3>(source);
    }
}

struct StatusPolicy<D> {
    epoch: i64,
    modules: i64,
    duration_stats: bool,
    started: i64,
}

fn status_policy_send<D>(epoch: i64, modules: i64, duration_stats: bool, started: i64) {
    qlimit<StatusPolicy<D>>(1);
    qput(StatusPolicy<D> {
            epoch: epoch,
            modules: modules,
            duration_stats: duration_stats,
            started: started
        });
}

fn status_policy_wait<D>(options: ServerOptions&, epoch: i64) -> bool {
    while runtime_control_stage(epoch) == 0 {
        let policy, present = qpoll<StatusPolicy<D>>();
        if present && policy.epoch == epoch {
            options.status_modules = policy.modules;
            options.status_duration_stats = policy.duration_stats;
            options.status_started = policy.started;
            return true;
        }
        sleep_ms(1);
    }
    return false;
}

fn status_policy_clear<D>() {
    let policy, present = qpoll<StatusPolicy<D>>();
}

fn status_mailbox_clear<S, D>() {
    let frame, present = qpoll<StatusMessage<S, D>>();
}

fn reclaim_status_policies(owners: i64) {
    status_policy_clear<IoOwner0>();
    if owners > 1 {
        status_policy_clear<IoOwner1>();
    }
    if owners > 2 {
        status_policy_clear<IoOwner2>();
    }
    if owners > 3 {
        status_policy_clear<IoOwner3>();
    }
}

fn reclaim_status_mailboxes(owners: i64) {
    if owners > 1 {
        status_mailbox_clear<IoOwner0, IoOwner1>();
        status_mailbox_clear<IoOwner1, IoOwner0>();
    }
    if owners > 2 {
        status_mailbox_clear<IoOwner0, IoOwner2>();
        status_mailbox_clear<IoOwner2, IoOwner0>();
        status_mailbox_clear<IoOwner1, IoOwner2>();
        status_mailbox_clear<IoOwner2, IoOwner1>();
    }
    if owners > 3 {
        status_mailbox_clear<IoOwner0, IoOwner3>();
        status_mailbox_clear<IoOwner3, IoOwner0>();
        status_mailbox_clear<IoOwner1, IoOwner3>();
        status_mailbox_clear<IoOwner3, IoOwner1>();
        status_mailbox_clear<IoOwner2, IoOwner3>();
        status_mailbox_clear<IoOwner3, IoOwner2>();
    }
}

fn initialize_status_mailboxes(owners: i64) {
    if owners > 1 {
        qlimit<StatusMessage<IoOwner0, IoOwner1>>(1);
        qlimit<StatusMessage<IoOwner1, IoOwner0>>(1);
    }
    if owners > 2 {
        qlimit<StatusMessage<IoOwner0, IoOwner2>>(1);
        qlimit<StatusMessage<IoOwner2, IoOwner0>>(1);
        qlimit<StatusMessage<IoOwner1, IoOwner2>>(1);
        qlimit<StatusMessage<IoOwner2, IoOwner1>>(1);
    }
    if owners > 3 {
        qlimit<StatusMessage<IoOwner0, IoOwner3>>(1);
        qlimit<StatusMessage<IoOwner3, IoOwner0>>(1);
        qlimit<StatusMessage<IoOwner1, IoOwner3>>(1);
        qlimit<StatusMessage<IoOwner3, IoOwner1>>(1);
        qlimit<StatusMessage<IoOwner2, IoOwner3>>(1);
        qlimit<StatusMessage<IoOwner3, IoOwner2>>(1);
    }
}
