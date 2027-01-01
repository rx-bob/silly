namespace silly;

import src.transport.resolver.resolver_types;
import src.tunnel.connect.connect_eyeballs;
import src.tunnel.connect.connect_types;

enum ConnectDialPhase {
    Free,
    Resolving,
    Dialing,
    ReadyConnected,
    ReadyFailed,
}

struct ConnectOwnerKey {
    is_h2: bool = false,
    owner_slot: i64 = -1,
    conn_gen: u64 = 0,
    req_gen: u64 = 0,
}

struct ConnectDialSlot {
    active: bool = false,
    generation: u64 = 0,
    owner: ConnectOwnerKey = ConnectOwnerKey {
    },
    phase: ConnectDialPhase = ConnectDialPhase.Free,
    resolver_ticket: ResolverTicket = ResolverTicket {
    },
    rules: const ConnectAclRule[:] = EMPTY_CONNECT_ACL_RULES,
    eyeballs: ConnectEyeballsState = ConnectEyeballsState {
    },
    outcome: ConnectOutcome = ConnectOutcome {
    },
    poll_idx_0: i64 = -1,
    poll_idx_1: i64 = -1,
    ready_to_resume: bool = false,
}

let EMPTY_CONNECT_DIAL_SLOTS: ConnectDialSlot[0] = [];
let EMPTY_CONNECT_RESOLVERS: AsyncResolver[0] = [];

struct ConnectDialer {
    slots: ConnectDialSlot[:] = EMPTY_CONNECT_DIAL_SLOTS,
    resolver: AsyncResolver[:] = EMPTY_CONNECT_RESOLVERS,
    poll_base: i64 = 0,
    poll_cap: i64 = 0,
    max_resolver_threads: i64 = 0,
    next_generation: u64 = 1,
    active_count: i64 = 0,
}

struct ConnectStartResult {
    parked: bool = false,
    slot_index: i64 = -1,
    generation: u64 = 0,
    outcome: ConnectOutcome = ConnectOutcome {
    },
    winning_fd: silly_transport::Descriptor = silly_transport::Descriptor {
    },
}
