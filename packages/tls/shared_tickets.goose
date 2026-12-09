namespace silly_tls;

import ticket_rotation;

extern fn silly_tls_ticket_shared_new(lifetime_seconds: i64) -> i64;

extern fn silly_tls_ticket_shared_fd(owner: i64) -> i32;

extern fn silly_tls_ticket_shared_state(owner: i64, state: silly_tls_rotation::RotationState&) -> i64;

extern fn silly_tls_ticket_shared_rotate(owner: i64, expected: i64, start: i64, issue_end: i64, accept_end: i64) -> i64;

extern fn silly_tls_ticket_shared_file(owner: i64, stage: i64) -> i64;

extern fn silly_tls_ticket_shared_tick_clock(owner: i64) -> i64;

extern fn silly_tls_ticket_shared_free(owner: i64);

extern fn silly_tls_ticket_attach_shared(context: i64, fd: i32, scope: const u8[:]) -> i64;
