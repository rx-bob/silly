namespace silly_tls_rotation;

const MAX_LIFETIME_MS = 604800000;
const MAX_CLOCK = 9223372036854775807;

struct RotationState {
    now: i64 = -1,
    start: i64 = -1,
    lifetime: i64 = 0,
}

struct RotationWindow {
    due: bool = false,
    start: i64 = -1,
    issue_end: i64 = -1,
    accept_end: i64 = -1,
}

fn next_window(state: RotationState) -> RotationWindow {
    if state.now < 0 || state.lifetime < 1000 || state.lifetime > MAX_LIFETIME_MS {
        return RotationWindow {
        };
    }
    let delta = (state.lifetime + 3) / 4;
    var start = state.now;
    if state.start >= 0 {
        if state.now < state.start {
            return RotationWindow {
            };
        }
        let elapsed = state.now - state.start;
        if elapsed < delta {
            if state.start > MAX_CLOCK - delta {
                return RotationWindow {
                };
            }
            start = state.start + delta;
        } else {
            start = state.start + elapsed / delta * delta;
        }
    }
    if start > MAX_CLOCK - delta - state.lifetime {
        return RotationWindow {
        };
    }
    return RotationWindow {
        due: true,
        start: start,
        issue_end: start + delta,
        accept_end: start + delta + state.lifetime,
    };
}

extern fn tls_ticket_rotation_state(context: i64, state: RotationState&) -> i64;

extern fn tls_ticket_rotate(context: i64, expected: i64, start: i64, issue_end: i64, accept_end: i64) -> i64;

fn renew_ticket_owner(context: i64) {
    for attempt in 2 {
        var state = RotationState {
        };
        if tls_ticket_rotation_state(context, state) == 0 {
            break;
        }
        let window = next_window(state);
        if !window.due || tls_ticket_rotate(context, state.start, window.start,
            window.issue_end, window.accept_end) == 0 {
            break;
        }
    }
}
