namespace silly_ticket_rotation;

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
