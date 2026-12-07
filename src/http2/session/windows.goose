namespace silly;

const H2_INITIAL_CREDIT = 65535;
const H2_MAX_CREDIT = 2147483647;

struct H2Window {
    send: i64 = H2_INITIAL_CREDIT,
    receive: i64 = H2_INITIAL_CREDIT,
    grant_pending: i64 = 0,
    grant_offered: i64 = 0,
}

fn h2_window_update(window: H2Window&, increment: i64) -> bool {
    if increment <= 0 || increment > H2_MAX_CREDIT || window.send > H2_MAX_CREDIT - increment {
        return false;
    }
    window.send += increment;
    return true;
}

fn h2_window_rebase(window: H2Window&, previous: i64, next: i64) -> bool {
    if previous < 0 || previous > H2_MAX_CREDIT || next < 0 || next > H2_MAX_CREDIT {
        return false;
    }
    let delta = next - previous;
    if window.send + delta > H2_MAX_CREDIT || window.send + delta < - H2_MAX_CREDIT {
        return false;
    }
    window.send += delta;
    return true;
}

fn h2_data_credit(connection: H2Window, stream: H2Window, pending: i64, frame_max: i64) -> i64 {
    return max(0, min(min(connection.send, stream.send), min(pending, frame_max)));
}

fn h2_reserve_data(connection: H2Window&, stream: H2Window&, bytes: i64) -> bool {
    if bytes < 0 || (bytes > 0 && (bytes > connection.send || bytes > stream.send)) {
        return false;
    }
    connection.send -= bytes;
    stream.send -= bytes;
    return true;
}

fn h2_receive_connection_data(connection: H2Window&, bytes: i64) -> bool {
    if bytes < 0 || (bytes > 0 && bytes > connection.receive) {
        return false;
    }
    connection.receive -= bytes;
    return true;
}

fn h2_receive_stream_data(stream: H2Window&, bytes: i64) -> bool {
    return h2_receive_connection_data(stream, bytes);
}

fn h2_release_receive(window: H2Window&, bytes: i64) -> bool {
    if bytes < 0 || bytes > H2_MAX_CREDIT - window.receive {
        return false;
    }
    window.receive += bytes;
    return true;
}

fn h2_receive_rebase(window: H2Window&, previous: i64, next: i64) {
    assert(previous >= 0);
    assert(previous <= H2_MAX_CREDIT);
    assert(next >= 0);
    assert(next <= previous);
    window.receive += next - previous;
}

fn h2_receive_target(window: H2Window&, target: i64, retained: i64) {
    let available = window.receive + window.grant_offered;
    window.grant_pending = max(0, target - retained - available);
}

fn h2_receive_offer(window: H2Window&) -> i64 {
    let amount = min(H2_MAX_CREDIT, window.grant_pending);
    window.grant_pending -= amount;
    window.grant_offered += amount;
    return amount;
}

fn h2_receive_commit(window: H2Window&, amount: i64) -> bool {
    if amount <= 0 || amount > window.grant_offered || !h2_release_receive(window, amount) {
        return false;
    }
    window.grant_offered -= amount;
    return true;
}
