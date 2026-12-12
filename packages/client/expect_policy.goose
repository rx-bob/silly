namespace silly_client;

import .errors;

enum ClientBodyMode {
    None,
    Buffered,
    Stream,
}

enum UpstreamExpect {
    Inherit,
    Off,
    On,
}

enum ExpectUploadState {
    None,
    Waiting,
    Continue,
    TimedOut,
    Rejected,
}

const DEFAULT_EXPECT_TIMEOUT_MS: i64 = 1000;
const MAX_EXPECT_TIMEOUT_MS: i64 = 300000;

fn valid_expect_timeout(timeout_ms: i64, allow_inherit: bool) -> bool {
    if allow_inherit && timeout_ms == -1 {
        return true;
    }
    return timeout_ms >= 1 && timeout_ms <= MAX_EXPECT_TIMEOUT_MS;
}

fn resolve_client_expect(expect: UpstreamExpect) -> UpstreamExpect {
    return match expect {
        On => UpstreamExpect.On,
        _ => UpstreamExpect.Off,
    };
}

fn resolve_override_expect(expect: UpstreamExpect) -> UpstreamExpect {
    return expect;
}

fn expect_applicable(mode: UpstreamExpect, method: const u8[:],
    body_mode: ClientBodyMode, body_len: i64, body_length: i64) -> bool {
        if mode != UpstreamExpect.On {
            return false;
        }
        if method == "HEAD" {
            return false;
        }
        if body_mode == ClientBodyMode.Buffered {
            return body_len > 0;
        }
        if body_mode == ClientBodyMode.Stream {
            return body_length != 0;
        }
        return false;
    }

fn has_expect_override(expect: UpstreamExpect, timeout_ms: i64) -> bool {
    return expect != UpstreamExpect.Inherit || timeout_ms != -1;
}

fn pack_client_expect_code(expect: UpstreamExpect) -> i64 {
    return match expect {
        Inherit => -1,
        Off => 0,
        On => 1,
    };
}

fn expect_upload_state(code: i64) -> ExpectUploadState {
    return match code {
        1 => ExpectUploadState.Waiting,
        2 => ExpectUploadState.Continue,
        3 => ExpectUploadState.TimedOut,
        4 => ExpectUploadState.Rejected,
        _ => ExpectUploadState.None,
    };
}

fn expect_allows_upload(state: ExpectUploadState) -> bool {
    return match state {
        None => true,
        Continue => true,
        TimedOut => true,
        _ => false,
    };
}
