namespace silly;

import src.tunnel.tunnel_types;

fn tunnel_us_tls_result(slot: TunnelSlot&, raw: i64) -> silly_transport::IoResult {
    slot.us_tls_failure_code = if raw < - 3 {
        raw
    } else {
        0
    };
    if raw >= 0 {
        slot.us_tls_want = 0;
        return silly_transport::IoResult {
            status: silly_transport::IoStatus.Ready,
            count: raw,
            ..
        };
    }
    if raw == -1 || raw == -2 {
        slot.us_tls_want = if raw == -1 {
            silly_transport::READ
        } else {
            silly_transport::WRITE
        };
        return silly_transport::IoResult {
            status: silly_transport::IoStatus.WouldBlock,
            ..
        };
    }
    slot.us_tls_want = 0;
    return silly_transport::IoResult {
        status: if raw == -3 {
            silly_transport::IoStatus.Closed
        } else {
            silly_transport::IoStatus.SystemError
        },
        ..
    };
}

fn tunnel_handshake_step(slot: TunnelSlot&, us_events: i32) -> bool {
    if slot.connect_phase == TunnelConnectPhase.Connecting {
        if (us_events & silly_transport::ERROR) != 0 {
            return false;
        }
        if (us_events & (silly_transport::WRITE | silly_transport::CLOSED)) == 0 {
            return true;
        }
        let finished = silly_transport::finish_connect(slot.upstream);
        if finished.status == silly_transport::IoStatus.WouldBlock
            || finished.status == silly_transport::IoStatus.Interrupted {
                return true;
        }
        if finished.status != silly_transport::IoStatus.Ready {
            return false;
        }
        if slot.us_tls_provider != 0 && slot.us_tls_context != 0 {
            slot.us_tls_session = silly_transport::create_tls_session(slot.us_tls_provider,
                slot.us_tls_context, slot.upstream.fd);
            if slot.us_tls_session == 0 {
                return false;
            }
            slot.connect_phase = TunnelConnectPhase.TlsHandshake;
        } else {
            slot.connect_phase = TunnelConnectPhase.Connected;
            return true;
        }
    }
    if slot.connect_phase == TunnelConnectPhase.TlsHandshake {
        if (us_events & silly_transport::ERROR) != 0 {
            return false;
        }
        let raw = silly_transport::silly_native_tls_handshake(slot.us_tls_provider, slot.us_tls_session);
        let result = tunnel_us_tls_result(slot, raw);
        if result.status == silly_transport::IoStatus.Ready {
            slot.connect_phase = TunnelConnectPhase.Connected;
            return true;
        }
        return result.status == silly_transport::IoStatus.WouldBlock;
    }
    return true;
}
