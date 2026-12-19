namespace standalone;

import quic from "../../../packages/quic";
import silly from "../../..";

import std;

import quic.provider;
import silly.src.http3.session.connection;
import silly.src.http3.session.drain;
import silly.src.http3.session.options;
import silly.src.http3.session.streams;
import silly.src.http3.wire.control;
import silly.src.http3.wire.frames;

struct H3ConnEntry {
    active: bool = false,
    conn_id: i64 = 0,
    control_stream_id: i64 = -1,
}

fn h3_flush_conn_pkts(udp_fd: i64, provider: silly_quic_provider::QuicEngineVtable,
    conn_id: i64, peer: const u8[:], local: const u8[:], out_pkt: u8[:]) {
    var written = silly_quic_provider::provider_write_pkt(provider, conn_id, out_pkt);
    while written > 0 {
        let _ = silly_quic::udp_send(udp_fd, out_pkt[..written], peer, local);
        written = silly_quic_provider::provider_write_pkt(provider, conn_id, out_pkt);
    }
}

fn h3_dispatch_conn_open(entry: H3ConnEntry&, session: http3::H3ConnectionSession&,
    provider: silly_quic_provider::QuicEngineVtable,
    udp_fd: i64, conn_id: i64, peer: const u8[:], local: const u8[:], out_pkt: u8[:]) {
    entry.active = true;
    entry.conn_id = conn_id;
    let cfg = http3::default_http3_listener_config();
    http3::h3_session_init(session, 0, conn_id as u64, cfg.max_streams, 1048576, cfg.max_field_section_size);
    let uni_id = silly_quic_provider::provider_open_uni_stream(provider, conn_id);
    if uni_id >= 0 {
        entry.control_stream_id = uni_id;
        var ctrl_buf: u8[>..] = [];
        ctrl_buf.push(0x00);
        ctrl_buf.push(0x04);
        ctrl_buf.push(0x00);
        let _ = silly_quic_provider::provider_write_stream(provider, conn_id, uni_id, ctrl_buf, 0, out_pkt);
        h3_flush_conn_pkts(udp_fd, provider, conn_id, peer, local, out_pkt);
    }
}

fn h3_dispatch_stream_event(entry: H3ConnEntry&, session: http3::H3ConnectionSession&,
    provider: silly_quic_provider::QuicEngineVtable,
    udp_fd: i64, ev_type: i64, stream_id: i64, data: const u8[:],
    peer: const u8[:], local: const u8[:], out_pkt: u8[:]) {
    if !entry.active {
        return;
    }
    if ev_type == silly_quic::QUIC_EV_STREAM_RESET || ev_type == silly_quic::QUIC_EV_STOP_SENDING {
        let key = http3::h3_session_open_request(session, stream_id);
        let _ = http3::h3_stream_close(session.streams, session.conn, key);
        return;
    }
    if http3::h3_is_client_unidi_stream(stream_id) {
        if data.len > 0 {
            let res = http3::h3_session_on_unidi_stream(session, stream_id as u64, data[0]);
            if !res.ok {
                let _ = silly_quic_provider::provider_close_conn(provider, entry.conn_id, res.error_code as i64, out_pkt);
                h3_flush_conn_pkts(udp_fd, provider, entry.conn_id, peer, local, out_pkt);
                entry.active = false;
            }
        }
        return;
    }
    if http3::h3_is_client_bidi_stream(stream_id) && ev_type == silly_quic::QUIC_EV_STREAM_FIN {
        let resp = ":status 200\r\ncontent-length: 0\r\n\r\n";
        let _ = silly_quic_provider::provider_write_stream(provider, entry.conn_id, stream_id, resp, 1, out_pkt);
        h3_flush_conn_pkts(udp_fd, provider, entry.conn_id, peer, local, out_pkt);
    }
}

fn h3_dispatch_goaway(entry: H3ConnEntry&, session: http3::H3ConnectionSession&,
    drain: http3::H3DrainState&, provider: silly_quic_provider::QuicEngineVtable,
    udp_fd: i64, peer: const u8[:], local: const u8[:], out_pkt: u8[:]) {
    if !entry.active || entry.control_stream_id < 0 {
        return;
    }
    let _ = http3::h3_drain_begin(drain, session, 0, 5000);
    var goaway_buf: u8[>..] = [];
    goaway_buf.push(0x07);
    goaway_buf.push(0x01);
    goaway_buf.push(0x00);
    let _ = silly_quic_provider::provider_write_stream(
        provider, entry.conn_id, entry.control_stream_id, goaway_buf, 0, out_pkt);
    h3_flush_conn_pkts(udp_fd, provider, entry.conn_id, peer, local, out_pkt);
}
