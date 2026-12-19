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

struct H3IoTarget {
    provider: silly_quic_provider::QuicEngineVtable,
    udp_fd: i64,
    conn_id: i64,
}

struct H3DispatchTarget {
    provider: silly_quic_provider::QuicEngineVtable,
    udp_fd: i64,
    peer: const u8[:],
    local: const u8[:],
    out_pkt: u8[:],
}

fn h3_flush_conn_pkts(target: H3DispatchTarget, conn_id: i64) {
    var written = silly_quic_provider::provider_write_pkt(target.provider, conn_id, target.out_pkt);
    while written > 0 {
        let _ = silly_quic::udp_send(target.udp_fd, target.out_pkt[..written], target.peer, target.local);
        written = silly_quic_provider::provider_write_pkt(target.provider, conn_id, target.out_pkt);
    }
}

fn h3_dispatch_conn_open(entry: H3ConnEntry&, session: http3::H3ConnectionSession&,
    io: H3IoTarget, peer: const u8[:], local: const u8[:], out_pkt: u8[:]) {
        entry.active = true;
        entry.conn_id = io.conn_id;
        let cfg = http3::default_http3_listener_config();
        http3::h3_session_init(session, 0, io.conn_id as u64, cfg.max_streams, 1048576, cfg.max_field_section_size);
        let uni_id = silly_quic_provider::provider_open_uni_stream(io.provider, io.conn_id);
        if uni_id >= 0 {
            entry.control_stream_id = uni_id;
            var ctrl_buf: u8[>..] = [];
            ctrl_buf.push(0x00);
            ctrl_buf.push(0x04);
            ctrl_buf.push(0x00);
            let n = silly_quic_provider::provider_write_stream(
                io.provider, io.conn_id, uni_id, ctrl_buf, 0, out_pkt);
            if n > 0 {
                let _ = silly_quic::udp_send(io.udp_fd, out_pkt[..n], peer, local);
            }
            let target = H3DispatchTarget {
                provider: io.provider,
                udp_fd: io.udp_fd,
                peer: peer,
                local: local,
                out_pkt: out_pkt,
            };
            h3_flush_conn_pkts(target, io.conn_id);
        }
    }

fn h3_close_with_err(entry: H3ConnEntry&, target: H3DispatchTarget, err_code: u64) {
    let n = silly_quic_provider::provider_close_conn(
        target.provider, entry.conn_id, err_code as i64, target.out_pkt);
    if n > 0 {
        let _ = silly_quic::udp_send(target.udp_fd, target.out_pkt[..n], target.peer, target.local);
    }
    h3_flush_conn_pkts(target, entry.conn_id);
    entry.active = false;
}

fn h3_dispatch_unidi_stream(entry: H3ConnEntry&, session: http3::H3ConnectionSession&,
    target: H3DispatchTarget, stream_id: i64, data: const u8[:]) {
        if data.len == 0 {
            return;
        }
        let res = http3::h3_session_on_unidi_stream(session, stream_id as u64, data[0]);
        if !res.ok {
            h3_close_with_err(entry, target, res.error_code);
            return;
        }
        if data[0] == 0x00 && data.len > 1 {
            var dec = http3_wire::frame_decoder_new(16384);
            var off: i64 = 1;
            while off < data.len && entry.active {
                let st = http3_wire::frame_decoder_step(dec, data[off..]);
                off = off + st.consumed;
                if st.status == http3_wire::FrameDecodeStatus.FrameTooLarge
                    || st.status == http3_wire::FrameDecodeStatus.InvalidState {
                        h3_close_with_err(entry, target, http3_wire::H3_FRAME_ERROR);
                        return;
                }
                if st.status == http3_wire::FrameDecodeStatus.Frame {
                    let cres = http3_wire::control_on_frame(session.control, st.header.kind, st.payload);
                    if !cres.ok {
                        h3_close_with_err(entry, target, cres.error_code);
                        return;
                    }
                }
                if st.consumed == 0 {
                    break;
                }
            }
        }
    }

fn h3_dispatch_bidi_stream(entry: H3ConnEntry&, session: http3::H3ConnectionSession&,
    target: H3DispatchTarget, ev_type: i64, stream_id: i64, data: const u8[:]) {
        let key = http3::h3_session_open_request(session, stream_id);
        if data.len > 0 {
            var dec = http3_wire::frame_decoder_new(16384);
            var off: i64 = 0;
            while off < data.len && entry.active {
                let st = http3_wire::frame_decoder_step(dec, data[off..]);
                off = off + st.consumed;
                if st.status == http3_wire::FrameDecodeStatus.FrameTooLarge
                    || st.status == http3_wire::FrameDecodeStatus.InvalidState {
                        h3_close_with_err(entry, target, http3_wire::H3_FRAME_ERROR);
                        return;
                }
                if st.status == http3_wire::FrameDecodeStatus.Frame {
                    let is_fin = ev_type == silly_quic::QUIC_EV_STREAM_FIN && off >= data.len;
                    let bres = http3::h3_session_on_bidi_frame(session, key, st.header.kind, st.payload, is_fin);
                    if !bres.ok {
                        h3_close_with_err(entry, target, bres.error_code);
                        return;
                    }
                }
                if st.consumed == 0 {
                    break;
                }
            }
        }
        if ev_type == silly_quic::QUIC_EV_STREAM_FIN && entry.active {
            var resp: u8[1032] = [0; 1032];
            resp[0] = 0x01;
            resp[1] = 0x03;
            resp[2] = 0x00;
            resp[3] = 0x00;
            resp[4] = 0xd9;
            resp[5] = 0x00;
            resp[6] = 0x44;
            resp[7] = 0x00;
            for i in 1024 {
                resp[8 + i] = 'a';
            }
            let n = silly_quic_provider::provider_write_stream(
                target.provider, entry.conn_id, stream_id, resp, 1, target.out_pkt);
            if n > 0 {
                let _ = silly_quic::udp_send(target.udp_fd, target.out_pkt[..n], target.peer, target.local);
            }
            h3_flush_conn_pkts(target, entry.conn_id);
        }
    }

fn h3_dispatch_stream_event(entry: H3ConnEntry&, session: http3::H3ConnectionSession&,
    target: H3DispatchTarget, ev_type: i64, stream_id: i64, data: const u8[:]) {
        if !entry.active {
            return;
        }
        if ev_type == silly_quic::QUIC_EV_STREAM_RESET || ev_type == silly_quic::QUIC_EV_STOP_SENDING {
            let key = http3::h3_session_open_request(session, stream_id);
            let _ = http3::h3_stream_close(session.streams, session.conn, key);
            return;
        }
        if http3::h3_is_client_unidi_stream(stream_id) {
            h3_dispatch_unidi_stream(entry, session, target, stream_id, data);
            return;
        }
        if http3::h3_is_client_bidi_stream(stream_id) {
            h3_dispatch_bidi_stream(entry, session, target, ev_type, stream_id, data);
        }
    }

fn h3_dispatch_goaway(entry: H3ConnEntry&, session: http3::H3ConnectionSession&,
    drain: http3::H3DrainState&, target: H3DispatchTarget) {
        if !entry.active || entry.control_stream_id < 0 {
            return;
        }
        let _ = http3::h3_drain_begin(drain, session, 0, 5000);
        var goaway_buf: u8[>..] = [];
        goaway_buf.push(0x07);
        goaway_buf.push(0x01);
        goaway_buf.push(0x00);
        let n = silly_quic_provider::provider_write_stream(
            target.provider, entry.conn_id, entry.control_stream_id, goaway_buf, 0, target.out_pkt);
        if n > 0 {
            let _ = silly_quic::udp_send(target.udp_fd, target.out_pkt[..n], target.peer, target.local);
        }
        h3_flush_conn_pkts(target, entry.conn_id);
    }
