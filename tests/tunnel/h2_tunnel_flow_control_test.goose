namespace h2_tunnel_flow_control_test;

import quill from "../../vendors/quill";
import silly from "../..";

import std;

import .h2_tunnel_helpers;

fn test_concurrent_tunnel_and_get() {
    let h = h2_tunnel_helpers::start_h2_harness(4);
    var decoder = hpack::HpackDecoder {
    };

    let upstream = h2_tunnel_helpers::open_h2_tunnel(h.client, decoder, h.us_listener, 1, "/ws");

    h2_tunnel_helpers::send_frame(h.client, 1, 5, 3, h2_tunnel_helpers::encode_get_headers("/hello"));
    var get_body: u8[>..] = [];
    var get_done = false;
    var get_status_ok = false;
    while !get_done {
        let f, ok = h2_tunnel_helpers::read_frame(h.client);
        assert(ok);
        if f.kind == 8 {
            continue;
        }
        assert(f.stream_id == 3);
        if f.kind == 1 {
            assert(h2_tunnel_helpers::decode_status(decoder, f.payload) == "200");
            get_status_ok = true;
        } else if f.kind == 0 {
            get_body.append(f.payload);
        }
        if (f.flags & 1) != 0 {
            get_done = true;
        }
    }
    assert(get_status_ok);
    assert(get_body == "hello-h2");

    h2_tunnel_helpers::send_frame(h.client, 0, 0, 1, "ping-ws");
    var us_buf: u8[64] = [0; 64];
    assert(h2_tunnel_helpers::read_exact(upstream, us_buf[..7]));
    assert(us_buf[..7] == "ping-ws");
    h2_tunnel_helpers::write_all(upstream, "pong-ws");

    var ws_reply: u8[>..] = [];
    while ws_reply.len < 7 {
        let f, ok = h2_tunnel_helpers::read_frame(h.client);
        assert(ok);
        if f.kind == 8 {
            continue;
        }
        assert(f.kind == 0);
        assert(f.stream_id == 1);
        ws_reply.append(f.payload);
    }
    assert(ws_reply == "pong-ws");

    h2_tunnel_helpers::send_frame(h.client, 0, 1, 1, "");
    h2_tunnel_helpers::wait_fd_eof(upstream);
    let _ = silly_transport::close(upstream);

    while true {
        let f, ok = h2_tunnel_helpers::read_frame(h.client);
        assert(ok);
        if f.kind == 8 {
            continue;
        }
        if f.kind == 0 && f.stream_id == 1 && (f.flags & 1) != 0 {
            break;
        }
    }

    h2_tunnel_helpers::stop_h2_harness(h, true);
}

fn push_until_blocked(upstream: silly_transport::Descriptor, chunk: const u8[:],
    us_sent: i64&, max_push: i64, abort_on_other: bool) -> bool {
        while us_sent < max_push {
            let off = us_sent % chunk.len;
            let res = silly_transport::write_parts(upstream, chunk[off..], silly::EMPTY_TUNNEL_RING);
            if res.status == silly_transport::IoStatus.Ready && res.count > 0 {
                us_sent += res.count;
                continue;
            }
            if abort_on_other {
                assert(res.status == silly_transport::IoStatus.WouldBlock
                    || res.status == silly_transport::IoStatus.Interrupted);
                return true;
            }
            if res.status == silly_transport::IoStatus.WouldBlock {
                return true;
            }
        }
        return false;
    }

fn drain_window_data(client: silly_transport::Descriptor, chunk: const u8[:],
    ds_received: i64&, us_sent: i64) {
        while ds_received < us_sent {
            var fds: i32[1] = [client.fd];
            const interests: i32[1] = [silly_transport::READ];
            var events: i32[1] = [0];
            let polled = silly_transport::poll(fds, interests, events, 5000);
            assert(polled.status == silly_transport::IoStatus.Ready);
            assert((events[0] & silly_transport::READ) != 0);
            let f, ok = h2_tunnel_helpers::read_frame(client, 5000);
            assert(ok);
            if f.kind == 0 && f.stream_id == 1 {
                for i in f.payload.len {
                    assert(f.payload[i] == chunk[(ds_received + i) % chunk.len]);
                }
                ds_received += f.payload.len;
            }
        }
    }

fn test_window_starvation_backpressure() {
    let h = h2_tunnel_helpers::start_h2_harness(4, 4096);
    var decoder = hpack::HpackDecoder {
    };
    let upstream = h2_tunnel_helpers::open_h2_tunnel(h.client, decoder, h.us_listener, 1, "/ws-bp");

    var chunk: u8[16384] = [0; 16384];
    for i in chunk.len {
        chunk[i] = ((i * 13 + 5) % 251) as u8;
    }
    let max_push: i64 = 2 * 1024 * 1024;
    var us_sent: i64 = 0;
    var saw_would_block = push_until_blocked(upstream, chunk, us_sent, max_push, true);

    var ds_received: i64 = 0;
    while ds_received < 4096 {
        let f, ok = h2_tunnel_helpers::read_frame(h.client);
        assert(ok);
        if f.kind == 8 {
            continue;
        }
        assert(f.kind == 0);
        assert(f.stream_id == 1);
        for i in f.payload.len {
            assert(f.payload[i] == chunk[(ds_received + i) % chunk.len]);
        }
        ds_received += f.payload.len;
    }
    assert(ds_received == 4096);

    let _, extra = h2_tunnel_helpers::read_frame(h.client, 60);
    assert(!extra);

    if push_until_blocked(upstream, chunk, us_sent, max_push, false) {
        saw_would_block = true;
    }
    assert(saw_would_block);

    h2_tunnel_helpers::send_frame(h.client, 8, 0, 0, silly::h2_u32(us_sent + 65536));
    h2_tunnel_helpers::send_frame(h.client, 8, 0, 1, silly::h2_u32(us_sent + 65536));
    drain_window_data(h.client, chunk, ds_received, us_sent);
    assert(ds_received == us_sent);

    let _ = silly_transport::close(upstream);
    h2_tunnel_helpers::stop_h2_harness(h, false);
}

fn verify_upstream_half_close(upstream1: silly_transport::Descriptor, send_buf: const u8[:]) {
    var recv_buf: u8[2048] = [0; 2048];
    var us_total: i64 = 0;
    while true {
        let res = silly_transport::read(upstream1, recv_buf);
        if res.status == silly_transport::IoStatus.Ready {
            for i in res.count {
                assert(recv_buf[i] == send_buf[us_total + i]);
            }
            us_total += res.count;
            continue;
        }
        if res.status == silly_transport::IoStatus.Closed {
            break;
        }
        assert(res.status == silly_transport::IoStatus.WouldBlock
            || res.status == silly_transport::IoStatus.Interrupted);
        var fds: i32[1] = [upstream1.fd];
        const interests: i32[1] = [silly_transport::READ];
        var events: i32[1] = [0];
        assert(silly_transport::poll(fds, interests, events, 5000).status == silly_transport::IoStatus.Ready);
    }
    assert(us_total == 8192);
}

fn verify_downstream_tail(client: silly_transport::Descriptor, tail: const u8[:]) {
    var ds_total: i64 = 0;
    var got_end_stream = false;
    while !got_end_stream {
        let f, ok = h2_tunnel_helpers::read_frame(client);
        assert(ok);
        if f.kind == 8 {
            continue;
        }
        assert(f.kind == 0);
        assert(f.stream_id == 1);
        for i in f.payload.len {
            assert(f.payload[i] == tail[ds_total + i]);
        }
        ds_total += f.payload.len;
        if (f.flags & 1) != 0 {
            got_end_stream = true;
        }
    }
    assert(ds_total == 16384);
}

fn test_half_close_end_stream_and_data_after_eof() {
    let h = h2_tunnel_helpers::start_h2_harness(4);
    var decoder = hpack::HpackDecoder {
    };

    let upstream1 = h2_tunnel_helpers::open_h2_tunnel(h.client, decoder, h.us_listener, 1, "/hc");

    var send_buf: u8[8192] = [0; 8192];
    for i in send_buf.len {
        send_buf[i] = (i % 199) as u8;
    }
    h2_tunnel_helpers::send_frame(h.client, 0, 0, 1, send_buf[..4096]);
    h2_tunnel_helpers::send_frame(h.client, 0, 1, 1, send_buf[4096..]);

    verify_upstream_half_close(upstream1, send_buf);

    var tail: u8[16384] = [0; 16384];
    for i in tail.len {
        tail[i] = ((i * 7 + 3) % 251) as u8;
    }
    h2_tunnel_helpers::write_all(upstream1, tail);
    let _ = silly_transport::close(upstream1);
    verify_downstream_tail(h.client, tail);

    let upstream3 = h2_tunnel_helpers::open_h2_tunnel(h.client, decoder, h.us_listener, 3, "/closed-check");
    h2_tunnel_helpers::send_frame(h.client, 0, 1, 3, "last");
    h2_tunnel_helpers::send_frame(h.client, 0, 0, 3, "after-eof");
    var got_rst = false;
    while !got_rst {
        let f, ok = h2_tunnel_helpers::read_frame(h.client);
        assert(ok);
        if f.kind == 3 && f.stream_id == 3 {
            let code = http2_wire::settings_u32(f.payload);
            assert(code == 5);
            got_rst = true;
        }
    }
    let _ = silly_transport::close(upstream3);
    h2_tunnel_helpers::stop_h2_harness(h, false);
}

fn test_max_streams_cap_and_rst_stream() {
    let h = h2_tunnel_helpers::start_h2_harness(2);
    var decoder = hpack::HpackDecoder {
    };

    let us1 = h2_tunnel_helpers::open_h2_tunnel(h.client, decoder, h.us_listener, 1, "/t1");
    let us3 = h2_tunnel_helpers::open_h2_tunnel(h.client, decoder, h.us_listener, 3, "/t2");

    h2_tunnel_helpers::send_frame(h.client, 1, 5, 5, h2_tunnel_helpers::encode_get_headers("/over-cap"));
    let f5, ok5 = h2_tunnel_helpers::read_frame(h.client);
    assert(ok5);
    assert(f5.kind == 3);
    assert(f5.stream_id == 5);
    assert(http2_wire::settings_u32(f5.payload) == 7);

    h2_tunnel_helpers::send_frame(h.client, 3, 0, 1, silly::h2_u32(8));
    h2_tunnel_helpers::wait_fd_eof(us1);
    let _ = silly_transport::close(us1);

    h2_tunnel_helpers::send_frame(h.client, 1, 5, 7, h2_tunnel_helpers::encode_get_headers("/after-rst"));
    var got_7 = false;
    while !got_7 {
        let f, ok = h2_tunnel_helpers::read_frame(h.client);
        assert(ok);
        if f.stream_id == 7 && f.kind == 1 {
            assert(h2_tunnel_helpers::decode_status(decoder, f.payload) == "200");
        }
        if f.stream_id == 7 && (f.flags & 1) != 0 {
            got_7 = true;
        }
    }

    let _ = silly_transport::close(us3);
    h2_tunnel_helpers::stop_h2_harness(h, false);
}

fn::main() {
    qlimit<h2_tunnel_helpers::UpstreamListenPort>(1);
    qlimit<h2_tunnel_helpers::ServerStop>(1);
    h2_tunnel_flow_control_test::test_concurrent_tunnel_and_get();
    h2_tunnel_flow_control_test::test_window_starvation_backpressure();
    h2_tunnel_flow_control_test::test_half_close_end_stream_and_data_after_eof();
    h2_tunnel_flow_control_test::test_max_streams_cap_and_rst_stream();
    print("h2 tunnel flow control tests passed");
}
