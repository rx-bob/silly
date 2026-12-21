namespace silly_quic;

const QUIC_EV_MAX_STREAMS_BIDI: i64 = 12;
const QUIC_EV_ECN_CE: i64 = 13;

extern fn c_client_dispatch() -> i64 = "silly_quic_client_dispatch";

extern fn c_udp_open_client(peer_addr20: const u8[:], ecn_enabled: i64) -> i64 = "silly_quic_udp_open_client";

extern fn c_udp_recv_ecn(fd: i64, buf: u8[:], peer20: u8[:], local20: u8[:],
    out_ecn: i64[:]) -> i64 = "silly_quic_udp_recv_ecn";

extern fn c_udp_send_ecn(fd: i64, buf: const u8[:], peer20: const u8[:], ecn: i64,
    last_ecn_io: i64[:]) -> i64 = "silly_quic_udp_send_ecn";

fn client_dispatch() -> i64 {
    return c_client_dispatch();
}
