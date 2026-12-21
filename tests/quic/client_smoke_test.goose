import silly_quic;

fn make_loopback_v4(port: i64) -> u8[:] {
    let addr: u8[20] = [0; 20];
    addr[0] = 4 as u8;
    addr[1] = ((port >> 8) & 255) as u8;
    addr[2] = (port & 255) as u8;
    addr[4] = 127 as u8;
    addr[5] = 0 as u8;
    addr[6] = 0 as u8;
    addr[7] = 1 as u8;
    return addr;
}

fn main() -> i64 {
    let ops: i64 = silly_quic::client_dispatch();
    if ops == 0 {
        println("FAIL: client_dispatch returned 0");
        return 1;
    }

    let srv_addr: u8[:] = make_loopback_v4(0);
    let srv_fd: i64 = silly_quic::c_udp_open(srv_addr);
    if srv_fd < 0 {
        println("FAIL: c_udp_open failed");
        return 1;
    }
    let srv_port: i64 = silly_quic::c_udp_port(srv_fd);
    let peer: u8[:] = make_loopback_v4(srv_port);

    let cli_fd_ecn: i64 = silly_quic::c_udp_open_client(peer, 1);
    let cli_fd_noecn: i64 = silly_quic::c_udp_open_client(peer, 0);
    if cli_fd_ecn < 0 || cli_fd_noecn < 0 {
        println("FAIL: c_udp_open_client failed");
        return 1;
    }

    let payload: u8[4] = [1 as u8, 2 as u8, 3 as u8, 4 as u8];
    let last_ecn: i64[1] = [0];
    let sent: i64 = silly_quic::c_udp_send_ecn(cli_fd_ecn, payload, peer, 2, last_ecn);
    if sent != 4 || last_ecn[0] != 2 {
        println("FAIL: c_udp_send_ecn failed");
        return 1;
    }

    let recv_buf: u8[64] = [0; 64];
    let rpeer: u8[20] = [0; 20];
    let rlocal: u8[20] = [0; 20];
    let out_ecn: i64[1] = [0];
    let recvd: i64 = silly_quic::c_udp_recv_ecn(srv_fd, recv_buf, rpeer, rlocal, out_ecn);
    if recvd != 4 {
        println("FAIL: c_udp_recv_ecn failed");
        return 1;
    }

    let _ = silly_quic::c_udp_close(cli_fd_ecn);
    let _ = silly_quic::c_udp_close(cli_fd_noecn);
    let _ = silly_quic::c_udp_close(srv_fd);
    println("client_smoke_test: PASS");
    return 0;
}
