namespace udp_shim_test;

import quic from "../../packages/quic";
import quill from "../../vendors/quill";
import silly from "../..";

import quic.quic;

fn recv_retry(fd: i64, buf: u8[:], peer: u8[:], local: u8[:]) -> i64 {
    var n = silly_quic::udp_recv(fd, buf, peer, local);
    var tries = 0;
    while n == silly_quic::ERR_WOULDBLOCK && tries < 100 {
        n = silly_quic::udp_recv(fd, buf, peer, local);
        tries = tries + 1;
    }
    return n;
}

fn test_ipv4_roundtrip_and_wouldblock() {
    var srv_addr: u8[20] = [0; 20];
    silly_quic::fill_loopback_v4(srv_addr, 0);
    let srv_fd = silly_quic::udp_open(srv_addr);
    assert(srv_fd >= 0);

    let srv_port = silly_quic::udp_port(srv_fd);
    assert(srv_port > 0);

    var empty_buf: u8[64] = [0; 64];
    var peer: u8[20] = [0; 20];
    var local: u8[20] = [0; 20];
    let wb = silly_quic::udp_recv(srv_fd, empty_buf, peer, local);
    assert(wb == silly_quic::ERR_WOULDBLOCK);

    var cli_addr: u8[20] = [0; 20];
    silly_quic::fill_loopback_v4(cli_addr, 0);
    let cli_fd = silly_quic::udp_open(cli_addr);
    assert(cli_fd >= 0);
    let cli_port = silly_quic::udp_port(cli_fd);
    assert(cli_port > 0);

    var dst: u8[20] = [0; 20];
    silly_quic::fill_loopback_v4(dst, srv_port as u16);
    var no_local: u8[0] = [];
    let payload: u8[5] = [104, 101, 108, 108, 111];
    let sent = silly_quic::udp_send(cli_fd, payload, dst, no_local);
    assert(sent == 5);

    var rx: u8[64] = [0; 64];
    var rx_peer: u8[20] = [0; 20];
    var rx_local: u8[20] = [0; 20];
    let recvd = udp_shim_test::recv_retry(srv_fd, rx, rx_peer, rx_local);
    assert(recvd == 5);
    assert(rx[0] == 104);
    assert(rx[4] == 111);
    assert(rx_peer[0] == 4);
    assert(silly_quic::addr_port(rx_peer) == cli_port);
    assert(rx_local[0] == 4);
    assert(rx_local[4] == 127);
    assert(rx_local[7] == 1);

    let reply: u8[2] = [111, 107];
    let sent2 = silly_quic::udp_send(srv_fd, reply, rx_peer, rx_local);
    assert(sent2 == 2);

    var rx2: u8[64] = [0; 64];
    var rx2_peer: u8[20] = [0; 20];
    var rx2_local: u8[20] = [0; 20];
    let recvd2 = udp_shim_test::recv_retry(cli_fd, rx2, rx2_peer, rx2_local);
    assert(recvd2 == 2);
    assert(silly_quic::addr_port(rx2_peer) == srv_port);

    assert(silly_quic::udp_close(cli_fd) == silly_quic::OK);
    assert(silly_quic::udp_close(srv_fd) == silly_quic::OK);
}

fn test_ipv6_roundtrip_and_wouldblock() {
    var srv_addr: u8[20] = [0; 20];
    silly_quic::fill_loopback_v6(srv_addr, 0);
    let srv_fd = silly_quic::udp_open(srv_addr);
    assert(srv_fd >= 0);
    let srv_port = silly_quic::udp_port(srv_fd);
    assert(srv_port > 0);

    var empty_buf: u8[64] = [0; 64];
    var peer: u8[20] = [0; 20];
    var local: u8[20] = [0; 20];
    assert(silly_quic::udp_recv(srv_fd, empty_buf, peer, local) == silly_quic::ERR_WOULDBLOCK);

    var cli_addr: u8[20] = [0; 20];
    silly_quic::fill_loopback_v6(cli_addr, 0);
    let cli_fd = silly_quic::udp_open(cli_addr);
    assert(cli_fd >= 0);
    let cli_port = silly_quic::udp_port(cli_fd);

    var dst: u8[20] = [0; 20];
    silly_quic::fill_loopback_v6(dst, srv_port as u16);
    var no_local: u8[0] = [];
    let payload: u8[4] = [1, 2, 3, 4];
    assert(silly_quic::udp_send(cli_fd, payload, dst, no_local) == 4);

    var rx: u8[64] = [0; 64];
    var rx_peer: u8[20] = [0; 20];
    var rx_local: u8[20] = [0; 20];
    assert(udp_shim_test::recv_retry(srv_fd, rx, rx_peer, rx_local) == 4);
    assert(rx_peer[0] == 6);
    assert(silly_quic::addr_port(rx_peer) == cli_port);
    assert(rx_local[0] == 6);
    assert(rx_local[19] == 1);

    assert(silly_quic::udp_close(cli_fd) == silly_quic::OK);
    assert(silly_quic::udp_close(srv_fd) == silly_quic::OK);
}

fn test_concurrent_tcp_and_udp_same_port() {
    let port: u16 = 19443;
    let tcp = silly_transport::listen("127.0.0.1", port, 16);
    assert(tcp.status == silly_transport::IoStatus.Ready);
    var udp_addr: u8[20] = [0; 20];
    silly_quic::fill_loopback_v4(udp_addr, port);
    let udp_fd = silly_quic::udp_open(udp_addr);
    assert(udp_fd >= 0);
    assert(silly_quic::udp_port(udp_fd) == port);
    assert(silly_quic::udp_close(udp_fd) == silly_quic::OK);
    silly_transport::close(tcp.descriptor);
}

fn test_reuseport_lb_support_and_open() {
    let supported = silly_quic::reuseport_lb_supported();
    assert(supported == 0 || supported == 1);
    var addr: u8[20] = [0; 20];
    silly_quic::fill_loopback_v4(addr, 0);
    if supported == 0 {
        let fd = silly_quic::udp_open_reuseport(addr);
        assert(fd == -1);
        return;
    }
    let fd1 = silly_quic::udp_open_reuseport(addr);
    assert(fd1 >= 0);
    let port = silly_quic::udp_port(fd1);
    assert(port > 0);
    var addr2: u8[20] = [0; 20];
    silly_quic::fill_loopback_v4(addr2, port as u16);
    let fd2 = silly_quic::udp_open_reuseport(addr2);
    assert(fd2 >= 0);
    assert(silly_quic::udp_close(fd2) == silly_quic::OK);
    assert(silly_quic::udp_close(fd1) == silly_quic::OK);
}

fn::main() {
    udp_shim_test::test_ipv4_roundtrip_and_wouldblock();
    udp_shim_test::test_ipv6_roundtrip_and_wouldblock();
    udp_shim_test::test_concurrent_tcp_and_udp_same_port();
    udp_shim_test::test_reuseport_lb_support_and_open();
}
