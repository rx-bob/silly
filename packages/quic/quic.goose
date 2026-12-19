namespace silly_quic;

const ADDR_BUF_SIZE: i64 = 20;
const MAX_UDP_PAYLOAD: i64 = 1452;
const ERR_WOULDBLOCK: i64 = -11;
const OK: i64 = 0;

extern fn c_udp_open(addr: const u8[:]) -> i64 = "silly_quic_udp_open";
extern fn c_udp_port(fd: i64) -> i64 = "silly_quic_udp_port";
extern fn c_udp_recv(fd: i64, buf: u8[:], peer: u8[:], local: u8[:]) -> i64 = "silly_quic_udp_recv";
extern fn c_udp_send(fd: i64, buf: const u8[:], peer: const u8[:], local: const u8[:]) -> i64 = "silly_quic_udp_send";
extern fn c_udp_close(fd: i64) -> i64 = "silly_quic_udp_close";

fn udp_open(addr: const u8[:]) -> i64 {
    return c_udp_open(addr);
}

fn udp_port(fd: i64) -> i64 {
    return c_udp_port(fd);
}

fn udp_recv(fd: i64, buf: u8[:], peer: u8[:], local: u8[:]) -> i64 {
    return c_udp_recv(fd, buf, peer, local);
}

fn udp_send(fd: i64, buf: const u8[:], peer: const u8[:], local: const u8[:]) -> i64 {
    return c_udp_send(fd, buf, peer, local);
}

fn udp_close(fd: i64) -> i64 {
    return c_udp_close(fd);
}

fn fill_loopback_v4(buf: u8[:], port: u16) {
    var i = 0;
    while i < 20 {
        buf[i] = 0;
        i = i + 1;
    }
    buf[0] = 4;
    buf[1] = (port >> 8) as u8;
    buf[2] = (port & 0xff) as u8;
    buf[4] = 127;
    buf[5] = 0;
    buf[6] = 0;
    buf[7] = 1;
}

fn fill_loopback_v6(buf: u8[:], port: u16) {
    var i = 0;
    while i < 20 {
        buf[i] = 0;
        i = i + 1;
    }
    buf[0] = 6;
    buf[1] = (port >> 8) as u8;
    buf[2] = (port & 0xff) as u8;
    buf[19] = 1;
}

fn addr_port(addr: const u8[:]) -> u16 {
    if addr.len < 3 {
        return 0;
    }
    return ((addr[1] as u16) << 8) | addr[2];
}
