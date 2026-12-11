namespace proxy_protocol_parser_test;

import quill from "../../../vendors/quill";
import silly from "../../..";

import std;

fn bytes_eq(a: const u8[:], b: const u8[:]) -> bool {
    if a.len != b.len {
        return false;
    }
    for i in a.len {
        if a[i] != b[i] {
            return false;
        }
    }
    return true;
}

fn test_v1_valid_and_splits() {
    let v1_tcp4 = "PROXY TCP4 192.0.2.10 198.51.100.2 54321 443\r\nGET / HTTP/1.1\r\n";
    let r4 = silly::parse_proxy_header(v1_tcp4);
    assert(r4.status == silly::ProxyParseStatus.Complete);
    assert(r4.version == silly::ProxyVersion.V1);
    assert(r4.command == silly::ProxyCommand.Proxy);
    assert(r4.consumed == 46);
    assert(r4.src.family == silly::PeerFamily.Ipv4);
    assert(r4.src.origin == silly::PeerOrigin.ProxyV1);
    assert(r4.src.port == 54321);
    assert(bytes_eq(r4.src.text, "192.0.2.10"));
    assert(r4.dst.port == 443);
    assert(bytes_eq(r4.dst.text, "198.51.100.2"));

    for split in 1..46 {
        let partial = silly::parse_proxy_header(v1_tcp4[..split]);
        assert(partial.status == silly::ProxyParseStatus.NeedMore);
    }

    let v1_tcp6 = "PROXY TCP6 2001:0db8:0000:0000:0000:0000:0000:0001 ::1 1234 8443\r\n";
    let r6 = silly::parse_proxy_header(v1_tcp6);
    assert(r6.status == silly::ProxyParseStatus.Complete);
    assert(r6.src.family == silly::PeerFamily.Ipv6);
    assert(bytes_eq(r6.src.text, "2001:db8::1"));
    assert(r6.src.port == 1234);
    assert(bytes_eq(r6.dst.text, "::1"));
    assert(r6.dst.port == 8443);

    let v1_unk = "PROXY UNKNOWN\r\n";
    let ru = silly::parse_proxy_header(v1_unk);
    assert(ru.status == silly::ProxyParseStatus.Complete);
    assert(ru.command == silly::ProxyCommand.Local);
    assert(ru.src.family == silly::PeerFamily.Unspecified);
    assert(ru.consumed == 15);

    let v1_unk_extra = "PROXY UNKNOWN 1.2.3.4 5.6.7.8 1 2\r\n";
    let rue = silly::parse_proxy_header(v1_unk_extra);
    assert(rue.status == silly::ProxyParseStatus.Complete);
    assert(rue.command == silly::ProxyCommand.Local);
    assert(rue.consumed == 35);
}

fn test_v1_invalid_and_oversized() {
    let invalid_cases = [
        "GET / HTTP/1.1\r\n",
        "PROXY\r\n",
        "PROXY TCP4 1.2.3.4 5.6.7.8 1 2\n",
        "PROXY TCP4 1.2.3.4 5.6.7.8 1 2\rX",
        "PROXY TCP4 01.2.3.4 5.6.7.8 1 2\r\n",
        "PROXY TCP4 256.2.3.4 5.6.7.8 1 2\r\n",
        "PROXY TCP4 1.2.3 5.6.7.8 1 2\r\n",
        "PROXY TCP4 1.2.3.4 5.6.7.8 080 2\r\n",
        "PROXY TCP4 1.2.3.4 5.6.7.8 65536 2\r\n",
        "PROXY TCP6 1::2::3 ::1 1 2\r\n",
        "PROXY TCP6 1:2:3:4:5:6:7:8:9 ::1 1 2\r\n",
        "PROXY TCP6 1::2:3:4:5:6:7:8 ::1 1 2\r\n",
        "PROXY UDP4 1.2.3.4 5.6.7.8 1 2\r\n",
    ];
    for c in invalid_cases {
        let r = silly::parse_proxy_header(c);
        assert(r.status == silly::ProxyParseStatus.Invalid);
    }

    var with_nul: u8[34] = [0; 34];
    let base = "PROXY TCP4 1.2.3.4 5.6.7.8 1 2\r\n";
    for i in base.len {
        with_nul[i] = base[i];
    }
    with_nul[12] = 0;
    assert(silly::parse_proxy_header(with_nul[..base.len]).status == silly::ProxyParseStatus.Invalid);

    var oversized: u8[108] = ['a'; 108];
    let pfx = "PROXY UNKNOWN ";
    for i in pfx.len {
        oversized[i] = pfx[i];
    }
    oversized[106] = '\r';
    oversized[107] = '\n';
    assert(silly::parse_proxy_header(oversized).status == silly::ProxyParseStatus.Invalid);

    var exact_107: u8[107] = ['a'; 107];
    for i in pfx.len {
        exact_107[i] = pfx[i];
    }
    exact_107[105] = '\r';
    exact_107[106] = '\n';
    let r107 = silly::parse_proxy_header(exact_107);
    assert(r107.status == silly::ProxyParseStatus.Complete);
    assert(r107.consumed == 107);
}

fn push_v2_sig(buf: u8[>..]&) {
    let sig: u8[12] = [0x0d, 0x0a, 0x0d, 0x0a, 0x00, 0x0d, 0x0a, 0x51, 0x55, 0x49, 0x54, 0x0a];
    for b in sig {
        buf.push(b);
    }
}

fn test_v2_valid_and_splits() {
    var v2_v4: u8[>..] = [];
    push_v2_sig(v2_v4);
    v2_v4.push(0x21);
    v2_v4.push(0x11);
    v2_v4.push(0x00);
    v2_v4.push(17);
    v2_v4.push(203);
    v2_v4.push(0);
    v2_v4.push(113);
    v2_v4.push(5);
    v2_v4.push(10);
    v2_v4.push(0);
    v2_v4.push(0);
    v2_v4.push(1);
    v2_v4.push(0xc0);
    v2_v4.push(0x01);
    v2_v4.push(0x01);
    v2_v4.push(0xbb);
    v2_v4.push(0x01);
    v2_v4.push(0x00);
    v2_v4.push(0x02);
    v2_v4.push(0xaa);
    v2_v4.push(0xbb);
    let r = silly::parse_proxy_header(v2_v4);
    assert(r.status == silly::ProxyParseStatus.Complete);
    assert(r.version == silly::ProxyVersion.V2);
    assert(r.command == silly::ProxyCommand.Proxy);
    assert(r.consumed == 33);
    assert(r.src.family == silly::PeerFamily.Ipv4);
    assert(r.src.origin == silly::PeerOrigin.ProxyV2);
    assert(bytes_eq(r.src.text, "203.0.113.5"));
    assert(r.src.port == 49153);
    assert(bytes_eq(r.dst.text, "10.0.0.1"));
    assert(r.dst.port == 443);

    for split in 1..33 {
        assert(silly::parse_proxy_header(v2_v4[..split]).status == silly::ProxyParseStatus.NeedMore);
    }
}

fn test_v2_local_and_unix() {
    var v2_local: u8[>..] = [];
    push_v2_sig(v2_local);
    v2_local.push(0x20);
    v2_local.push(0x00);
    v2_local.push(0x00);
    v2_local.push(0x00);
    let rl = silly::parse_proxy_header(v2_local);
    assert(rl.status == silly::ProxyParseStatus.Complete);
    assert(rl.command == silly::ProxyCommand.Local);
    assert(rl.src.family == silly::PeerFamily.Unspecified);
    assert(rl.consumed == 16);

    var v2_unix: u8[>..] = [];
    push_v2_sig(v2_unix);
    v2_unix.push(0x21);
    v2_unix.push(0x31);
    v2_unix.push(0x00);
    v2_unix.push(216);
    let src_sock = "/tmp/client.sock";
    for i in 108 {
        v2_unix.push(if i < src_sock.len {
                src_sock[i]
            } else {
                0
            });
    }
    let dst_sock = "/tmp/server.sock";
    for i in 108 {
        v2_unix.push(if i < dst_sock.len {
                dst_sock[i]
            } else {
                0
            });
    }
    let ru = silly::parse_proxy_header(v2_unix);
    assert(ru.status == silly::ProxyParseStatus.Complete);
    assert(ru.src.family == silly::PeerFamily.Unix);
    assert(bytes_eq(ru.src.raw, src_sock));
    assert(ru.consumed == 232);
}

fn test_v2_invalid() {
    var trunc_tlv: u8[>..] = [];
    push_v2_sig(trunc_tlv);
    trunc_tlv.push(0x21);
    trunc_tlv.push(0x11);
    trunc_tlv.push(0x00);
    trunc_tlv.push(16);
    for i in 12 {
        trunc_tlv.push(1);
    }
    trunc_tlv.push(0x01);
    trunc_tlv.push(0x00);
    trunc_tlv.push(0x05);
    trunc_tlv.push(0xaa);
    assert(silly::parse_proxy_header(trunc_tlv).status == silly::ProxyParseStatus.Invalid);

    var oversized: u8[>..] = [];
    push_v2_sig(oversized);
    oversized.push(0x20);
    oversized.push(0x00);
    oversized.push(0x07);
    oversized.push(0xf1);
    assert(silly::parse_proxy_header(oversized).status == silly::ProxyParseStatus.Invalid);

    var bad_ver: u8[>..] = [];
    push_v2_sig(bad_ver);
    bad_ver.push(0x31);
    bad_ver.push(0x00);
    bad_ver.push(0x00);
    bad_ver.push(0x00);
    assert(silly::parse_proxy_header(bad_ver).status == silly::ProxyParseStatus.Invalid);
}

fn test_os_peer_capture() {
    var pair = silly_transport::wake_pair();
    assert(pair.status == silly_transport::IoStatus.Ready);
    let unix_peer = silly::capture_os_peer(pair.reader);
    assert(unix_peer.family == silly::PeerFamily.Unix);
    assert(unix_peer.origin == silly::PeerOrigin.OsPeer);
    let _ = silly_transport::close(pair.reader);
    let _ = silly_transport::close(pair.writer);

    let listener = silly_transport::listen("127.0.0.1", 0, 8);
    assert(listener.status == silly_transport::IoStatus.Ready);
    var lfd = listener.descriptor;
    let port_res = silly_transport::local_port(lfd);
    assert(port_res.status == silly_transport::IoStatus.Ready);
    var client = silly_transport::connect("127.0.0.1", port_res.count as i32);
    var accepted = silly_transport::accept(lfd);
    if accepted.status == silly_transport::IoStatus.WouldBlock {
        var fds: i32[1] = [lfd.fd];
        var interests: i32[1] = [silly_transport::READ];
        var events: i32[1] = [0];
        let _ = silly_transport::poll(fds, interests, events, 1000);
        accepted = silly_transport::accept(lfd);
    }
    assert(accepted.status == silly_transport::IoStatus.Ready);
    var afd = accepted.descriptor;
    let tcp_peer = silly::capture_os_peer(afd);
    assert(tcp_peer.family == silly::PeerFamily.Ipv4);
    assert(tcp_peer.origin == silly::PeerOrigin.OsPeer);
    assert(tcp_peer.port > 0);
    assert(bytes_eq(tcp_peer.text, "127.0.0.1"));
    let _ = silly_transport::close(afd);
    let _ = silly_transport::close(client.descriptor);
    let _ = silly_transport::close(lfd);
}

fn::main() {
    proxy_protocol_parser_test::test_v1_valid_and_splits();
    proxy_protocol_parser_test::test_v1_invalid_and_oversized();
    proxy_protocol_parser_test::test_v2_valid_and_splits();
    proxy_protocol_parser_test::test_v2_local_and_unix();
    proxy_protocol_parser_test::test_v2_invalid();
    proxy_protocol_parser_test::test_os_peer_capture();
    print("proxy_protocol parser_test passed");
}
