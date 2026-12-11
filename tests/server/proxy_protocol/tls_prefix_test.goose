namespace proxy_protocol_tls_prefix_test;

import quill from "../../../vendors/quill";
import silly from "../../..";
import tls from "../../../packages/tls";

import os;
import std;

import tls.tls;

type Context = silly::Context<silly::NoState, silly::NoStream>;

let CLIENT_HELLO: u8[163] = [
    0x16, 0x03, 0x01, 0x00, 0x9e, 0x01, 0x00, 0x00, 0x9a, 0x03, 0x03, 0x36, 0x19, 0x49, 0x2e, 0x13,
    0x8c, 0x39, 0xf0, 0xeb, 0xaf, 0x71, 0x5a, 0x9c, 0x8c, 0x11, 0x20, 0xa9, 0xbc, 0x02, 0xd7, 0x7d,
    0xd6, 0xed, 0xa8, 0x22, 0x50, 0xe3, 0xdc, 0x9b, 0xaa, 0x71, 0x83, 0x00, 0x00, 0x1c, 0xc0, 0x2c,
    0xc0, 0x30, 0xc0, 0x2b, 0xc0, 0x2f, 0xcc, 0xa9, 0xcc, 0xa8, 0xc0, 0x24, 0xc0, 0x28, 0xc0, 0x23,
    0xc0, 0x27, 0x00, 0x9f, 0x00, 0x9e, 0x00, 0x6b, 0x00, 0x67, 0x01, 0x00, 0x00, 0x55, 0xff, 0x01,
    0x00, 0x01, 0x00, 0x00, 0x0b, 0x00, 0x02, 0x01, 0x00, 0x00, 0x0a, 0x00, 0x0c, 0x00, 0x0a, 0x00,
    0x1d, 0x00, 0x17, 0x00, 0x1e, 0x00, 0x18, 0x00, 0x19, 0x00, 0x23, 0x00, 0x00, 0x00, 0x16, 0x00,
    0x00, 0x00, 0x17, 0x00, 0x00, 0x00, 0x0d, 0x00, 0x2a, 0x00, 0x28, 0x04, 0x03, 0x05, 0x03, 0x06,
    0x03, 0x08, 0x07, 0x08, 0x08, 0x08, 0x09, 0x08, 0x0a, 0x08, 0x0b, 0x08, 0x04, 0x08, 0x05, 0x08,
    0x06, 0x04, 0x01, 0x05, 0x01, 0x06, 0x01, 0x03, 0x03, 0x03, 0x01, 0x03, 0x02, 0x04, 0x02, 0x05,
    0x02, 0x06, 0x02,
];

fn handle(ctx: Context&) {
    assert(silly::begin_response(ctx.response, 200) == silly::ResponseError.None);
    assert(silly::append_body(ctx.response, "tls-ok") == silly::ResponseError.None);
    assert(silly::prepare_response(ctx.response) == silly::ResponseError.None);
}

thread_fn run_tls_server(listener_fd: i32, wake_fd: i32, tls_ctx: i64) {
    var options = silly::ServerOptions {
        response_identity: silly::ResponseIdentityOptions {
            name: "proxy-tls-fixture",
            ..
        },
        port: 0,
        limits: silly::Limits {
            body_bytes_max: 0,
            output_bytes_max: 64 * 1024,
            ..
        },
        connections_max: 4,
        buffer_bytes_max: 32 * 1024 * 1024,
        work_bytes_per_turn: 4096,
        accepts_per_turn: 4,
        handshake_timeout_ms: 500,
        handshakes_max: 4,
        poll_timeout_ms: 10,
        ..
    };
    silly::configure_listener(options, 0, silly::ListenerConfig {
            protocols: silly::ListenerProtocols.Http1,
            tls_provider: silly_tls::dispatch(),
            tls_context: tls_ctx,
            proxy_protocol: true,
        });
    let res = silly::run_server(options, silly_transport::Descriptor {
            fd: listener_fd
        },
        silly_transport::Descriptor {
            fd: wake_fd
        }, handle);
    assert(res.ok);
}

fn connect_loopback(port: i32) -> silly_transport::Descriptor {
    let conn = silly_transport::connect("127.0.0.1", port);
    var sock = conn.descriptor;
    if conn.status == silly_transport::IoStatus.WouldBlock {
        var fds: i32[1] = [sock.fd];
        var interests: i32[1] = [silly_transport::WRITE];
        var events: i32[1] = [0];
        let _ = silly_transport::poll(fds, interests, events, 1000);
        let _ = silly_transport::finish_connect(sock);
    }
    return sock;
}

fn send_all(sock: silly_transport::Descriptor, data: const u8[:]) {
    var sent: i64 = 0;
    while sent < data.len {
        let w = silly_transport::write_parts(sock, data[sent..], "");
        if w.status == silly_transport::IoStatus.Ready {
            sent += w.count;
            continue;
        }
        var fds: i32[1] = [sock.fd];
        var interests: i32[1] = [silly_transport::WRITE];
        var events: i32[1] = [0];
        let _ = silly_transport::poll(fds, interests, events, 1000);
    }
}

fn read_first_bytes(sock: silly_transport::Descriptor, out: u8[:]) -> i64 {
    for attempt in 30 {
        var fds: i32[1] = [sock.fd];
        var interests: i32[1] = [silly_transport::READ];
        var events: i32[1] = [0];
        let p = silly_transport::poll(fds, interests, events, 200);
        if p.status == silly_transport::IoStatus.Ready && p.count > 0 {
            let r = silly_transport::read(sock, out);
            if r.status == silly_transport::IoStatus.Closed {
                return 0;
            }
            if r.status == silly_transport::IoStatus.Ready {
                return r.count;
            }
        }
    }
    return -1;
}

fn test_tls_prefix() {
    let cert = "-----BEGIN CERTIFICATE-----\nMIICAzCCAagCCQC0uYjV8z0iqTAKBggqhkjOPQQDAjAPMQ0wCwYDVQQDDAR0ZXN0\nMB4XDTI2MTIwNTIyMzIzN1oXDTI2MTIwNjIyMzIzN1owDzENMAsGA1UEAwwEdGVz\ndDCCAUswggEDBgcqhkjOPQIBMIH3AgEBMCwGByqGSM49AQECIQD/////AAAAAQAA\nAAAAAAAAAAAAAP///////////////zBbBCD/////AAAAAQAAAAAAAAAAAAAAAP//\n/////////////AQgWsY12Ko6k+ez671VdpiGvGUdBrDMU7D2O848PifSYEsDFQDE\nnTYIhucEk2pmeOETnSa3gZ9+kARBBGsX0fLhLEJH+Lzm5WOkQPJ3A32BLeszoPSh\nOUXYmMKWT+NC4v4af5uO5+tKfA+eFivOM1drMV7Oy7ZAaDe/UfUCIQD/////AAAA\nAP//////////vOb6racXnoTzucrC/GMlUQIBAQNCAATkjGx6lLsrqOC/ut24EYTv\nbKbjepQvKuWSWZKp3foghVAiYGj6Utg8em7fIegDfv8XJcgfJ1KGuSmRYR1M8ker\nMAoGCCqGSM49BAMCA0kAMEYCIQCpDHlrxV8zjetsYT0prqWMLBBfjIl5Sn9hCkA6\nicFyhgIhAK++b58hC2U56Vk/YpgQb2x8Z1snKrdzsIVUaqqY5BwA\n-----END CERTIFICATE-----\n";
    let key = "-----BEGIN PRIVATE KEY-----\nMIIBeQIBADCCAQMGByqGSM49AgEwgfcCAQEwLAYHKoZIzj0BAQIhAP////8AAAAB\nAAAAAAAAAAAAAAAA////////////////MFsEIP////8AAAABAAAAAAAAAAAAAAAA\n///////////////8BCBaxjXYqjqT57PrvVV2mIa8ZR0GsMxTsPY7zjw+J9JgSwMV\nAMSdNgiG5wSTamZ44ROdJreBn36QBEEEaxfR8uEsQkf4vOblY6RA8ncDfYEt6zOg\n9KE5RdiYwpZP40Li/hp/m47n60p8D54WK84zV2sxXs7LtkBoN79R9QIhAP////8A\nAAAA//////////+85vqtpxeehPO5ysL8YyVRAgEBBG0wawIBAQQgQk43d8+QZJGW\nv+c1e9MOxZzjYsvDi5vACao2iM0U+OqhRANCAATkjGx6lLsrqOC/ut24EYTvbKbj\nepQvKuWSWZKp3foghVAiYGj6Utg8em7fIegDfv8XJcgfJ1KGuSmRYR1M8ker\n-----END PRIVATE KEY-----\n";
    let cert_path = "/tmp/silly_proxy_tls_cert.pem";
    let key_path = "/tmp/silly_proxy_tls_key.pem";
    assert(write_file(cert_path, cert));
    assert(write_file(key_path, key));
    let ctx, err = silly_tls::prepare_with_policy(cert_path, key_path, silly_tls::Policy {
        });
    assert(err.field == silly_tls::PolicyField.None);

    var listener = silly_transport::listen("127.0.0.1", 0, 16);
    assert(listener.status == silly_transport::IoStatus.Ready);
    let port = silly_transport::local_port(listener.descriptor).count as i32;
    var wake = silly_transport::wake_pair();
    let t = thread_spawn(run_tls_server, listener.descriptor.fd, wake.reader.fd, ctx.handle);
    listener.descriptor.fd = -1;
    wake.reader.fd = -1;

    var s1 = connect_loopback(port);
    var pipelined: u8[>..] = [];
    pipelined.append("PROXY TCP4 203.0.113.7 127.0.0.1 5555 443\r\n");
    pipelined.append(CLIENT_HELLO);
    send_all(s1, pipelined);
    var resp1: u8[512] = [0; 512];
    let n1 = read_first_bytes(s1, resp1);
    assert(n1 > 5);
    assert(resp1[0] == 0x16);
    assert(resp1[1] == 0x03);
    let _ = silly_transport::close(s1);

    var s2 = connect_loopback(port);
    send_all(s2, "PROXY TCP4 198.51.100.10 127.0.0.1 12345 443\r\n");
    sleep_ms(20);
    send_all(s2, CLIENT_HELLO);
    var resp2: u8[512] = [0; 512];
    let n2 = read_first_bytes(s2, resp2);
    assert(n2 > 5);
    assert(resp2[0] == 0x16);
    assert(resp2[1] == 0x03);
    let _ = silly_transport::close(s2);

    var s3 = connect_loopback(port);
    send_all(s3, "GET / HTTP/1.1\r\nHost: localhost\r\n\r\n");
    var resp3: u8[256] = [0; 256];
    let n3 = read_first_bytes(s3, resp3);
    assert(n3 == 0);
    let _ = silly_transport::close(s3);

    let _ = silly_transport::notify(wake.writer);
    assert(thread_wait(t));
    let _ = silly_transport::close(wake.writer);
    silly_tls::free_context(ctx);
    assert(delete_file(cert_path));
    assert(delete_file(key_path));
}

fn::main() {
    proxy_protocol_tls_prefix_test::test_tls_prefix();
    print("proxy_protocol tls_prefix_test passed");
}
