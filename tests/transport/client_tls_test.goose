namespace client_tls_test;

import quill from "../../vendors/quill";
import silly from "../..";
import tls from "../../packages/tls";

import os;

import tls.tls;

fn connect_tcp(port: i32) -> silly_transport::Descriptor {
    var client = silly_transport::connect("127.0.0.1", port);
    if client.status == silly_transport::IoStatus.WouldBlock {
        var fds: i32[1] = [client.descriptor.fd];
        const interests: i32[1] = [silly_transport::WRITE];
        var events: i32[1] = [0];
        let ready = silly_transport::poll(fds, interests, events, 1000);
        assert(ready.status == silly_transport::IoStatus.Ready);
        assert(silly_transport::finish_connect(client.descriptor).status
            == silly_transport::IoStatus.Ready);
        return client.descriptor;
    }
    assert(client.status == silly_transport::IoStatus.Ready);
    return client.descriptor;
}

fn accept_tcp(listener: silly_transport::Descriptor) -> silly_transport::Descriptor {
    var fds: i32[1] = [listener.fd];
    const interests: i32[1] = [silly_transport::READ];
    var events: i32[1] = [0];
    let ready = silly_transport::poll(fds, interests, events, 1000);
    assert(ready.status == silly_transport::IoStatus.Ready);
    let accepted = silly_transport::accept(listener);
    assert(accepted.status == silly_transport::IoStatus.Ready);
    return accepted.descriptor;
}

fn pump_handshake(c_prov: i64, c_sess: i64, c_fd: i32, s_prov: i64, s_sess: i64, s_fd: i32)
    -> bool {
        var c_done = false;
        var s_done = false;
        var fds: i32[2] = [c_fd, s_fd];
        var interests: i32[2] = [silly_transport::READ, silly_transport::READ];
        var events: i32[2] = [0, 0];
        for turn in 128 {
            if !c_done {
                let r = silly_transport::silly_native_tls_handshake(c_prov, c_sess);
                if r > 0 {
                    c_done = true;
                } else if r == -1 {
                    interests[0] = silly_transport::READ;
                } else if r == -2 {
                    interests[0] = silly_transport::WRITE;
                } else {
                    return false;
                }
            }
            if !s_done {
                let r = silly_transport::silly_native_tls_handshake(s_prov, s_sess);
                if r > 0 {
                    s_done = true;
                } else if r == -1 {
                    interests[1] = silly_transport::READ;
                } else if r == -2 {
                    interests[1] = silly_transport::WRITE;
                } else {
                    return false;
                }
            }
            if c_done && s_done {
                return true;
            }
            let _ = silly_transport::poll(fds, interests, events, 50);
        }
        return false;
}

fn verify_roundtrip(listener: silly_transport::Descriptor, port: i32, server_ctx: i64,
    server_prov: i64, client: silly_tls::ClientDispatch) {
        var c_fd = connect_tcp(port);
        var s_fd = accept_tcp(listener);
        let c_sess = silly_transport::create_tls_session(client.provider, client.context, c_fd.fd);
        let s_sess = silly_transport::create_tls_session(server_prov, server_ctx, s_fd.fd);
        assert(c_sess != 0);
        assert(s_sess != 0);

        assert(pump_handshake(client.provider, c_sess, c_fd.fd, server_prov, s_sess, s_fd.fd));
        assert((silly_transport::silly_native_tls_protocol(client.provider, c_sess) & 3) == 2);

        let msg = "GET / HTTP/1.1\r\nHost: good.example.com\r\n\r\n";
        var written = 0;
        for turn in 32 {
            let w = silly_transport::silly_native_tls_write(client.provider, c_sess, msg[written..]);
            if w > 0 {
                written += w;
                if written == msg.len {
                    break;
                }
            } else {
                assert(w == -1 || w == -2);
            }
        }
        assert(written == msg.len);

        var buf: u8[128] = [0; 128];
        var got: u8[>..] = [];
        var fds: i32[1] = [s_fd.fd];
        const interests: i32[1] = [silly_transport::READ];
        var events: i32[1] = [0];
        for turn in 32 {
            let r = silly_transport::silly_native_tls_read(server_prov, s_sess, buf);
            if r > 0 {
                got.append(buf[..r]);
                if got.len == msg.len {
                    break;
                }
            } else {
                assert(r == -1 || r == -2);
                let _ = silly_transport::poll(fds, interests, events, 50);
            }
        }
        assert(got == msg);

        let shut = silly_transport::silly_native_tls_close(client.provider, c_sess);
        assert(shut > 0 || shut == -1 || shut == -2);

        silly_transport::silly_native_tls_release(client.provider, c_sess);
        silly_transport::silly_native_tls_release(server_prov, s_sess);
        assert(silly_transport::close(c_fd).status == silly_transport::IoStatus.Ready);
        assert(silly_transport::close(s_fd).status == silly_transport::IoStatus.Ready);
    }

fn::main() {
    let cert_pem = "-----BEGIN CERTIFICATE-----\nMIIBpTCCAUugAwIBAgIUYpbYT6ATL7gZ3VOuJpcbxX57ZGQwCgYIKoZIzj0EAwIw\nFDESMBAGA1UEAwwJbG9jYWxob3N0MB4XDTI2MTIxMjIwMzU0M1oXDTM2MTIwOTIw\nMzU0M1owFDESMBAGA1UEAwwJbG9jYWxob3N0MFkwEwYHKoZIzj0CAQYIKoZIzj0D\nAQcDQgAElQLqKrhnH1fn5juyGcP5cHDPrRFG23dOsH7xBJdFN7Becxrd7XY/TR0U\n38n2Z8ecJTcrN4d0rSV7QiHY5DS7/aN7MHkwHQYDVR0OBBYEFK5bBhEaP+UGKRlO\nhJxtYpm/vkXSMB8GA1UdIwQYMBaAFK5bBhEaP+UGKRlOhJxtYpm/vkXSMA8GA1Ud\nEwEB/wQFMAMBAf8wJgYDVR0RBB8wHYIJbG9jYWxob3N0ghBnb29kLmV4YW1wbGUu\nY29tMAoGCCqGSM49BAMCA0gAMEUCIQCLglUUFKltqFMghPZDWVIM5cIDWZObW77+\nUlx7TbLJhgIgDlMyrl925GBe6rU2yPZPIul2JVCjM0wQqS5Ibtpq7KU=\n-----END CERTIFICATE-----\n";
    let key_pem = "-----BEGIN PRIVATE KEY-----\nMIGHAgEAMBMGByqGSM49AgEGCCqGSM49AwEHBG0wawIBAQQgEaUxqEu5/Dpz4c9N\nHr2G579e32Ho0Fk3yWY3IA+J/jehRANCAASVAuoquGcfV+fmO7IZw/lwcM+tEUbb\nd06wfvEEl0U3sF5zGt3tdj9NHRTfyfZnx5wlNys3h3StJXtCIdjkNLv9\n-----END PRIVATE KEY-----\n";
    let cert_path = "/tmp/silly_client_tls_cert.pem";
    let key_path = "/tmp/silly_client_tls_key.pem";
    assert(write_file(cert_path, cert_pem));
    assert(write_file(key_path, key_pem));

    var server_ctx = silly_tls::prepare(cert_path, key_path);
    assert(server_ctx.handle != 0);
    let server_prov = silly_tls::dispatch();

    var listener = silly_transport::listen("127.0.0.1", 0, 8);
    assert(listener.status == silly_transport::IoStatus.Ready);
    let port_res = silly_transport::local_port(listener.descriptor);
    assert(port_res.status == silly_transport::IoStatus.Ready);
    let port = port_res.count as i32;

    let bad_ca = silly_tls::create_client_dispatch("good.example.com", "/tmp/nonexistent_ca.pem");
    assert(bad_ca.provider == 0);
    assert(bad_ca.context == 0);

    let verified = silly_tls::create_client_dispatch("good.example.com", cert_path);
    assert(verified.provider != 0);
    assert(verified.context != 0);
    client_tls_test::verify_roundtrip(listener.descriptor, port, server_ctx.handle, server_prov, verified);
    client_tls_test::verify_roundtrip(listener.descriptor, port, server_ctx.handle, server_prov, verified);
    silly_transport::silly_native_tls_context_release(verified.provider, verified.context);

    let mismatched = silly_tls::create_client_dispatch("bad.example.com", cert_path);
    assert(mismatched.provider != 0);
    assert(mismatched.context != 0);
    var c_fd = client_tls_test::connect_tcp(port);
    var s_fd = client_tls_test::accept_tcp(listener.descriptor);
    let c_sess = silly_transport::create_tls_session(mismatched.provider, mismatched.context, c_fd.fd);
    let s_sess = silly_transport::create_tls_session(server_prov, server_ctx.handle, s_fd.fd);
    assert(!client_tls_test::pump_handshake(mismatched.provider, c_sess, c_fd.fd, server_prov, s_sess, s_fd.fd));
    silly_transport::silly_native_tls_release(mismatched.provider, c_sess);
    silly_transport::silly_native_tls_release(server_prov, s_sess);
    assert(silly_transport::close(c_fd).status == silly_transport::IoStatus.Ready);
    assert(silly_transport::close(s_fd).status == silly_transport::IoStatus.Ready);
    silly_transport::silly_native_tls_context_release(mismatched.provider, mismatched.context);

    let skipped = silly_tls::create_client_dispatch("bad.example.com", "",
        silly_tls::ClientVerify.Skip);
    assert(skipped.provider != 0);
    assert(skipped.context != 0);
    client_tls_test::verify_roundtrip(listener.descriptor, port, server_ctx.handle, server_prov, skipped);
    silly_transport::silly_native_tls_context_release(skipped.provider, skipped.context);

    assert(silly_transport::close(listener.descriptor).status == silly_transport::IoStatus.Ready);
    silly_tls::free_context(server_ctx);
    assert(delete_file(cert_path));
    assert(delete_file(key_path));
    print("client tls tests passed");
}
