namespace proxy_protocol_subject;

import quill from "../../../../vendors/quill";
import silly from "../../../..";
import tls from "../../../../packages/tls";

import os;
import std;

import tls.tls;

fn peer_kind(addr: silly::PeerAddress) -> i64 {
    if addr.origin == silly::PeerOrigin.None {
        return 0;
    }
    if addr.origin == silly::PeerOrigin.OsPeer {
        return 1;
    }
    if addr.family == silly::PeerFamily.Unix {
        return 3;
    }
    return 2;
}

fn phase_code(connection: silly::Connection&) -> i64 {
    return match connection.phase {
        ProxyHeader => 1,
        Handshake => 2,
        Free => 4,
        _ => 3,
    };
}

fn project_state_phase(connection: silly::Connection&, phase: i64, proxy_enabled: bool, tls: bool,
    proxy_parsed: bool, tls_started: bool, http_started: bool, prefix_bio: bool,
    bytes_written: i64) -> u8[>..] {
    return str("{\"status\":\"accepted\",\"state\":{\"phase\":", phase,
        ",\"proxy_enabled\":", if proxy_enabled {
            "true"
        } else {
            "false"
        },
        ",\"tls\":", if tls {
            "true"
        } else {
            "false"
        },
        ",\"proxy_parsed\":", if proxy_parsed {
            "true"
        } else {
            "false"
        },
        ",\"tls_started\":", if tls_started {
            "true"
        } else {
            "false"
        },
        ",\"http_started\":", if http_started {
            "true"
        } else {
            "false"
        },
        ",\"prefix_bio\":", if prefix_bio {
            "true"
        } else {
            "false"
        },
        ",\"actual_peer\":", peer_kind(connection.actual_peer_addr),
        ",\"client_peer\":", peer_kind(connection.client_addr),
        ",\"bytes_written\":", bytes_written, "}}");
}

fn project_state(connection: silly::Connection&, proxy_enabled: bool, tls: bool,
    proxy_parsed: bool, tls_started: bool, http_started: bool, prefix_bio: bool,
    bytes_written: i64) -> u8[>..] {
    return project_state_phase(connection, phase_code(connection), proxy_enabled, tls,
        proxy_parsed, tls_started, http_started, prefix_bio, bytes_written);
}

fn append_row(out: u8[>..]&, label: const u8[:], action: const u8[:], state: const u8[:]) {
    out.append(label);
    out.push('\t');
    out.append(action);
    out.push('\t');
    out.append(state);
    out.push('\n');
}

fn connect_pair_tcp() -> silly_transport::Descriptor, silly_transport::Descriptor, silly_transport::Descriptor {
    var listener = silly_transport::listen("127.0.0.1", 0, 8);
    assert(listener.status == silly_transport::IoStatus.Ready);
    let port = silly_transport::local_port(listener.descriptor).count as i32;
    let conn = silly_transport::connect("127.0.0.1", port);
    var client = conn.descriptor;
    if conn.status == silly_transport::IoStatus.WouldBlock {
        var fds: i32[1] = [client.fd];
        var interests: i32[1] = [silly_transport::WRITE];
        var events: i32[1] = [0];
        let _p = silly_transport::poll(fds, interests, events, 1000);
        let _f = silly_transport::finish_connect(client);
    }
    var accepted = silly_transport::accept(listener.descriptor);
    if accepted.status == silly_transport::IoStatus.WouldBlock {
        var fds: i32[1] = [listener.descriptor.fd];
        var interests: i32[1] = [silly_transport::READ];
        var events: i32[1] = [0];
        let _p = silly_transport::poll(fds, interests, events, 1000);
        accepted = silly_transport::accept(listener.descriptor);
    }
    assert(accepted.status == silly_transport::IoStatus.Ready);
    return listener.descriptor, accepted.descriptor, client;
}

fn trace_case(out: u8[>..]&, label: const u8[:], proxy_enabled: bool, tls_ctx: i64,
    wire_bytes: const u8[:], expect_outcome: i64, expected_asserted: i64, has_trailing: bool) {
    var listener, server_sock, client_sock = connect_pair_tcp();
    var options = silly::ServerOptions {
        port: 0,
        connections_max: 1,
        buffer_bytes_max: 1024 * 1024,
        work_bytes_per_turn: 4096,
        accepts_per_turn: 1,
        handshakes_max: 1,
        poll_timeout_ms: 10,
        ..
    };
    let tls = tls_ctx != 0;
    silly::configure_listener(options, 0, silly::ListenerConfig {
            protocols: silly::ListenerProtocols.Http1,
            tls_provider: if tls {
                silly_tls::dispatch()
            } else {
                0
            },
            tls_context: tls_ctx,
            proxy_protocol: proxy_enabled,
        });
    var hooks = silly::HookState {
    };
    var connections: silly::Connection[1] = [silly::Connection {
        }];
    var staging: u8[4096] = [0; 4096];
    var input: u8[4096] = [0; 4096];
    var head: u8[4096] = [0; 4096];
    var body: u8[4096] = [0; 4096];
    var request: u8[4096] = [0; 4096];
    var fds: i32[3] = [-1; 3];
    var interests: i32[3] = [0; 3];
    var events: i32[3] = [0; 3];
    var storage = silly::ServerStorage {
        connections: connections,
        staging: staging,
        input: input,
        head: head,
        body: body,
        request: request,
        hooks: hooks,
        fds: fds,
        interests: interests,
        events: events,
        ..
    };
    append_row(out, "init", "[]",
        project_state_phase(storage.connections[0], 0, false, false, false, false, false, false, 0));

    silly::install_accepted_connection(storage.connections, 0, server_sock, options, 100, null, 0);
    let conn .= storage.connections[0];
    if proxy_enabled {
        conn.actual_peer_addr = silly::capture_os_peer(conn.socket);
    }
    append_row(out, if !proxy_enabled {
            label
        } else {
            "accept"
        },
        str("{\"name\":\"accept\",\"args\":[", proxy_enabled, ",", tls, ",1]}"),
        project_state(conn, proxy_enabled, tls, false, false, false, false, 0));

    if proxy_enabled {
        if wire_bytes.len > 0 {
            let _w = silly_transport::write_parts(client_sock, wire_bytes, "");
        } else {
            let _c = silly_transport::close(client_sock);
        }
        var fds: i32[1] = [conn.socket.fd];
        var interests: i32[1] = [silly_transport::READ];
        var events: i32[1] = [0];
        let _p = silly_transport::poll(fds, interests, events, 500);
        let ok = silly::service_proxy_header(storage, options, 0, storage.staging, 105);
        let parsed_ok = ok && conn.phase != silly::ConnectionPhase.Free;
        let prefix_bio = parsed_ok && tls && has_trailing;
        append_row(out, label,
            str("{\"name\":\"feed_proxy\",\"args\":[", expect_outcome, ",", expected_asserted, ",",
            has_trailing, "]}"),
            project_state(conn, proxy_enabled, tls, parsed_ok, false, false, prefix_bio, 0));
    }

    silly::release_connection(conn);
    let _cc = silly_transport::close(client_sock);
    let _cl = silly_transport::close(listener);
}
