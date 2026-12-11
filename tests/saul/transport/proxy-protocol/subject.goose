namespace proxy_protocol_subject;

import quill from "../../../../vendors/quill";
import silly from "../../../..";
import tls from "../../../../packages/tls";

import os;
import std;

import tls.tls;

struct ProjectedFlags {
    phase: i64,
    proxy_enabled: bool,
    tls: bool,
    proxy_parsed: bool,
    tls_started: bool,
    http_started: bool,
    prefix_bio: bool,
    bytes_written: i64,
}

struct TraceCase {
    label: const u8[:],
    proxy_enabled: bool,
    tls_ctx: i64,
    wire_bytes: const u8[:],
    expect_outcome: i64,
    expected_asserted: i64,
    has_trailing: bool,
}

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

fn project_state(connection: silly::Connection&, flags: ProjectedFlags) -> u8[>..] {
    return str("{\"status\":\"accepted\",\"state\":{\"phase\":", flags.phase,
        ",\"proxy_enabled\":", if flags.proxy_enabled {
            "true"
        } else {
            "false"
        },
        ",\"tls\":", if flags.tls {
            "true"
        } else {
            "false"
        },
        ",\"proxy_parsed\":", if flags.proxy_parsed {
            "true"
        } else {
            "false"
        },
        ",\"tls_started\":", if flags.tls_started {
            "true"
        } else {
            "false"
        },
        ",\"http_started\":", if flags.http_started {
            "true"
        } else {
            "false"
        },
        ",\"prefix_bio\":", if flags.prefix_bio {
            "true"
        } else {
            "false"
        },
        ",\"actual_peer\":", peer_kind(connection.actual_peer_addr),
        ",\"client_peer\":", peer_kind(connection.client_addr),
        ",\"bytes_written\":", flags.bytes_written, "}}");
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
        let _ = silly_transport::poll(fds, interests, events, 1000);
        let _ = silly_transport::finish_connect(client);
    }
    var accepted = silly_transport::accept(listener.descriptor);
    if accepted.status == silly_transport::IoStatus.WouldBlock {
        var fds: i32[1] = [listener.descriptor.fd];
        var interests: i32[1] = [silly_transport::READ];
        var events: i32[1] = [0];
        let _ = silly_transport::poll(fds, interests, events, 1000);
        accepted = silly_transport::accept(listener.descriptor);
    }
    assert(accepted.status == silly_transport::IoStatus.Ready);
    return listener.descriptor, accepted.descriptor, client;
}

fn make_options(tls_ctx: i64, proxy_enabled: bool) -> silly::ServerOptions {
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
    silly::configure_listener(options, 0, silly::ListenerConfig {
            protocols: silly::ListenerProtocols.Http1,
            tls_provider: if tls_ctx != 0 {
                silly_tls::dispatch()
            } else {
                0
            },
            tls_context: tls_ctx,
            proxy_protocol: proxy_enabled,
        });
    return options;
}

fn feed_and_record(out: u8[>..]&, storage: silly::ServerStorage&, options: silly::ServerOptions,
    client_sock: silly_transport::Descriptor&, item: TraceCase) {
    let conn .= storage.connections[0];
    let tls = item.tls_ctx != 0;
    if item.wire_bytes.len > 0 {
        let _ = silly_transport::write_parts(client_sock, item.wire_bytes, "");
    } else {
        let _ = silly_transport::close(client_sock);
    }
    var pfds: i32[1] = [conn.socket.fd];
    var pinterests: i32[1] = [silly_transport::READ];
    var pevents: i32[1] = [0];
    let _ = silly_transport::poll(pfds, pinterests, pevents, 500);
    let ok = silly::service_proxy_header(storage, options, 0, storage.staging, 105);
    let parsed_ok = ok && conn.phase != silly::ConnectionPhase.Free;
    append_row(out, item.label,
        str("{\"name\":\"feed_proxy\",\"args\":[", item.expect_outcome, ",", item.expected_asserted, ",",
        item.has_trailing, "]}"),
        project_state(conn, ProjectedFlags {
            phase: phase_code(conn),
            proxy_enabled: item.proxy_enabled,
            tls: tls,
            proxy_parsed: parsed_ok,
            tls_started: false,
            http_started: false,
            prefix_bio: parsed_ok && tls && item.has_trailing,
            bytes_written: 0,
        }));
}

fn accept_and_record(out: u8[>..]&, storage: silly::ServerStorage&, options: silly::ServerOptions,
    server_sock: silly_transport::Descriptor, item: TraceCase) {
    let tls = item.tls_ctx != 0;
    append_row(out, "init", "[]", project_state(storage.connections[0], ProjectedFlags {
            phase: 0,
            proxy_enabled: false,
            tls: false,
            proxy_parsed: false,
            tls_started: false,
            http_started: false,
            prefix_bio: false,
            bytes_written: 0,
        }));

    silly::install_accepted_connection(storage.connections, silly::AcceptedSocket {
            index: 0,
            descriptor: server_sock,
            now: 100,
            listener_id: 0,
        }, options, null);
    let conn .= storage.connections[0];
    if item.proxy_enabled {
        conn.actual_peer_addr = silly::capture_os_peer(conn.socket);
    }
    append_row(out, if !item.proxy_enabled {
            item.label
        } else {
            "accept"
        },
        str("{\"name\":\"accept\",\"args\":[", item.proxy_enabled, ",", tls, ",1]}"),
        project_state(conn, ProjectedFlags {
            phase: phase_code(conn),
            proxy_enabled: item.proxy_enabled,
            tls: tls,
            proxy_parsed: false,
            tls_started: false,
            http_started: false,
            prefix_bio: false,
            bytes_written: 0,
        }));
}

fn trace_case(out: u8[>..]&, item: TraceCase) {
    var listener, server_sock, client_sock = connect_pair_tcp();
    var options = make_options(item.tls_ctx, item.proxy_enabled);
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
    accept_and_record(out, storage, options, server_sock, item);
    if item.proxy_enabled {
        feed_and_record(out, storage, options, client_sock, item);
    }
    silly::release_connection(storage.connections[0]);
    let _ = silly_transport::close(client_sock);
    let _ = silly_transport::close(listener);
}
