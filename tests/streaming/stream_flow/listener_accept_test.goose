import quill from "../../../vendors/quill";
import silly from "../../..";
import test_helpers from "../../support/shared";

import test_helpers.web.body_socket_fixture;

fn::main() {
    var listeners: silly_transport::Descriptor[2] = [silly_transport::Descriptor {
        }; 2];
    var ports: i32[2] = [0; 2];
    for index in listeners.len {
        let opened = silly_transport::listen("127.0.0.1", 0, 8);
        assert(opened.status == silly_transport::IoStatus.Ready);
        listeners[index] = opened.descriptor;
        let local = silly_transport::local_port(listeners[index]);
        assert(local.status == silly_transport::IoStatus.Ready);
        ports[index] = local.count as i32;
    }
    var clients: silly_transport::Descriptor[3] = [silly_transport::Descriptor {
        }; 3];
    for index in clients.len {
        let endpoint_index = if index == 2 {
            1
        } else {
            0
        };
        clients[index] = body_socket::connect(ports[endpoint_index]);
    }
    var connections: silly::Connection[2] = [silly::Connection {
        }; 2];
    var hooks = silly::HookState {
    };
    var bytes: u8[0] = [];
    var fds: i32[5] = [-1; 5];
    var interests: i32[5] = [0; 5];
    var events: i32[5] = [0; 5];
    var storage = silly::ServerStorage {
        connections: connections,
        input: bytes,
        head: bytes,
        body: bytes,
        request: bytes,
        staging: bytes,
        fds: fds,
        interests: interests,
        events: events,
        hooks: hooks,
        ..
    };
    let options = silly::ServerOptions {
        connections_max: 2,
        accepts_per_turn: 2,
        ..
    };
    silly::prepare_stream_listener_set(storage, listeners, false);
    let polled = silly_transport::poll(fds, interests, events, 1000);
    assert(polled.status == silly_transport::IoStatus.Ready);
    let accepted = silly::stream_accept_ready_set(storage, options, listeners, 0);
    assert(accepted.ok);
    for index in connections.len {
        let port = silly_transport::local_port(connections[index].socket);
        assert(port.status == silly_transport::IoStatus.Ready);
        assert(port.count == ports[index]);
        silly::release_connection(connections[index]);
    }
    assert(storage.listener_cursor == 0);
    for index in clients.len {
        silly_transport::close(clients[index]);
    }
    silly::close_server_listener_set(listeners);
}
