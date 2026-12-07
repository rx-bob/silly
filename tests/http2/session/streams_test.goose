namespace h2_streams_test;

import quill from "../../../vendors/quill";
import silly from "../../..";

fn::main() {
    var owner = silly::H2StreamOwner {
    };
    var connection = silly::H2StreamConnection {
    };
    let first = silly::h2_stream_open(owner, connection, 1, 1, 1);
    let second = silly::h2_stream_open(owner, connection, 1, 1, 3);
    assert(owner.active == 2);
    assert(silly::h2_stream_current(owner, first));
    assert(!silly::h2_stream_end(owner, connection, second, true));
    assert(silly::h2_stream_end(owner, connection, second, false));
    assert(silly::h2_stream_current(owner, first));
    let third = silly::h2_stream_open(owner, connection, 1, 1, 5);
    assert(third.slot == second.slot);
    assert(!silly::h2_stream_release(owner, connection, second));
    assert(silly::h2_stream_release(owner, connection, third));
    assert(silly::h2_stream_release(owner, connection, first));
    assert(owner.active == 0);
    assert(connection.highest == 5);
    var replacement = silly::H2StreamConnection {
    };
    let new_key = silly::h2_stream_open(owner, replacement, 1, 2, 1);
    assert(silly::h2_stream_current(owner, new_key));
    assert(!silly::h2_stream_release(owner, replacement, first));
    assert(silly::h2_stream_release(owner, replacement, new_key));

    var options = silly::ServerOptions {
        protocols: silly::ListenerProtocols.Http1AndHttp2 {
        },
        ..
    };
    assert(silly::valid_server_options(options));
    options.buffer_bytes_max = 280 * 1024 * 1024;
    assert(!silly::valid_server_options(options));
    options.protocols = silly::ListenerProtocols.Http1;
    assert(silly::valid_server_options(options));
    assert(!silly::server_http2_enabled(options));
}
