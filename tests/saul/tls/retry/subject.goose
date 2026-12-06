namespace tls_retry_subject;

import silly from "../../../..";

fn snapshot(connection: silly::Connection&, cursor: silly::WireCursor&, initial: bool) -> u8[>..] {
    let position = cursor.prefix_sent + cursor.payload_sent + cursor.suffix_sent;
    let phase = if connection.phase == silly::ConnectionPhase.Free {
        3
    } else if connection.tls_operation == 2 {
        if connection.tls_want != 0 && !connection.tls_ready {
            2
        } else {
            1
        }
    } else {
        0
    };
    return str("{\"status\":\"accepted\",\"state\":{\"identity\":", if initial {
            0
        } else {
            connection.tls_write_identity
        },
        ",\"start\":", if initial {
            position
        } else {
            connection.tls_write_start
        },
        ",\"length\":", if initial {
            0
        } else {
            connection.tls_write_frozen_len
        },
        ",\"cursor\":", position, ",\"phase\":", phase, ",\"direction\":",
        if phase == 2 {
            connection.tls_want
        } else {
            0
        }, ",\"ended\":", phase == 3, "}}");
}
