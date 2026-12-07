namespace h2_windows_test;

import quill from "../../../vendors/quill";
import silly from "../../..";

fn::main() {
    var connection = silly::H2Window {
    };
    var first = silly::H2Window {
    };
    var second = silly::H2Window {
    };
    assert(silly::h2_reserve_data(connection, first, 16384));
    assert(silly::h2_window_rebase(first, 65535, 8192));
    assert(first.send == -8192);
    assert(silly::h2_data_credit(connection, first, 4096, 16384) == 0);
    assert(silly::h2_reserve_data(connection, second, 16384));
    assert(silly::h2_window_update(first, 8192));
    assert(silly::h2_data_credit(connection, first, 4096, 16384) == 0);
    assert(silly::h2_window_update(first, 4096));
    assert(silly::h2_reserve_data(connection, first, 4096));
    assert(silly::h2_receive_connection_data(connection, 16384));
    assert(silly::h2_release_receive(connection, 16384));
    assert(connection.receive == 65535);
    var stream = silly::H2StreamSlot {
        key: silly::H2StreamKey {
            stream_id: 3,
            ..
        },
        phase: silly::H2StreamPhase.Open,
        ..
    };
    var offer = silly::H2WriteOffer {
    };
    assert(silly::h2_offer_data(offer, connection, stream, "hello", true));
    let remaining = connection.send;
    assert(silly::h2_offer_progress(offer, 7) == 0);
    assert(!silly::h2_offer_data(offer, connection, stream, "hello", true));
    assert(silly::h2_offer_progress(offer, 0) == 0);
    assert(silly::h2_offer_progress(offer, 5) == 3);
    assert(silly::h2_offer_progress(offer, 2) == 2);
    assert(connection.send == remaining);
    assert(silly::h2_offer_empty(offer));
    stream.window.send = -100;
    connection.send = 0;
    assert(silly::h2_offer_data(offer, connection, stream, "", true));
    assert(offer.length == 9);
    assert(silly::h2_offer_progress(offer, 9) == 0);
    assert(stream.window.send == -100);
    assert(connection.send == 0);
}
