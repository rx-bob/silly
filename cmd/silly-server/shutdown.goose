namespace standalone;

import quill from "../../vendors/quill";
import silly from "../..";

import std;

struct WatchResult {
    ok: bool
}

thread_fn watch_shutdown(token: i64, stop_fd: i32, wake_fd: i32) {
    var stop = silly_transport::Descriptor {
        fd: stop_fd
    };
    var wake = silly_transport::Descriptor {
        fd: wake_fd
    };
    var events: i32[1] = [0];
    var ok = true;
    while true {
        let pending = silly_transport::poll([stop.fd], [silly_transport::READ], events, 50);
        if pending.status == silly_transport::IoStatus.Interrupted {
            continue;
        }
        if pending.status != silly_transport::IoStatus.Ready {
            ok = false;
            break;
        }
        if events[0] != 0 {
            break;
        }
        if silly::shutdown_signal_requested(token) {
            let result = silly_transport::notify(wake);
            if result.status == silly_transport::IoStatus.Interrupted {
                continue;
            }
            ok = result.status == silly_transport::IoStatus.Ready || result.status == silly_transport::IoStatus.Closed;
            break;
        }
    }
    let closed_stop = silly_transport::close(stop);
    let closed_wake = silly_transport::close(wake);
    let closed = closed_stop.status == silly_transport::IoStatus.Ready
        && closed_wake.status == silly_transport::IoStatus.Ready;
    qput(WatchResult {
            ok: ok && closed
        });
}
