namespace generation_channel;

import silly from "../../../..";

import std;

import silly.src.streaming.stream_flow.admission;

fn readable(channel: silly_transport::Descriptor) -> bool {
    var events: i32[1] = [0];
    let polled = silly_transport::poll([channel.fd], [silly_transport::READ], events, 0);
    assert(polled.status == silly_transport::IoStatus.Ready);
    return events[0] != 0;
}

fn gate_code(gate: silly::StreamAdmission) -> i64 {
    return match gate {
        Waiting => 0,
        Accepting => 1,
        Paused => 2,
        Draining => 3,
        Invalid => 4,
    };
}

fn trace(data: u8[>..]&, commands: const u8[:]) {
    var current = silly_transport::wake_pair();
    var foreign = silly_transport::wake_pair();
    assert(current.status == silly_transport::IoStatus.Ready);
    assert(foreign.status == silly_transport::IoStatus.Ready);
    defer silly_transport::close(current.reader);
    defer silly_transport::close(foreign.reader);
    defer silly_transport::close(foreign.writer);
    var gate = silly::StreamAdmission.Waiting;
    format(data, "init\t[]\t{\"status\":\"accepted\",\"state\":{\"gate\":0,\"acknowledgement\":0}}\n");
    for index in commands.len {
        let own = commands[index] != 'F';
        var command = commands[index];
        if !own {
            command = 'G';
        }
        if command == 'E' {
            command = 0;
            assert(silly_transport::close(current.writer).status == silly_transport::IoStatus.Ready);
        } else {
            var bytes: u8[1] = [command];
            let destination = if own {
                current.writer
            } else {
                foreign.writer
            };
            let sent = silly_transport::write_parts(destination, bytes, "");
            assert(sent.status == silly_transport::IoStatus.Ready);
            assert(sent.count == 1);
        }
        if readable(current.reader) {
            gate = silly::receive_stream_admission(current.reader, gate);
        }
        var acknowledgement: i64 = 0;
        if current.writer.fd >= 0 && readable(current.writer) {
            var reply: u8[1] = [0];
            let received = silly_transport::read(current.writer, reply);
            assert(received.status == silly_transport::IoStatus.Ready);
            assert(received.count == 1);
            acknowledgement = reply[0];
        }
        let label = if own {
            "command"
        } else {
            "stale_channel"
        };
        format(data, label, "\t{\"name\":\"deliver\",\"args\":[", own, ",", command as i64,
            "]}\t{\"status\":\"accepted\",\"state\":{\"gate\":", gate_code(gate),
            ",\"acknowledgement\":", acknowledgement, "}}\n");
    }
    if current.writer.fd >= 0 {
        assert(silly_transport::close(current.writer).status == silly_transport::IoStatus.Ready);
    }
}
