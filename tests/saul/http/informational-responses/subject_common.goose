namespace informational_subject;

import silly from "../../../..";

import std;

const HINTS: silly::HeaderView[1] = [silly::HeaderView {
        name: "Link",
        value: "</one>"
    }];
const EMPTY: silly::HeaderView[0] = [];
const FIRST_H1 = "HTTP/1.1 103 Early Hints\r\nLink: </one>\r\n\r\n";
const SECOND_H1 = "HTTP/1.1 102 Processing\r\n\r\n";
const FIRST_H2_BYTES = 15;
const SECOND_H2_BYTES = 6;

struct Outcome {
    count: i64 = 0,
    cancelled: bool = false,
}

fn observed(outcome: Outcome&, event: silly::ServerEvent) -> silly::HookResult {
    match event {
        TransferFinished finished => {
            outcome.count += 1;
            outcome.cancelled = finished.completion.transfer == silly::TransferOutcome.Cancelled;
        },
        _ => {
        },
    }
    return silly::HookResult.Ok;
}

struct Projection {
    generation: i64 = 0,
    target: silly::InformationalOutput = silly::InformationalOutput {
    },
    completed: i64 = 0,
    final_selected: i32 = 0,
    final_committed: bool = false,
    committed_status: i32 = 0,
    cancelled: bool = false,
    terminal: bool = false,
}

fn row(output: u8[>..]&, label: u8[:], action: u8[:], p: Projection) {
    format(output, label, "\t", action, "\t{\"status\":\"accepted\",\"state\":{\"generation\":", p.generation,
        ",\"eligible\":", p.target.eligible, ",\"accepted\":", p.target.used,
        ",\"blocks\":", p.target.blocks, ",\"acknowledged\":", p.target.sent,
        ",\"completed\":", p.completed, ",\"final_selected\":", p.final_selected,
        ",\"final_committed\":", p.final_committed, ",\"committed_status\":", p.committed_status,
        ",\"cancelled\":", p.cancelled,
        ",\"terminal\":", p.terminal);
    for index in 8 {
        format(output, ",\"end", index + 1, "\":", p.target.ends[index]);
    }
    output.append("}}\n");
}

fn start(output: u8[>..]&, p: Projection, protocol: i64, selector: i64, first_opt_out: i64) {
    row(output, "start", str("{\"name\":\"start\",\"args\":[", p.generation, ",", protocol, ",", selector,
        ",", first_opt_out, "]}"), p);
}

fn offer(output: u8[>..]&, p: Projection, generation: i64, status: i32, field_count: i64, bytes: i64) {
    row(output, "offer", str("{\"name\":\"offer\",\"args\":[", generation, ",", status, ",",
        field_count, ",true,", bytes, "]}"), p);
}

fn progress(output: u8[>..]&, label: u8[:], p: Projection, bytes: i64, final: bool = false) {
    row(output, label, str("{\"name\":\"", if final {
            "final_advance"
        } else {
            "advance"
        },
        "\",\"args\":[", p.generation, ",", bytes, "]}"), p);
}

fn generation_action(output: u8[>..]&, label: u8[:], p: Projection, action: u8[:]) {
    row(output, label, str("{\"name\":\"", action, "\",\"args\":[", p.generation, "]}"), p);
}

fn selected(output: u8[>..]&, p: Projection) {
    row(output, "select-final", str("{\"name\":\"select_final\",\"args\":[", p.generation, ",200]}"), p);
}

fn capture(socket: silly_transport::Descriptor, bytes: u8[>..]&, count: i64) {
    var buffer: u8[256] = [0; 256];
    var remaining = count;
    while remaining > 0 {
        let read = silly_transport::read(socket, buffer[..min(remaining, buffer.len)]);
        assert(read.status == silly_transport::IoStatus.Ready);
        assert(read.count > 0);
        bytes.append(buffer[..read.count]);
        remaining -= read.count;
    }
}

fn empty_socket(socket: silly_transport::Descriptor) {
    var buffer: u8[1] = [0];
    let read = silly_transport::read(socket, buffer);
    assert(read.status == silly_transport::IoStatus.WouldBlock);
}
