import chunk_body_binding from "../../http/chunk-body";
import framing_fields_binding from "../../http/framing-fields";
import quill from "../../../../vendors/quill";
import request_head_binding from "../../http/request-head";
import saul from "../../../../../saul.goose";
import silly from "../../../..";

import os;
import std;

struct HeadInput {
    version: bool,
    hosts: i64,
    fixed: bool,
    length: i64,
    chunked: bool,
}

struct TokenInput {
    name: const u8[:],
    args: const u8[:],
    wire: const u8[:],
    owned: i64,
    split: i64,
}

fn bundle_for(name: const u8[:]) -> i64 {
    var laws: u8[>..] = [];
    var proof: u8[>..] = [];
    let directory = if name == "ChunkBody" {
        "http/chunk-body"
    } else {
        "http/request-head"
    };
    let laws_name = str(directory, "/", name, ".laws.saul");
    let proof_name = str(directory, "/", name, ".proof.saul");
    assert(read_file(str("laws/", laws_name), laws));
    assert(read_file(str("proofs/", proof_name), proof));
    var config = saul::Configuration {
        machine: name,
        laws_name: laws_name,
        laws: laws,
        has_proof: true,
        proof_name: proof_name,
        proof: proof
    };
    var reply: u8[>..] = [];
    let bundle, code = saul::open(config, reply);
    if code != 0 {
        print(reply);
        assert(false);
    }
    return bundle;
}

fn matched(ok: bool, reply: const u8[:], verdict: bool) {
    if !ok || saul::reply_status(reply, verdict) != 0 {
        print(reply);
        assert(false);
    }
}

fn start(bundle: i64, machine: const u8[:], initial: const u8[:]) -> i64 {
    let replay = saul::replay_start(bundle, machine);
    assert(replay != 0);
    var reply: u8[>..] = [];
    let begun = saul::replay_begin_init(replay, "[]", reply);
    matched(begun, reply, false);
    reply.clear();
    let done = saul::replay_finish_init(replay, initial, reply);
    matched(done, reply, true);
    return replay;
}

fn compare(replay: i64, name: const u8[:], args: const u8[:], observation: const u8[:]) {
    var reply: u8[>..] = [];
    let begun = saul::replay_begin_action(replay, str("{\"name\":\"", name, "\",\"args\":", args, "}"), reply);
    matched(begun, reply, false);
    reply.clear();
    let done = saul::replay_finish_action(replay, observation, reply);
    matched(done, reply, true);
}

fn chunk_snapshot(reader: silly::BodyReader&, emitted: i64 = 256) -> u8[>..] {
    var stage = 0;
    if reader.status == silly::BodyStatus.Complete {
        stage = 4;
    } else if reader.status == silly::BodyStatus.BadFraming {
        stage = 5;
    } else if reader.status == silly::BodyStatus.Truncated {
        stage = 6;
    } else {
        assert(reader.status == silly::BodyStatus.NeedInput);
        match reader.phase {
            Data => {
                stage = 1;
            },
            DataCR => {
                stage = 2;
            },
            Trailer => {
                stage = 3;
            },
            Size => {
            },
            _ => {
                assert(false);
            },
        }
    }
    let wire_bytes = reader.decoded_bytes + reader.overhead_bytes;
    return str(
        "{\"status\":\"accepted\",\"state\":{\"stage\":", stage,
        ",\"emitted\":", emitted,
        ",\"wire_bytes\":", wire_bytes,
        ",\"remaining\":", reader.remaining,
        ",\"decoded\":", reader.decoded_bytes, "}}");
}

fn token(replay: i64, reader: silly::BodyReader&, input: TokenInput) {
    let cut = min(input.owned, input.split);
    var output: u8[64] = [0; 64];
    let first = silly::read_body(reader, input.wire[..cut], output, 64);
    assert(first.consumed == cut);
    let second = silly::read_body(reader, input.wire[cut..], output[first.produced..], 64);
    assert(second.consumed == input.owned - cut);
    assert(second.status == reader.status);
    let produced = first.produced + second.produced;
    if input.name == "data" {
        assert(output[..produced] == input.wire[..input.owned]);
    } else {
        assert(produced == 0);
    }
    compare(replay, input.name, input.args, chunk_snapshot(reader, if produced == 1 {
            output[0] as! i64
        } else {
            256
        }));
}

fn chunk_prefix(replay: i64, reader: silly::BodyReader&, split: i64) {
    token(replay, reader, TokenInput {
            name: "size",
            args: "[2,7]",
            wire: "2;x=y\r\n",
            owned: 7,
            split: split,
        });
    token(replay, reader, TokenInput {
            name: "data",
            args: "[0]",
            wire: "\x00",
            owned: 1,
            split: split,
        });
}

fn chunk_tail(replay: i64, reader: silly::BodyReader&, split: i64, scenario: i64) {
    if scenario != 1 {
        token(replay, reader, TokenInput {
                name: "data",
                args: "[255]",
                wire: "\xff",
                owned: 1,
                split: split,
            });
        if scenario == 2 {
            token(replay, reader, TokenInput {
                    name: "invalid",
                    args: "[1]",
                    wire: "!NEXT",
                    owned: 1,
                    split: split,
                });
        } else {
            chunk_tail_sequence(replay, reader, split, scenario);
        }
    }
}

fn chunk_tail_sequence(replay: i64, reader: silly::BodyReader&, split: i64, scenario: i64) {
    token(replay, reader, TokenInput {
            name: "separator",
            args: "[]",
            wire: "\r\n",
            owned: 2,
            split: split,
        });
    token(replay, reader, TokenInput {
            name: "size",
            args: "[1,3]",
            wire: "1\r\n",
            owned: 3,
            split: split,
        });
    token(replay, reader, TokenInput {
            name: "data",
            args: "[122]",
            wire: "z",
            owned: 1,
            split: split,
        });
    token(replay, reader, TokenInput {
            name: "separator",
            args: "[]",
            wire: "\r\n",
            owned: 2,
            split: split,
        });
    token(replay, reader, TokenInput {
            name: "size",
            args: "[0,4]",
            wire: "00\r\n",
            owned: 4,
            split: split,
        });
    if scenario == 3 {
        token(replay, reader, TokenInput {
                name: "invalid",
                args: "[9]",
                wire: "Host: x\r\nNEXT",
                owned: 9,
                split: split,
            });
    } else {
        chunk_trailer(replay, reader, split);
    }
}

fn chunk_trailer(replay: i64, reader: silly::BodyReader&, split: i64) {
    token(replay, reader, TokenInput {
            name: "trailer",
            args: "[10]",
            wire: "X-T: yes\r\n",
            owned: 10,
            split: split,
        });
    token(replay, reader, TokenInput {
            name: "blank",
            args: "[]",
            wire: "\r\nNEXT",
            owned: 2,
            split: split,
        });
}

fn chunks(bundle: i64, split: i64, scenario: i64) {
    var reader = silly::new_body_reader(silly::BodyFraming.Chunked, 0, silly::BodyLimits {
        });
    let r = start(bundle, "ChunkBody", chunk_snapshot(reader));
    defer saul::replay_free(r);
    chunk_prefix(r, reader, split);
    chunk_tail(r, reader, split, scenario);
    silly::finish_body(reader);
    compare(r, "eof", "[]", chunk_snapshot(reader));
    token(r, reader, TokenInput {
            name: "invalid",
            args: "[0]",
            wire: "NEXT",
            owned: 0,
            split: split,
        });
}

fn head_snapshot(decision: i64, length: i64) -> u8[>..] {
    return str("{\"status\":\"accepted\",\"state\":{\"decision\":", decision, ",\"length\":", length, "}}");
}

fn head(r: i64, input: HeadInput) {
    var wire = str("POST / HTTP/1.", if input.version {
            "1"
        } else {
            "0"
        }, "\r\n");
    for i in input.hosts {
        wire.append("Host: example.org\r\n");
    }
    if input.fixed {
        wire.append(str("Content-Length: ", input.length, "\r\n"));
    }
    if input.chunked {
        wire.append("Transfer-Encoding: chunked\r\n");
    }
    wire.append("\r\n");
    let boundary = wire.len;
    wire.append("NEXT");
    for cut in 0..(wire.len + 1) {
        var scan = silly::HeadScan {
        };
        let result = silly::scan_head(scan, wire[..cut], silly::Limits {
            });
        if cut < boundary {
            assert(result == silly::HeadResult.NeedMore);
        } else {
            assert(result == silly::HeadResult.Complete);
        }
        assert(silly::scan_head(scan, wire, silly::Limits {
            }) == silly::HeadResult.Complete);
        assert(scan.head_bytes == boundary);
        assert(scan.checked_bytes == boundary);
    }
    var fields: silly::HeaderView[>..] = [];
    let parsed = silly::parse_head(wire, fields, silly::Limits {
        });
    var decision = 3;
    if parsed.result == silly::HeadResult.Complete {
        assert(parsed.head_bytes == boundary);
        match parsed.framing {
            None => {
                decision = 0;
            },
            Fixed => {
                decision = 1;
            },
            Chunked => {
                decision = 2;
            },
        }
    } else {
        assert(parsed.result == silly::HeadResult.BadRequest);
        assert(fields.len == 0);
    }
    compare(r, "parse", str("[", input.version, ",", input.hosts, ",", input.fixed, ",",
        input.length, ",", input.chunked, "]"),
        head_snapshot(decision, parsed.content_length));
}

fn composed_request() {
    let head_wire = "POST / HTTP/1.1\r\nHost: local\r\nTransfer-Encoding: chunked\r\n\r\n";
    let body_wire = "2\r\nA\x00\r\n1\r\nB\r\n0\r\nX-T: yes\r\n\r\n";
    let next = "GET /next HTTP/1.0\r\n\r\n";
    let wire = str(head_wire, body_wire, next);
    var fields: silly::HeaderView[>..] = [];
    let parsed = silly::parse_head(wire, fields, silly::Limits {
        });
    assert(parsed.result == silly::HeadResult.Complete);
    assert(parsed.head_bytes == head_wire.len);
    let input = wire[parsed.head_bytes..];
    for cut in 0..(input.len + 1) {
        var reader = silly::new_body_reader(parsed.framing, parsed.content_length, silly::BodyLimits {
            });
        var output: u8[64] = [0; 64];
        let first = silly::read_body(reader, input[..cut], output, 128);
        assert(first.consumed == min(cut, body_wire.len));
        let second = silly::read_body(reader, input[first.consumed..], output[first.produced..], 128);
        assert(second.status == silly::BodyStatus.Complete);
        assert(output[..first.produced + second.produced] == "A\x00B");
        let suffix = input[first.consumed + second.consumed..];
        assert(suffix == next);
        var next_fields: silly::HeaderView[>..] = [];
        let following = silly::parse_head(suffix, next_fields, silly::Limits {
            });
        assert(following.result == silly::HeadResult.Complete);
        assert(following.target == "/next");
    }
}

fn canonical_http_bindings() {
    assert(chunk_body_binding::complete("0\r\n\r\n", ""));
    assert(chunk_body_binding::complete("1\r\na\r\n0\r\n\r\n", "a"));
    assert(chunk_body_binding::malformed("1\r\na!", 5));
    assert(chunk_body_binding::truncated("2\r\na", "a"));
    assert(framing_fields_binding::fixed("003", 3));
    assert(framing_fields_binding::fixed("3, 3", 3));
    assert(framing_fields_binding::chunked("chunked"));
    assert(framing_fields_binding::rejected(
        "Content-Length: 3\r\nTransfer-Encoding: chunked\r\n",
        silly::HeadResult.BadRequest
        ));
    assert(request_head_binding::is_bad(request_head_binding::RequestInput {
            http11: true,
            hosts: 0,
            fixed: false,
            length: 0,
            chunked: false,
        }));
    assert(request_head_binding::is_decision(request_head_binding::RequestInput {
            http11: true,
            hosts: 1,
            fixed: true,
            length: 3,
            chunked: false,
        }, silly::BodyFraming.Fixed, 3));
}

fn main() {
    canonical_http_bindings();
    let chunk_bundle = bundle_for("ChunkBody");
    defer saul::bundle_free(chunk_bundle);
    for scenario in 0..4 {
        for split in 0..11 {
            chunks(chunk_bundle, split, scenario);
        }
    }
    let head_bundle = bundle_for("RequestHead");
    defer saul::bundle_free(head_bundle);
    let r = start(head_bundle, "RequestHead", head_snapshot(0, 0));
    defer saul::replay_free(r);
    for version in[false, true] {
        for hosts in 0..3 {
            for fixed in[false, true] {
                for chunked in[false, true] {
                    for length in[0, 3, 9223372036854775807] {
                        head(r, HeadInput {
                                version: version,
                                hosts: hosts,
                                fixed: fixed,
                                length: length,
                                chunked: chunked,
                            });
                    }
                }
            }
        }
    }
    composed_request();
    print("ChunkBody: 44 traces matched; RequestHead: 72 framing decisions matched");
}
