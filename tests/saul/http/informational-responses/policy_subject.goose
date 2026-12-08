namespace informational_subject;

import silly from "../../../..";

import std;

import.subject_common;

const OPT_ONE = [silly::HeaderView {
        name: "no-EARLY-hints",
        value: " 1\t"
    }];
const OPT_ZERO = [silly::HeaderView {
        name: "No-Early-Hints",
        value: "0"
    }];
const OPT_ZERO_ONE = [silly::HeaderView {
        name: "No-Early-Hints",
        value: "01"
    }];
const OPT_FIRST_ZERO = [silly::HeaderView {
        name: "No-Early-Hints",
        value: "0"
    },
    silly::HeaderView {
        name: "no-early-hints",
        value: "1"
    }];
const OPT_FIRST_ONE = [silly::HeaderView {
        name: "No-Early-Hints",
        value: "1"
    },
    silly::HeaderView {
        name: "no-early-hints",
        value: "0"
    }];

fn policy_case(output: u8[>..]&, protocol: i64, selector: i64, headers: silly::HeaderView[:],
    first_opt_out: i64, expected: bool) {
    row(output, "init", "[]", Projection {
        });
    var bytes: u8[512] = [0; 512];
    var target = silly::InformationalOutput {
        cap: bytes.len,
        policy: match selector {
            0 => silly::SendInformational.ExceptH1,
            1 => silly::SendInformational.All,
            _ => silly::SendInformational.None,
        },
        minor: if protocol == 0 {
            0
        } else {
            1
        },
        http2: protocol == 2,
        peer_limit: 4096,
        ..
    };
    let request = silly::Request {
        method: "GET",
        target: "/",
        headers: headers,
        ..
    };
    silly::check_informational_eligibility(target, request);
    assert(target.eligible == expected);
    start(output, Projection {
            generation: 1,
            target: target,
            ..
        }, protocol, selector, first_opt_out);
    {
        var planned = silly::InformationalOffer {
            state: target,
            bytes: bytes
        };
        let result = silly::publish_informational(planned, 103, HINTS, 128);
        let expected_result = if expected {
            silly::InformationalResult.Accepted
        } else {
            silly::InformationalResult.Suppressed
        };
        assert(result == expected_result);
    }
    offer(output, Projection {
            generation: 1,
            target: target,
            ..
        }, 1, 103, 1,
        if protocol == 2 {
            FIRST_H2_BYTES
        } else {
            FIRST_H1.len
        });
}

fn policy_matrix(output: u8[>..]&) {
    policy_case(output, 0, 0, EMPTY, 0, false);
    policy_case(output, 0, 1, EMPTY, 0, false);
    policy_case(output, 0, 2, EMPTY, 0, false);
    policy_case(output, 1, 0, EMPTY, 0, false);
    policy_case(output, 1, 1, EMPTY, 0, true);
    policy_case(output, 1, 2, EMPTY, 0, false);
    policy_case(output, 2, 0, EMPTY, 0, true);
    policy_case(output, 2, 1, EMPTY, 0, true);
    policy_case(output, 2, 2, EMPTY, 0, false);
    for protocol in 1..3 {
        let selector = if protocol == 1 {
            1
        } else {
            0
        };
        policy_case(output, protocol, selector, OPT_ONE, 1, false);
        policy_case(output, protocol, selector, OPT_ZERO, 2, true);
        policy_case(output, protocol, selector, OPT_ZERO_ONE, 3, true);
        policy_case(output, protocol, selector, OPT_FIRST_ZERO, 2, true);
        policy_case(output, protocol, selector, OPT_FIRST_ONE, 1, false);
    }
}
