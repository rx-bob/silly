import quill from "../../vendors/quill";
import silly from "../..";

import std;

fn only_v4(family: i32) -> i64 {
    return if family == 4 {
        1
    } else {
        0
    };
}

fn failing_probe(family: i32) -> i64 {
    return if family == 4 {
        1
    } else {
        -(24 * 256 + 5)
    };
}

fn failed_resolve(host: const u8[:], port: i32, errors: i32[:]) -> i64 {
    errors[0] = -11;
    errors[1] = 5;
    return 0;
}

fn::main() {
    unix_activation_fixture();
    duplicate_fixture(false);
    duplicate_fixture(true);
    let invalid_host = silly_transport::resolve_endpoints("local\x00host", 8080, true);
    assert(invalid_host.error == silly_transport::ActivationError.Resolution);
    let invalid_port = silly_transport::resolve_endpoints("localhost", 0, true);
    assert(invalid_port.error == silly_transport::ActivationError.Resolution);
    let one = silly_transport::resolve_endpoints_with("", 8080, false, only_v4,
        silly_transport::silly_native_resolve, silly_transport::silly_native_resolve_next,
        silly_transport::silly_native_resolve_free);
    assert(one.error == silly_transport::ActivationError.None);
    assert(one.endpoints.len == 1);
    assert(one.endpoints[0].family == 4);
    let failure = silly_transport::resolve_endpoints_with("", 8080, false, failing_probe,
        silly_transport::silly_native_resolve, silly_transport::silly_native_resolve_next,
        silly_transport::silly_native_resolve_free);
    assert(failure.error == silly_transport::ActivationError.Probe);
    assert(failure.system_error == 24);
    let unresolved = silly_transport::resolve_endpoints_with("fixture.test", 8080, true, only_v4,
        failed_resolve, silly_transport::silly_native_resolve_next, silly_transport::silly_native_resolve_free);
    assert(unresolved.error == silly_transport::ActivationError.Resolution);
    assert(unresolved.resolver_error == -11);
    assert(unresolved.system_error == 5);
    for host in["127.0.0.1", "::1"] {
        let plan = silly_transport::resolve_endpoints(host, 8080, true);
        assert(plan.error == silly_transport::ActivationError.None);
        assert(plan.endpoints.len == 1);
        let endpoint = plan.endpoints[0];
        var text: u8[46] = [0; 46];
        let n = silly_transport::endpoint_text(endpoint, text);
        assert(text[..n] == host);
        assert(endpoint.port == 8080);
        assert(endpoint.scope == 0);
    }
}

fn duplicate_fixture(over: bool) {
    var freed: i64 = 0;
    fn fake_resolve(host: const u8[:], port: i32, errors: i32[:]) -> i64 {
        return 1;
    }

    fn next(row: i64, fields: i32[:], address: u8[:]) -> i64 {
        fields[0] = 6;
        fields[1] = 8080;
        fields[2] = if row < 9 {
            0
        } else {
            (row - 8) as i32
        };
        address[15] = 1;
        let limit = if over {
            12
        } else {
            11
        };
        return if row == limit {
            0
        } else {
            row + 1
        };
    }

    fn release(head: i64) {
        assert(head == 1);
        freed += 1;
    }
    let plan = silly_transport::resolve_endpoints_with("fixture.test", 8080, true,
        only_v4, fake_resolve, next, release);
    assert(freed == 1);
    assert(plan.endpoints.len == 4);
    for index in 4 {
        assert(plan.endpoints[index].scope == index);
    }
    let expected = if over {
        silly_transport::ActivationError.Capacity
    } else {
        silly_transport::ActivationError.None
    };
    assert(plan.error == expected);
}

fn unix_activation_fixture() {
    for path in["", "run/", "run/.", "run/..", "run/\x00name"] {
        let result = silly_transport::acquire_unix(path, "", "", -1, false);
        assert(result.stage == silly_transport::UnixStage.Bind);
        assert(result.listener.fd < 0);
        assert(result.path.parent.fd < 0);
    }
    let group_only = silly_transport::acquire_unix("unused.sock", "", "group", -1, false);
    assert(group_only.stage == silly_transport::UnixStage.Group);
    let mode = silly_transport::acquire_unix("unused.sock", "", "", 512, false);
    assert(mode.stage == silly_transport::UnixStage.Permission);
    let owner = silly_transport::acquire_unix("unused.sock", "a\x00b", "", -1, false);
    assert(owner.stage == silly_transport::UnixStage.Owner);
}
