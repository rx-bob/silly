namespace client_auth_subject;

import observations from "../../observations";

fn replay_spec() -> observations::ReplaySpec {
    return observations::ReplaySpec {
        machine: "ClientAuth",
        contract: "tls/client-auth/ClientAuth",
        control_label: "trusted-a",
        control_field: "verified",
        control_expected: "1",
        control_replacement: "2",
        control_name: "client_auth_token_mismatch",
    };
}
