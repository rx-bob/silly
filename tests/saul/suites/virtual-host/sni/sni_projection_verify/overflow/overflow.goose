namespace virtual_host_sni;

import silly from "../../../../../../../";
import tls from "../../../../../../../packages/tls";

import tls.tls;

fn overflow_declarations() -> silly::HostDeclaration[17] {
    let first = overflow_declarations_first();
    let second = overflow_declarations_second();
    let third = overflow_declarations_third();
    var declarations: silly::HostDeclaration[17] = [silly::HostDeclaration {
            listener_id: 0,
            scope: "",
            authority: "",
        }; 17];
    for index in 0..6 {
        declarations[index] = first[index];
        declarations[index + 6] = second[index];
    }
    for index in 0..5 {
        declarations[index + 12] = third[index];
    }
    return declarations;
}

fn overflow_declarations_first() -> silly::HostDeclaration[6] {
    return [
        silly::HostDeclaration {
            listener_id: 1,
            scope: "api",
            authority: "host-00.example.com"
        },
        silly::HostDeclaration {
            listener_id: 1,
            scope: "api",
            authority: "host-01.example.com"
        },
        silly::HostDeclaration {
            listener_id: 1,
            scope: "api",
            authority: "host-02.example.com"
        },
        silly::HostDeclaration {
            listener_id: 1,
            scope: "api",
            authority: "host-03.example.com"
        },
        silly::HostDeclaration {
            listener_id: 1,
            scope: "api",
            authority: "host-04.example.com"
        },
        silly::HostDeclaration {
            listener_id: 1,
            scope: "api",
            authority: "host-05.example.com"
        },
    ];
}

fn overflow_declarations_second() -> silly::HostDeclaration[6] {
    return [
        silly::HostDeclaration {
            listener_id: 1,
            scope: "api",
            authority: "host-06.example.com"
        },
        silly::HostDeclaration {
            listener_id: 1,
            scope: "api",
            authority: "host-07.example.com"
        },
        silly::HostDeclaration {
            listener_id: 1,
            scope: "api",
            authority: "host-08.example.com"
        },
        silly::HostDeclaration {
            listener_id: 1,
            scope: "api",
            authority: "host-09.example.com"
        },
        silly::HostDeclaration {
            listener_id: 1,
            scope: "api",
            authority: "host-10.example.com"
        },
        silly::HostDeclaration {
            listener_id: 1,
            scope: "api",
            authority: "host-11.example.com"
        },
    ];
}

fn overflow_declarations_third() -> silly::HostDeclaration[5] {
    return [
        silly::HostDeclaration {
            listener_id: 1,
            scope: "api",
            authority: "host-12.example.com"
        },
        silly::HostDeclaration {
            listener_id: 1,
            scope: "api",
            authority: "host-13.example.com"
        },
        silly::HostDeclaration {
            listener_id: 1,
            scope: "api",
            authority: "host-14.example.com"
        },
        silly::HostDeclaration {
            listener_id: 1,
            scope: "api",
            authority: "host-15.example.com"
        },
        silly::HostDeclaration {
            listener_id: 1,
            scope: "api",
            authority: "host-16.example.com"
        },
    ];
}

fn verify_projected_overflow(credentials: silly_tls::Certificate[1],
    identities: silly_tls::HostIdentity[1], registry: silly::HostScopeRegistry) {
    var declarations = overflow_declarations();
    let _, overflow_error = prepare_projected_context(silly_tls::Certificates {
            credentials: credentials,
            default: -1
        }, declarations, identities, registry, -1);
    assert(overflow_error.field == silly_tls::PolicyField.Limit);
    assert(overflow_error.index == 16);
    declarations[16] = silly::HostDeclaration {
        listener_id: 1,
        scope: "api",
        authority: "HOST-00.EXAMPLE.COM.",
    };
    let context, error = prepare_projected_context(silly_tls::Certificates {
            credentials: credentials,
            default: -1
        }, declarations, identities, registry, -1);
    assert(error.field == silly_tls::PolicyField.None);
    assert(context.handle != 0);
    silly_tls::free_context(context);
}
