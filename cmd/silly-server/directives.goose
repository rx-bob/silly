namespace standalone;

import os;

import configuration.directives.table;
import yaml.nodes;

extern fn silly_privilege_capabilities_supported() -> i32;

fn capability_directive_supported() -> bool {
    return silly_privilege_capabilities_supported() != 0;
}

fn directive_allowed(name: const u8[:], scope: DirectiveScope, kind: YamlKind) -> bool {
    let canonical = if name == "proxy.http2.max-concurrent_streams" {
        "proxy.http2.max-concurrent-streams"
    } else {
        name
    };
    for entry in DIRECTIVES {
        if entry.name == canonical {
            return entry.scopes.contains(scope) && entry.shapes.contains(kind);
        }
    }
    return false;
}

fn list_directives() {
    for entry in DIRECTIVES {
        if entry.name == "capabilities" && !capability_directive_supported() {
            continue;
        }
        write_stdout(str(entry.name, "\n"));
    }
}
