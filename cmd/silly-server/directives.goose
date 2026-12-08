namespace standalone;

import os;

enum Directive {
    FileDir,
    Hosts,
    Listen,
    Paths,
}

struct DirectiveEntry {
    name: const u8[:],
    directive: Directive,
}

const DIRECTIVES: DirectiveEntry[4] = [
    DirectiveEntry {
        name: "file.dir",
        directive: Directive.FileDir
    },
    DirectiveEntry {
        name: "hosts",
        directive: Directive.Hosts
    },
    DirectiveEntry {
        name: "listen",
        directive: Directive.Listen
    },
    DirectiveEntry {
        name: "paths",
        directive: Directive.Paths
    },
];

fn is_expected_directive(name: const u8[:], accepted: Directive[:]) -> bool {
    for entry in DIRECTIVES {
        if entry.name == name {
            for item in accepted {
                if entry.directive == item {
                    return true;
                }
            }
        }
    }
    return false;
}

fn directive_member(object: silly::JsonValue, directive: Directive) -> silly::JsonMember {
    for entry in DIRECTIVES {
        if entry.directive == directive {
            return silly::json_member(object, entry.name, silly::JsonDuplicate.Reject);
        }
    }
    return silly::JsonMember {
        error: silly::JsonError.Unknown,
        ..
    };
}

fn list_directives() {
    for entry in DIRECTIVES {
        write_stdout(str(entry.name, "\n"));
    }
}
