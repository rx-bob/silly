namespace standalone;

import silly from "../..";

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

fn directive_name(directive: Directive) -> const u8[:] {
    for entry in DIRECTIVES {
        if entry.directive == directive {
            return entry.name;
        }
    }
    assert(false);
    return "";
}

fn directive_member(object: silly::JsonValue, directive: Directive) -> silly::JsonMember {
    return silly::json_member(object, directive_name(directive), silly::JsonDuplicate.Reject);
}

fn list_directives() {
    for entry in DIRECTIVES {
        write_stdout(str(entry.name, "\n"));
    }
}
