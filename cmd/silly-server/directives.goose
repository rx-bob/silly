namespace standalone;

import os;

import yaml.nodes;

const SCOPE_GLOBAL = 1;
const SCOPE_HOST = 2;
const SCOPE_PATH = 4;
const SCOPE_EXTENSION = 8;

const SHAPE_SCALAR = 1;
const SHAPE_MAPPING = 2;
const SHAPE_SEQUENCE = 4;

struct DirectiveEntry {
    name: const u8[:],
    scopes: i32,
    shapes: i32,
}

const DIRECTIVES: DirectiveEntry[9] = [
    DirectiveEntry {
        name: "extension",
        scopes: SCOPE_EXTENSION,
        shapes: 5
    },
    DirectiveEntry {
        name: "file.custom-handler",
        scopes: 7,
        shapes: 2
    },
    DirectiveEntry {
        name: "file.dir",
        scopes: SCOPE_PATH,
        shapes: 1
    },
    DirectiveEntry {
        name: "file.dirlisting",
        scopes: 7,
        shapes: 1
    },
    DirectiveEntry {
        name: "hosts",
        scopes: SCOPE_GLOBAL,
        shapes: 2
    },
    DirectiveEntry {
        name: "listen",
        scopes: 3,
        shapes: 3
    },
    DirectiveEntry {
        name: "paths",
        scopes: SCOPE_HOST,
        shapes: 2
    },
    DirectiveEntry {
        name: "silly.file",
        scopes: SCOPE_EXTENSION,
        shapes: 1
    },
    DirectiveEntry {
        name: "stash",
        scopes: 15,
        shapes: 7
    },
];

fn directive_allowed(name: const u8[:], scope: i32, kind: YamlKind) -> bool {
    let shape = match kind {
        Scalar => SHAPE_SCALAR,
        Mapping => SHAPE_MAPPING,
        Sequence => SHAPE_SEQUENCE,
    };
    for entry in DIRECTIVES {
        if entry.name == name {
            return (entry.scopes & scope) != 0 && (entry.shapes & shape) != 0;
        }
    }
    return false;
}

fn list_directives() {
    for entry in DIRECTIVES {
        write_stdout(str(entry.name, "\n"));
    }
}
