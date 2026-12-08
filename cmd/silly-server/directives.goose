namespace standalone;

import os;

import yaml.nodes;

enum DirectiveScope {
    Global,
    Host,
    Path,
    Extension,
}

struct DirectiveEntry {
    name: const u8[:],
    scopes: DirectiveScope[..4],
    shapes: YamlKind[..3],
}

const DIRECTIVES: DirectiveEntry[10] = [
    DirectiveEntry {
        name: "extension",
        scopes: [DirectiveScope.Extension],
        shapes: [YamlKind.Scalar, YamlKind.Sequence]
    },
    DirectiveEntry {
        name: "file.custom-handler",
        scopes: [DirectiveScope.Global, DirectiveScope.Host, DirectiveScope.Path],
        shapes: [YamlKind.Mapping]
    },
    DirectiveEntry {
        name: "file.dir",
        scopes: [DirectiveScope.Path],
        shapes: [YamlKind.Scalar]
    },
    DirectiveEntry {
        name: "file.dirlisting",
        scopes: [DirectiveScope.Global, DirectiveScope.Host, DirectiveScope.Path],
        shapes: [YamlKind.Scalar]
    },
    DirectiveEntry {
        name: "hosts",
        scopes: [DirectiveScope.Global],
        shapes: [YamlKind.Mapping]
    },
    DirectiveEntry {
        name: "listen",
        scopes: [DirectiveScope.Global, DirectiveScope.Host],
        shapes: [YamlKind.Scalar, YamlKind.Mapping]
    },
    DirectiveEntry {
        name: "max-connections",
        scopes: [DirectiveScope.Global],
        shapes: [YamlKind.Scalar]
    },
    DirectiveEntry {
        name: "paths",
        scopes: [DirectiveScope.Host],
        shapes: [YamlKind.Mapping]
    },
    DirectiveEntry {
        name: "silly.file",
        scopes: [DirectiveScope.Extension],
        shapes: [YamlKind.Scalar]
    },
    DirectiveEntry {
        name: "stash",
        scopes: [DirectiveScope.Global, DirectiveScope.Host, DirectiveScope.Path, DirectiveScope.Extension],
        shapes: [YamlKind.Scalar, YamlKind.Mapping, YamlKind.Sequence]
    },
];

fn directive_allowed(name: const u8[:], scope: DirectiveScope, kind: YamlKind) -> bool {
    for entry in DIRECTIVES {
        if entry.name == name {
            return entry.scopes.contains(scope) && entry.shapes.contains(kind);
        }
    }
    return false;
}

fn list_directives() {
    for entry in DIRECTIVES {
        write_stdout(str(entry.name, "\n"));
    }
}
