namespace standalone;

import os;

import yaml.nodes;

extern fn silly_privilege_capabilities_supported() -> i32;

fn capability_directive_supported() -> bool {
    return silly_privilege_capabilities_supported() != 0;
}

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

const DIRECTIVES: DirectiveEntry[91] = [
    DirectiveEntry {
        name: "access-log",
        scopes: [DirectiveScope.Global, DirectiveScope.Host, DirectiveScope.Path],
        shapes: [YamlKind.Scalar, YamlKind.Mapping, YamlKind.Sequence]
    },
    DirectiveEntry {
        name: "acme",
        scopes: [DirectiveScope.Global],
        shapes: [YamlKind.Mapping]
    },
    DirectiveEntry {
        name: "capabilities",
        scopes: [DirectiveScope.Global],
        shapes: [YamlKind.Sequence]
    },
    DirectiveEntry {
        name: "crash-handler",
        scopes: [DirectiveScope.Global],
        shapes: [YamlKind.Scalar]
    },
    DirectiveEntry {
        name: "crash-handler.wait-pipe-close",
        scopes: [DirectiveScope.Global],
        shapes: [YamlKind.Scalar]
    },
    DirectiveEntry {
        name: "duration-stats",
        scopes: [DirectiveScope.Global],
        shapes: [YamlKind.Scalar]
    },
    DirectiveEntry {
        name: "error-log",
        scopes: [DirectiveScope.Global],
        shapes: [YamlKind.Scalar]
    },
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
        name: "file.index",
        scopes: [DirectiveScope.Global, DirectiveScope.Host, DirectiveScope.Path],
        shapes: [YamlKind.Sequence]
    },
    DirectiveEntry {
        name: "file.mime.addtypes",
        scopes: [DirectiveScope.Global, DirectiveScope.Host, DirectiveScope.Path],
        shapes: [YamlKind.Mapping]
    },
    DirectiveEntry {
        name: "file.mime.removetypes",
        scopes: [DirectiveScope.Global, DirectiveScope.Host, DirectiveScope.Path],
        shapes: [YamlKind.Sequence]
    },
    DirectiveEntry {
        name: "file.mime.setdefaulttype",
        scopes: [DirectiveScope.Global, DirectiveScope.Host, DirectiveScope.Path],
        shapes: [YamlKind.Scalar]
    },
    DirectiveEntry {
        name: "file.mime.settypes",
        scopes: [DirectiveScope.Global, DirectiveScope.Host, DirectiveScope.Path],
        shapes: [YamlKind.Mapping]
    },
    DirectiveEntry {
        name: "file.send-compressed",
        scopes: [DirectiveScope.Global, DirectiveScope.Host, DirectiveScope.Path],
        shapes: [YamlKind.Scalar]
    },
    DirectiveEntry {
        name: "file.send-gzip",
        scopes: [DirectiveScope.Global, DirectiveScope.Host, DirectiveScope.Path],
        shapes: [YamlKind.Scalar]
    },
    DirectiveEntry {
        name: "header.add",
        scopes: [DirectiveScope.Global, DirectiveScope.Host, DirectiveScope.Path],
        shapes: [YamlKind.Scalar, YamlKind.Mapping, YamlKind.Sequence]
    },
    DirectiveEntry {
        name: "header.append",
        scopes: [DirectiveScope.Global, DirectiveScope.Host, DirectiveScope.Path],
        shapes: [YamlKind.Scalar, YamlKind.Mapping, YamlKind.Sequence]
    },
    DirectiveEntry {
        name: "header.merge",
        scopes: [DirectiveScope.Global, DirectiveScope.Host, DirectiveScope.Path],
        shapes: [YamlKind.Scalar, YamlKind.Mapping, YamlKind.Sequence]
    },
    DirectiveEntry {
        name: "header.set",
        scopes: [DirectiveScope.Global, DirectiveScope.Host, DirectiveScope.Path],
        shapes: [YamlKind.Scalar, YamlKind.Mapping, YamlKind.Sequence]
    },
    DirectiveEntry {
        name: "header.setifempty",
        scopes: [DirectiveScope.Global, DirectiveScope.Host, DirectiveScope.Path],
        shapes: [YamlKind.Scalar, YamlKind.Mapping, YamlKind.Sequence]
    },
    DirectiveEntry {
        name: "header.unset",
        scopes: [DirectiveScope.Global, DirectiveScope.Host, DirectiveScope.Path],
        shapes: [YamlKind.Scalar, YamlKind.Mapping, YamlKind.Sequence]
    },
    DirectiveEntry {
        name: "header.unsetunless",
        scopes: [DirectiveScope.Global, DirectiveScope.Host, DirectiveScope.Path],
        shapes: [YamlKind.Scalar, YamlKind.Mapping, YamlKind.Sequence]
    },
    DirectiveEntry {
        name: "hosts",
        scopes: [DirectiveScope.Global],
        shapes: [YamlKind.Mapping]
    },
    DirectiveEntry {
        name: "http3-active-migration",
        scopes: [DirectiveScope.Global],
        shapes: [YamlKind.Scalar]
    },
    DirectiveEntry {
        name: "http3-allow-early-data",
        scopes: [DirectiveScope.Global],
        shapes: [YamlKind.Scalar]
    },
    DirectiveEntry {
        name: "http3-alt-svc",
        scopes: [DirectiveScope.Global],
        shapes: [YamlKind.Scalar]
    },
    DirectiveEntry {
        name: "http3-amp-limit",
        scopes: [DirectiveScope.Global],
        shapes: [YamlKind.Scalar]
    },
    DirectiveEntry {
        name: "http3-graceful-shutdown-timeout",
        scopes: [DirectiveScope.Global],
        shapes: [YamlKind.Scalar]
    },
    DirectiveEntry {
        name: "http3-handshake-timeout-rtt-multiplier",
        scopes: [DirectiveScope.Global],
        shapes: [YamlKind.Scalar]
    },
    DirectiveEntry {
        name: "http3-idle-timeout",
        scopes: [DirectiveScope.Global],
        shapes: [YamlKind.Scalar]
    },
    DirectiveEntry {
        name: "http3-input-window-size",
        scopes: [DirectiveScope.Global],
        shapes: [YamlKind.Scalar]
    },
    DirectiveEntry {
        name: "http3-key-update-packets",
        scopes: [DirectiveScope.Global],
        shapes: [YamlKind.Scalar]
    },
    DirectiveEntry {
        name: "http3-max-concurrent-handshakes",
        scopes: [DirectiveScope.Global],
        shapes: [YamlKind.Scalar]
    },
    DirectiveEntry {
        name: "http3-max-concurrent-streaming-requests-per-connection",
        scopes: [DirectiveScope.Global],
        shapes: [YamlKind.Scalar]
    },
    DirectiveEntry {
        name: "http3-max-field-section-size",
        scopes: [DirectiveScope.Global],
        shapes: [YamlKind.Scalar]
    },
    DirectiveEntry {
        name: "http3-max-initial-handshake-packets",
        scopes: [DirectiveScope.Global],
        shapes: [YamlKind.Scalar]
    },
    DirectiveEntry {
        name: "http3-max-streams",
        scopes: [DirectiveScope.Global],
        shapes: [YamlKind.Scalar]
    },
    DirectiveEntry {
        name: "http3-qpack-blocked-streams",
        scopes: [DirectiveScope.Global],
        shapes: [YamlKind.Scalar]
    },
    DirectiveEntry {
        name: "http3-qpack-decoder-table-capacity",
        scopes: [DirectiveScope.Global],
        shapes: [YamlKind.Scalar]
    },
    DirectiveEntry {
        name: "http3-qpack-encoder-table-capacity",
        scopes: [DirectiveScope.Global],
        shapes: [YamlKind.Scalar]
    },
    DirectiveEntry {
        name: "http3-retry",
        scopes: [DirectiveScope.Global],
        shapes: [YamlKind.Scalar]
    },
    DirectiveEntry {
        name: "http3-retry-token-lifetime",
        scopes: [DirectiveScope.Global],
        shapes: [YamlKind.Scalar]
    },
    DirectiveEntry {
        name: "listen",
        scopes: [DirectiveScope.Global, DirectiveScope.Host],
        shapes: [YamlKind.Scalar, YamlKind.Mapping, YamlKind.Sequence]
    },
    DirectiveEntry {
        name: "max-connections",
        scopes: [DirectiveScope.Global],
        shapes: [YamlKind.Scalar]
    },
    DirectiveEntry {
        name: "max-quic-connections",
        scopes: [DirectiveScope.Global],
        shapes: [YamlKind.Scalar]
    },
    DirectiveEntry {
        name: "num-ocsp-updaters",
        scopes: [DirectiveScope.Global],
        shapes: [YamlKind.Scalar]
    },
    DirectiveEntry {
        name: "num-quic-threads",
        scopes: [DirectiveScope.Global],
        shapes: [YamlKind.Scalar]
    },
    DirectiveEntry {
        name: "paths",
        scopes: [DirectiveScope.Host],
        shapes: [YamlKind.Mapping]
    },
    DirectiveEntry {
        name: "pid-file",
        scopes: [DirectiveScope.Global],
        shapes: [YamlKind.Scalar]
    },
    DirectiveEntry {
        name: "prometheus",
        scopes: [DirectiveScope.Path],
        shapes: [YamlKind.Scalar, YamlKind.Mapping]
    },
    DirectiveEntry {
        name: "proxy.emit-missing-date-header",
        scopes: [DirectiveScope.Global],
        shapes: [YamlKind.Scalar]
    },
    DirectiveEntry {
        name: "proxy.emit-via-header",
        scopes: [DirectiveScope.Global],
        shapes: [YamlKind.Scalar]
    },
    DirectiveEntry {
        name: "proxy.emit-x-forwarded-headers",
        scopes: [DirectiveScope.Global],
        shapes: [YamlKind.Scalar]
    },
    DirectiveEntry {
        name: "proxy.expect",
        scopes: [DirectiveScope.Global, DirectiveScope.Host, DirectiveScope.Path],
        shapes: [YamlKind.Scalar]
    },
    DirectiveEntry {
        name: "proxy.forward.close-connection",
        scopes: [DirectiveScope.Global, DirectiveScope.Host, DirectiveScope.Path],
        shapes: [YamlKind.Scalar]
    },
    DirectiveEntry {
        name: "proxy.header.add",
        scopes: [DirectiveScope.Global, DirectiveScope.Host, DirectiveScope.Path],
        shapes: [YamlKind.Scalar, YamlKind.Sequence]
    },
    DirectiveEntry {
        name: "proxy.header.append",
        scopes: [DirectiveScope.Global, DirectiveScope.Host, DirectiveScope.Path],
        shapes: [YamlKind.Scalar, YamlKind.Sequence]
    },
    DirectiveEntry {
        name: "proxy.header.cookie.unset",
        scopes: [DirectiveScope.Global, DirectiveScope.Host, DirectiveScope.Path],
        shapes: [YamlKind.Scalar, YamlKind.Sequence]
    },
    DirectiveEntry {
        name: "proxy.header.cookie.unsetunless",
        scopes: [DirectiveScope.Global, DirectiveScope.Host, DirectiveScope.Path],
        shapes: [YamlKind.Scalar, YamlKind.Sequence]
    },
    DirectiveEntry {
        name: "proxy.header.merge",
        scopes: [DirectiveScope.Global, DirectiveScope.Host, DirectiveScope.Path],
        shapes: [YamlKind.Scalar, YamlKind.Sequence]
    },
    DirectiveEntry {
        name: "proxy.header.set",
        scopes: [DirectiveScope.Global, DirectiveScope.Host, DirectiveScope.Path],
        shapes: [YamlKind.Scalar, YamlKind.Sequence]
    },
    DirectiveEntry {
        name: "proxy.header.setifempty",
        scopes: [DirectiveScope.Global, DirectiveScope.Host, DirectiveScope.Path],
        shapes: [YamlKind.Scalar, YamlKind.Sequence]
    },
    DirectiveEntry {
        name: "proxy.header.unset",
        scopes: [DirectiveScope.Global, DirectiveScope.Host, DirectiveScope.Path],
        shapes: [YamlKind.Scalar, YamlKind.Sequence]
    },
    DirectiveEntry {
        name: "proxy.header.unsetunless",
        scopes: [DirectiveScope.Global, DirectiveScope.Host, DirectiveScope.Path],
        shapes: [YamlKind.Scalar, YamlKind.Sequence]
    },
    DirectiveEntry {
        name: "proxy.http2.force-cleartext",
        scopes: [DirectiveScope.Global, DirectiveScope.Host, DirectiveScope.Path],
        shapes: [YamlKind.Scalar]
    },
    DirectiveEntry {
        name: "proxy.http2.max-concurrent-streams",
        scopes: [DirectiveScope.Global, DirectiveScope.Host, DirectiveScope.Path],
        shapes: [YamlKind.Scalar]
    },
    DirectiveEntry {
        name: "proxy.http2.ratio",
        scopes: [DirectiveScope.Global, DirectiveScope.Host, DirectiveScope.Path],
        shapes: [YamlKind.Scalar]
    },
    DirectiveEntry {
        name: "proxy.http3.ecn",
        scopes: [DirectiveScope.Global, DirectiveScope.Host, DirectiveScope.Path],
        shapes: [YamlKind.Scalar]
    },
    DirectiveEntry {
        name: "proxy.http3.max-concurrent-streams",
        scopes: [DirectiveScope.Global, DirectiveScope.Host, DirectiveScope.Path],
        shapes: [YamlKind.Scalar]
    },
    DirectiveEntry {
        name: "proxy.http3.ratio",
        scopes: [DirectiveScope.Global, DirectiveScope.Host, DirectiveScope.Path],
        shapes: [YamlKind.Scalar]
    },
    DirectiveEntry {
        name: "proxy.pools",
        scopes: [DirectiveScope.Global],
        shapes: [YamlKind.Mapping]
    },
    DirectiveEntry {
        name: "proxy.preserve-host",
        scopes: [DirectiveScope.Global, DirectiveScope.Host, DirectiveScope.Path],
        shapes: [YamlKind.Scalar]
    },
    DirectiveEntry {
        name: "proxy.preserve-x-forwarded-proto",
        scopes: [DirectiveScope.Global],
        shapes: [YamlKind.Scalar]
    },
    DirectiveEntry {
        name: "proxy.proxy-protocol",
        scopes: [DirectiveScope.Global, DirectiveScope.Host, DirectiveScope.Path],
        shapes: [YamlKind.Scalar]
    },
    DirectiveEntry {
        name: "proxy.reverse.url",
        scopes: [DirectiveScope.Path],
        shapes: [YamlKind.Scalar, YamlKind.Sequence, YamlKind.Mapping]
    },
    DirectiveEntry {
        name: "proxy.ssl.cafile",
        scopes: [DirectiveScope.Global, DirectiveScope.Host, DirectiveScope.Path],
        shapes: [YamlKind.Scalar]
    },
    DirectiveEntry {
        name: "proxy.ssl.session-cache",
        scopes: [DirectiveScope.Global, DirectiveScope.Host, DirectiveScope.Path],
        shapes: [YamlKind.Scalar, YamlKind.Mapping]
    },
    DirectiveEntry {
        name: "proxy.ssl.verify-peer",
        scopes: [DirectiveScope.Global, DirectiveScope.Host, DirectiveScope.Path],
        shapes: [YamlKind.Scalar]
    },
    DirectiveEntry {
        name: "proxy.timeout.io",
        scopes: [DirectiveScope.Global, DirectiveScope.Host, DirectiveScope.Path],
        shapes: [YamlKind.Scalar]
    },
    DirectiveEntry {
        name: "proxy.timeout.keepalive",
        scopes: [DirectiveScope.Global, DirectiveScope.Host, DirectiveScope.Path],
        shapes: [YamlKind.Scalar]
    },
    DirectiveEntry {
        name: "proxy.tunnel",
        scopes: [DirectiveScope.Global, DirectiveScope.Host, DirectiveScope.Path],
        shapes: [YamlKind.Scalar]
    },
    DirectiveEntry {
        name: "send-server-name",
        scopes: [DirectiveScope.Global],
        shapes: [YamlKind.Scalar]
    },
    DirectiveEntry {
        name: "server-name",
        scopes: [DirectiveScope.Global],
        shapes: [YamlKind.Scalar]
    },
    DirectiveEntry {
        name: "silly.file",
        scopes: [DirectiveScope.Extension],
        shapes: [YamlKind.Scalar]
    },
    DirectiveEntry {
        name: "ssl-session-resumption",
        scopes: [DirectiveScope.Global],
        shapes: [YamlKind.Mapping]
    },
    DirectiveEntry {
        name: "stash",
        scopes: [DirectiveScope.Global, DirectiveScope.Host, DirectiveScope.Path, DirectiveScope.Extension],
        shapes: [YamlKind.Scalar, YamlKind.Mapping, YamlKind.Sequence]
    },
    DirectiveEntry {
        name: "status",
        scopes: [DirectiveScope.Path],
        shapes: [YamlKind.Scalar, YamlKind.Mapping]
    },
    DirectiveEntry {
        name: "user",
        scopes: [DirectiveScope.Global],
        shapes: [YamlKind.Scalar]
    },
];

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
