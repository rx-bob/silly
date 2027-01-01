namespace standalone;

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

const DIRECTIVES_A: DirectiveEntry[69] = [
    DirectiveEntry {
        name: "access-log",
        scopes: [DirectiveScope.Global, DirectiveScope.Host, DirectiveScope.Path],
        shapes: [YamlKind.Scalar, YamlKind.Mapping, YamlKind.Sequence]
    },
    DirectiveEntry {
        name: "acl",
        scopes: [DirectiveScope.Global, DirectiveScope.Host, DirectiveScope.Path],
        shapes: [YamlKind.Mapping, YamlKind.Sequence]
    },
    DirectiveEntry {
        name: "acl.trusted-proxies",
        scopes: [DirectiveScope.Global, DirectiveScope.Host, DirectiveScope.Path],
        shapes: [YamlKind.Scalar, YamlKind.Sequence]
    },
    DirectiveEntry {
        name: "acme",
        scopes: [DirectiveScope.Global],
        shapes: [YamlKind.Mapping]
    },
    DirectiveEntry {
        name: "basic-auth",
        scopes: [DirectiveScope.Global, DirectiveScope.Host, DirectiveScope.Path],
        shapes: [YamlKind.Scalar, YamlKind.Mapping]
    },
    DirectiveEntry {
        name: "capabilities",
        scopes: [DirectiveScope.Global],
        shapes: [YamlKind.Sequence]
    },
    DirectiveEntry {
        name: "compress",
        scopes: [DirectiveScope.Global, DirectiveScope.Host, DirectiveScope.Path],
        shapes: [YamlKind.Scalar, YamlKind.Mapping, YamlKind.Sequence]
    },
    DirectiveEntry {
        name: "compress-minimum-size",
        scopes: [DirectiveScope.Global, DirectiveScope.Host, DirectiveScope.Path],
        shapes: [YamlKind.Scalar]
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
        name: "dos-detector",
        scopes: [DirectiveScope.Global, DirectiveScope.Host, DirectiveScope.Path],
        shapes: [YamlKind.Scalar, YamlKind.Mapping]
    },
    DirectiveEntry {
        name: "duration-stats",
        scopes: [DirectiveScope.Global],
        shapes: [YamlKind.Scalar]
    },
    DirectiveEntry {
        name: "error-doc",
        scopes: [DirectiveScope.Global, DirectiveScope.Host, DirectiveScope.Path],
        shapes: [YamlKind.Mapping, YamlKind.Sequence]
    },
    DirectiveEntry {
        name: "error-log",
        scopes: [DirectiveScope.Global],
        shapes: [YamlKind.Scalar]
    },
    DirectiveEntry {
        name: "expires",
        scopes: [DirectiveScope.Global, DirectiveScope.Host, DirectiveScope.Path],
        shapes: [YamlKind.Scalar]
    },
    DirectiveEntry {
        name: "extension",
        scopes: [DirectiveScope.Extension],
        shapes: [YamlKind.Scalar, YamlKind.Sequence]
    },
    DirectiveEntry {
        name: "fastcgi.connect",
        scopes: [DirectiveScope.Path, DirectiveScope.Extension],
        shapes: [YamlKind.Scalar, YamlKind.Mapping]
    },
    DirectiveEntry {
        name: "fastcgi.document_root",
        scopes: [DirectiveScope.Global, DirectiveScope.Host, DirectiveScope.Path, DirectiveScope.Extension],
        shapes: [YamlKind.Scalar]
    },
    DirectiveEntry {
        name: "fastcgi.send-delegated-uri",
        scopes: [DirectiveScope.Global, DirectiveScope.Host, DirectiveScope.Path, DirectiveScope.Extension],
        shapes: [YamlKind.Scalar]
    },
    DirectiveEntry {
        name: "fastcgi.spawn",
        scopes: [DirectiveScope.Path, DirectiveScope.Extension],
        shapes: [YamlKind.Scalar, YamlKind.Mapping]
    },
    DirectiveEntry {
        name: "fastcgi.timeout.io",
        scopes: [DirectiveScope.Global, DirectiveScope.Host, DirectiveScope.Path, DirectiveScope.Extension],
        shapes: [YamlKind.Scalar]
    },
    DirectiveEntry {
        name: "fastcgi.timeout.keepalive",
        scopes: [DirectiveScope.Global, DirectiveScope.Host, DirectiveScope.Path, DirectiveScope.Extension],
        shapes: [YamlKind.Scalar]
    },
    DirectiveEntry {
        name: "file.custom-handler",
        scopes: [DirectiveScope.Global, DirectiveScope.Host, DirectiveScope.Path],
        shapes: [YamlKind.Mapping, YamlKind.Sequence]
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
        name: "gzip",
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
        name: "max-delegations",
        scopes: [DirectiveScope.Global],
        shapes: [YamlKind.Scalar]
    },
    DirectiveEntry {
        name: "max-quic-connections",
        scopes: [DirectiveScope.Global],
        shapes: [YamlKind.Scalar]
    },
    DirectiveEntry {
        name: "max-reprocesses",
        scopes: [DirectiveScope.Global],
        shapes: [YamlKind.Scalar]
    },
    DirectiveEntry {
        name: "num-name-resolution-threads",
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
];
