namespace standalone;

import .table;
import yaml.nodes;

const DIRECTIVES_B: DirectiveEntry[48] = [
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
        name: "proxy.connect",
        scopes: [DirectiveScope.Path],
        shapes: [YamlKind.Sequence]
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
        name: "proxy.happy-eyeballs.connection-attempt-delay",
        scopes: [DirectiveScope.Global, DirectiveScope.Host, DirectiveScope.Path],
        shapes: [YamlKind.Scalar]
    },
    DirectiveEntry {
        name: "proxy.happy-eyeballs.name-resolution-delay",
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
        name: "redirect",
        scopes: [DirectiveScope.Path],
        shapes: [YamlKind.Scalar, YamlKind.Mapping]
    },
    DirectiveEntry {
        name: "reproxy",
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
        name: "setenv",
        scopes: [DirectiveScope.Global, DirectiveScope.Host, DirectiveScope.Path, DirectiveScope.Extension],
        shapes: [YamlKind.Mapping]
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
        name: "throttle-response",
        scopes: [DirectiveScope.Global, DirectiveScope.Host, DirectiveScope.Path],
        shapes: [YamlKind.Scalar]
    },
    DirectiveEntry {
        name: "unsetenv",
        scopes: [DirectiveScope.Global, DirectiveScope.Host, DirectiveScope.Path, DirectiveScope.Extension],
        shapes: [YamlKind.Scalar, YamlKind.Sequence]
    },
    DirectiveEntry {
        name: "user",
        scopes: [DirectiveScope.Global],
        shapes: [YamlKind.Scalar]
    },
];
