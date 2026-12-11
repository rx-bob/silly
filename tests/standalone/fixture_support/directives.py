import sys


def expected_directives():
    names = [
        "acme",
        "crash-handler",
        "crash-handler.wait-pipe-close",
        "error-log",
        "extension",
        "file.custom-handler",
        "file.dir",
        "file.dirlisting",
        "header.add",
        "header.append",
        "header.merge",
        "header.set",
        "header.setifempty",
        "header.unset",
        "header.unsetunless",
        "hosts",
        "listen",
        "max-connections",
        "num-ocsp-updaters",
        "paths",
        "pid-file",
        "proxy.emit-missing-date-header",
        "proxy.emit-via-header",
        "proxy.emit-x-forwarded-headers",
        "proxy.forward.close-connection",
        "proxy.pools",
        "proxy.preserve-x-forwarded-proto",
        "proxy.proxy-protocol",
        "proxy.reverse.url",
        "proxy.timeout.keepalive",
        "send-server-name",
        "server-name",
        "silly.file",
        "ssl-session-resumption",
        "stash",
        "user",
    ]
    if sys.platform.startswith("linux"):
        names.insert(1, "capabilities")
    return names
