namespace standalone;

import client from "../../../packages/client";
import silly from "../../..";

import client.proxy_types;

enum SiteTransferKind {
    File,
    Proxy,
    FastCgi,
}

struct SiteTransfer {
    kind: SiteTransferKind = SiteTransferKind.File,
    proxy: bool = false,
    mime_map_id: i64 = -1,
    file: silly::StaticTransfer = silly::StaticTransfer {
    },
    upstream: silly_client::ProxyTransfer = silly_client::ProxyTransfer {
    },
    fastcgi: silly::FastCgiTransfer = silly::FastCgiTransfer {
    },
}
