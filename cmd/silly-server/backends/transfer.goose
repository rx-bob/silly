namespace standalone;

import client from "../../../packages/client";
import silly from "../../..";

import client.proxy_types;

struct SiteTransfer {
    proxy: bool = false,
    mime_map_id: i64 = -1,
    file: silly::StaticTransfer = silly::StaticTransfer {
    },
    upstream: silly_client::ProxyTransfer = silly_client::ProxyTransfer {
    },
}
