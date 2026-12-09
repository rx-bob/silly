namespace standalone;

import client from "../../../packages/client";
import silly from "../../..";

import client.proxy_types;

struct SiteTransfer {
    proxy: bool = false,
    file: silly::StaticTransfer = silly::StaticTransfer {
    },
    upstream: silly_client::ProxyTransfer = silly_client::ProxyTransfer {
    },
}
