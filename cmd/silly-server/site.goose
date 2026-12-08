namespace standalone;

import quill from "../../vendors/quill";
import silly from "../..";

enum Route {
    Static
}

fn handle_site(ctx: silly::Context<silly::FileMount, silly::StaticTransfer> & , route: Route) {
    let result = silly::static_mount_response(ctx, ctx.app);
    if result != silly::ResponseError.None {
        silly::fail_response(ctx.response, result);
    }
}

fn site_lifecycle(app: silly::FileMount&, event: silly::Lifecycle<Route>) -> silly::HookResult {
    return silly::HookResult.Ok;
}
