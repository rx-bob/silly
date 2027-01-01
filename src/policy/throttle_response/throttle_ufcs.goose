namespace silly;

import .throttle_router;
import .throttle_types;
import src.routing.types.route_types;

fn throttle_response<R>(router: Router<R>&, enabled: bool = true) {
    throttle_response_router(router, enabled);
}

fn throttle_response<R>(router: Router<R>&, options: ThrottleResponseOptions) {
    throttle_response_router(router, options.enabled);
}

fn throttle_response_off<R>(router: Router<R>&) {
    throttle_response_off_router(router);
}
