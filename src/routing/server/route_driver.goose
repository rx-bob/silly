namespace silly;

import src.routing.types.route_types;

struct RouteDriver<R, A> {
    plan: RoutePlan<R>,
    app: A&,
}
