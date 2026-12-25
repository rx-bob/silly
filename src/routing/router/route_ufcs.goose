import src.routing.error_doc.error_doc_register;
import src.routing.error_doc.error_doc_types;
import src.routing.redirect.redirect_register;
import src.routing.redirect.redirect_types;
import src.routing.reproxy.reproxy_register;
import src.routing.reproxy.reproxy_types;
import src.routing.router.early_hints;
import src.routing.router.prefix.registration;
import src.routing.router.router;
import src.routing.router.status;
import src.routing.types.route_types;

fn get<R>(router: silly::Router<R>&, path: u8[:], action: R,
    options: silly::RouteOptions = silly::RouteOptions {
    }) {
        silly::get(router, path, action, options);
    }

fn post<R>(router: silly::Router<R>&, path: u8[:], action: R,
    options: silly::RouteOptions = silly::RouteOptions {
    }) {
        silly::post(router, path, action, options);
    }

fn put<R>(router: silly::Router<R>&, path: u8[:], action: R,
    options: silly::RouteOptions = silly::RouteOptions {
    }) {
        silly::put(router, path, action, options);
    }

fn patch<R>(router: silly::Router<R>&, path: u8[:], action: R,
    options: silly::RouteOptions = silly::RouteOptions {
    }) {
        silly::patch(router, path, action, options);
    }

fn delete<R>(router: silly::Router<R>&, path: u8[:], action: R,
    options: silly::RouteOptions = silly::RouteOptions {
    }) {
        silly::delete(router, path, action, options);
    }

fn head<R>(router: silly::Router<R>&, path: u8[:], action: R,
    options: silly::RouteOptions = silly::RouteOptions {
    }) {
        silly::head(router, path, action, options);
    }

fn options<R>(router: silly::Router<R>&, path: u8[:], action: R,
    options: silly::RouteOptions = silly::RouteOptions {
    }) {
        silly::options(router, path, action, options);
    }

fn connect<R>(router: silly::Router<R>&, path: u8[:], action: R,
    options: silly::RouteOptions = silly::RouteOptions {
    }) {
        silly::connect(router, path, action, options);
    }

fn allow_connect<R>(router: silly::Router<R>&, enabled: bool = true) {
    silly::allow_connect(router, enabled);
}

fn any<R>(router: silly::Router<R>&, path: u8[:], action: R,
    options: silly::RouteOptions = silly::RouteOptions {
    }) {
        silly::any(router, path, action, options);
    }

fn prefix<R>(router: silly::Router<R>&, path: u8[:], actions: R[:],
    options: silly::RouteOptions = silly::RouteOptions {
    }) {
        silly::prefix(router, path, actions, options);
    }

fn scope<R, F>(router: silly::Router<R>&, prefix: u8[:]) {
    silly::scope(router, prefix, F);
}

fn host<R, F>(router: silly::Router<R>&, name: u8[:]) {
    silly::host(router, name, F);
}

fn alias<R>(router: silly::Router<R>&, name: u8[:]) {
    silly::alias(router, name);
}

fn listener<R, F>(router: silly::Router<R>&, listener_id: i64) {
    silly::listener(router, listener_id, F);
}

fn bind_host<R>(router: silly::Router<R>&, listener_id: i64, scope_name: u8[:], pattern: u8[:]) {
    silly::bind_host(router, listener_id, scope_name, pattern);
}

fn bind_host<R>(router: silly::Router<R>&, scope_name: u8[:], pattern: u8[:]) {
    silly::bind_host(router, scope_name, pattern);
}

fn default_host<R>(router: silly::Router<R>&) {
    silly::default_host(router);
}

fn default_host<R>(router: silly::Router<R>&, scope_name: u8[:]) {
    silly::default_host(router, scope_name);
}

fn bind_default_host<R>(router: silly::Router<R>&, listener_id: i64, scope_name: u8[:]) {
    silly::bind_default_host(router, listener_id, scope_name);
}

fn execution<R>(router: silly::Router<R>&, policy: silly::ExecutionClass) {
    silly::execution(router, policy);
}

fn configure_early_hints<R>(router: silly::Router<R>&, fields: silly::HeaderView[:]) {
    silly::configure_early_hints(router, fields);
}

fn status<R>(router: silly::Router<R>&, path: u8[:], action: R,
    options: silly::StatusOptions = silly::StatusOptions {
    }) {
        silly::status(router, path, action, options);
    }

fn prometheus<R>(router: silly::Router<R>&, path: u8[:], action: R,
    options: silly::PrometheusOptions = silly::PrometheusOptions {
    }) {
        silly::prometheus(router, path, action, options);
    }

fn max_reprocesses<R>(router: silly::Router<R>&, limit: i64) {
    silly::max_reprocesses(router, limit);
}

fn redirect<R>(router: silly::Router<R>&, path: u8[:], url: u8[:],
    options: silly::RedirectOptions = silly::RedirectOptions {
    }) {
        silly::redirect(router, path, url, options);
    }

fn internal_redirect<R>(router: silly::Router<R>&, path: u8[:], url: u8[:], status: i32 = 302) {
    silly::internal_redirect(router, path, url, status);
}

fn error_doc<R>(router: silly::Router<R>&, status: i32, url: const u8[:]) {
    silly::error_doc(router, status, url);
}

fn error_doc<R>(router: silly::Router<R>&, options: silly::ErrorDocOptions) {
    silly::error_doc(router, options);
}

fn error_docs<R>(router: silly::Router<R>&, statuses: const i32[:], url: const u8[:]) {
    silly::error_docs(router, statuses, url);
}

fn reproxy<R>(router: silly::Router<R>&, enabled: bool = true) {
    silly::reproxy(router, enabled);
}

fn reproxy<R>(router: silly::Router<R>&, options: silly::ReproxyOptions) {
    silly::reproxy(router, options);
}

fn reproxy_remote_enabled<R>(router: silly::Router<R>&, enabled: bool = true) {
    silly::reproxy_remote_enabled(router, enabled);
}

fn max_delegations<R>(router: silly::Router<R>&, limit: i64) {
    silly::max_delegations(router, limit);
}
