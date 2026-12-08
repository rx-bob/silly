import.cors_types;
import.response_policy;

fn cors<R>(router: silly::Router<R>&, policy: silly::CorsPolicy) {
    silly::cors(router, policy);
}

fn error_policy<R>(router: silly::Router<R>&, tag: i64) {
    silly::error_policy(router, tag);
}

fn request_errors<R>(router: silly::Router<R>&, setting: silly::RequestErrorLog) {
    silly::request_errors(router, setting);
}

fn server_timing<R>(router: silly::Router<R>&, mode: silly::ServerTiming) {
    silly::server_timing(router, mode);
}
