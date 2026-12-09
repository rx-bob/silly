import.cors_types;
import.header_rewrite.header_rewrite;
import.header_rewrite.header_rewrite_types;
import.response_policy;
import.response_policy_types;
import src.routing.types.route_types;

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

fn rewrite_header<R>(router: silly::Router<R>&, operation: silly::HeaderRewrite,
    name: u8[:], value: u8[:], phase: silly::HeaderRewritePhase = silly::HeaderRewritePhase.Final) {
    silly::rewrite_header(router, operation, name, value, phase);
}

fn remove_header<R>(router: silly::Router<R>&, name: u8[:],
    phase: silly::HeaderRewritePhase = silly::HeaderRewritePhase.Final) {
    silly::remove_header(router, name, phase);
}

fn retain_headers<R>(router: silly::Router<R>&, names: const u8[:][:],
    phase: silly::HeaderRewritePhase = silly::HeaderRewritePhase.Final) {
    silly::retain_headers(router, names, phase);
}
