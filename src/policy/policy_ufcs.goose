import .acl.acl_codec;
import .acl.acl_eval;
import .acl.acl_policy;
import .acl.acl_predicates;
import .acl.acl_router;
import .acl.acl_types;
import .acl.trie_addr;
import .acl.trie_addr_build;
import .compression.compression_policy;
import .compression.compression_types;
import .cors_types;
import .expiry.expiry_policy;
import .expiry.expiry_types;
import .header_rewrite.header_rewrite;
import .header_rewrite.header_rewrite_types;
import .header_rewrite.upstream_rules;
import .request_env.request_env_policy;
import .response_policy;
import .response_policy_types;
import .throttle_response.throttle_router;
import .throttle_response.throttle_types;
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

fn compress<R>(router: silly::Router<R>&, policy: silly::CompressionOptions) {
    silly::compress(router, policy);
}

fn compress_minimum_size<R>(router: silly::Router<R>&, min_size: i64) {
    silly::compress_minimum_size(router, min_size);
}

fn expires<R>(router: silly::Router<R>&, policy: silly::ExpiryPolicy) {
    silly::expires(router, policy);
}

fn expires_off<R>(router: silly::Router<R>&) {
    silly::expires_off(router);
}

fn expires_seconds<R>(router: silly::Router<R>&, seconds: i64) {
    silly::expires_seconds(router, seconds);
}

fn expires_spec<R>(router: silly::Router<R>&, spec: u8[:]) {
    silly::expires_spec(router, spec);
}

fn setenv<R>(router: silly::Router<R>&, name: const u8[:], value: const u8[:]) {
    silly::setenv(router, name, value);
}

fn unsetenv<R>(router: silly::Router<R>&, name: const u8[:]) {
    silly::unsetenv(router, name);
}

fn unsetenv_many<R>(router: silly::Router<R>&, names: const u8[:][:]) {
    silly::unsetenv_many(router, names);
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

fn proxy_rewrite_header<R>(router: silly::Router<R>&, operation: silly::HeaderRewrite,
    name: u8[:], value: u8[:]) {
        silly::proxy_rewrite_header(router, operation, name, value);
    }

fn proxy_remove_header<R>(router: silly::Router<R>&, name: u8[:]) {
    silly::proxy_remove_header(router, name);
}

fn proxy_retain_headers<R>(router: silly::Router<R>&, names: const u8[:][:]) {
    silly::proxy_retain_headers(router, names);
}

fn proxy_remove_cookies<R>(router: silly::Router<R>&, names: const u8[:][:]) {
    silly::proxy_remove_cookies(router, names);
}

fn add_trusted_proxy(policy: silly::AclPolicy&, cidr_text: const u8[:]) {
    silly::add_trusted_proxy(policy, cidr_text);
}

fn set_trusted_proxies(policy: silly::AclPolicy&, cidrs: const u8[:][:]) {
    silly::set_trusted_proxies(policy, cidrs);
}

fn add_rule(policy: silly::AclPolicy&, rule: silly::AclRuleSpec) {
    silly::add_rule(policy, rule);
}

fn allow(policy: silly::AclPolicy&, predicates: const silly::AclPredicateSpec[:]) {
    silly::allow(policy, predicates);
}

fn deny(policy: silly::AclPolicy&, predicates: const silly::AclPredicateSpec[:]) {
    silly::deny(policy, predicates);
}

fn redirect(
    policy: silly::AclPolicy&,
    status: i32,
    location: const u8[:],
    predicates: const silly::AclPredicateSpec[:]
) {
    silly::redirect(policy, status, location, predicates);
}

fn respond(
    policy: silly::AclPolicy&,
    status: i32,
    body: const u8[:],
    headers: const silly::AclHeaderSpec[:],
    predicates: const silly::AclPredicateSpec[:]
) {
    silly::respond(policy, status, body, headers, predicates);
}

fn use_handler(policy: silly::AclPolicy&, handler_id: i64, predicates: const silly::AclPredicateSpec[:]) {
    silly::use_handler(policy, handler_id, predicates);
}

fn view(policy: silly::AclPolicy&) -> silly::CompiledAcl {
    return silly::acl_policy_view(policy);
}

fn proxy_retain_cookies<R>(router: silly::Router<R>&, names: const u8[:][:]) {
    silly::proxy_retain_cookies(router, names);
}

fn add(trie: silly::TrieAddr&, text: const u8[:]) -> silly::AclError {
    return silly::trie_addr_add(trie, text);
}

fn add_many(trie: silly::TrieAddr&, texts: const u8[:][:]) -> silly::AclError {
    return silly::trie_addr_add_many(trie, texts);
}

fn view(trie: silly::TrieAddr&) -> silly::CompiledTrieAddr {
    return silly::trie_addr_view(trie);
}

fn match_u32(trie: silly::CompiledTrieAddr, ip: u32) -> bool {
    return silly::trie_addr_match_u32(trie, ip);
}

fn match_ip(trie: silly::CompiledTrieAddr, text: const u8[:]) -> bool {
    return silly::trie_addr_match_ip(trie, text);
}

fn add(rules: silly::UpstreamHeaderRules&, name: u8[:], value: u8[:]) {
    silly::upstream_rules_field(rules, silly::HeaderRewrite.Add, name, value);
}

fn append(rules: silly::UpstreamHeaderRules&, name: u8[:], value: u8[:]) {
    silly::upstream_rules_field(rules, silly::HeaderRewrite.Append, name, value);
}

fn merge(rules: silly::UpstreamHeaderRules&, name: u8[:], value: u8[:]) {
    silly::upstream_rules_field(rules, silly::HeaderRewrite.Merge, name, value);
}

fn set(rules: silly::UpstreamHeaderRules&, name: u8[:], value: u8[:]) {
    silly::upstream_rules_field(rules, silly::HeaderRewrite.Set, name, value);
}

fn set_if_empty(rules: silly::UpstreamHeaderRules&, name: u8[:], value: u8[:]) {
    silly::upstream_rules_field(rules, silly::HeaderRewrite.SetIfEmpty, name, value);
}

fn unset(rules: silly::UpstreamHeaderRules&, name: u8[:]) {
    let names: const u8[:][1] = [name];
    silly::upstream_rules_name_list(rules, silly::HeaderRewrite.Unset, names, false, true);
}

fn unset_unless(rules: silly::UpstreamHeaderRules&, names: const u8[:][:]) {
    silly::upstream_rules_name_list(rules, silly::HeaderRewrite.UnsetUnless, names, false, true);
}

fn unset_cookies(rules: silly::UpstreamHeaderRules&, names: const u8[:][:]) {
    silly::upstream_rules_name_list(rules, silly::HeaderRewrite.CookieUnset, names, true, false);
}

fn unset_cookies_unless(rules: silly::UpstreamHeaderRules&, names: const u8[:][:]) {
    silly::upstream_rules_name_list(rules, silly::HeaderRewrite.CookieUnsetUnless, names, true, false);
}

fn program(rules: silly::UpstreamHeaderRules&) -> silly::HeaderRewriteProgram {
    return silly::upstream_rules_program(rules);
}

fn throttle_response<R>(router: silly::Router<R>&, enabled: bool = true) {
    silly::throttle_response_router(router, enabled);
}

fn throttle_response<R>(router: silly::Router<R>&, options: silly::ThrottleResponseOptions) {
    silly::throttle_response_router(router, options.enabled);
}

fn throttle_response_off<R>(router: silly::Router<R>&) {
    silly::throttle_response_off_router(router);
}
