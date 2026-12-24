import .context;
import .endpoint;
import src.policy.request_env.request_env_types;
import src.policy.request_env.request_env_view;
import src.request.forms.request;

fn respond_text<A, S>(ctx: silly::Context<A, S> & , status: i32, payload: u8[:]) -> silly::ResponseError {
    return silly::respond_text(ctx, status, payload);
}

fn respond_empty<A, S>(ctx: silly::Context<A, S> & , status: i32) -> silly::ResponseError {
    return silly::respond_empty(ctx, status);
}

fn reject_text<A, S>(ctx: silly::Context<A, S> & , status: i32, payload: u8[:]) {
    silly::reject_text(ctx, status, payload);
}

fn reject_empty<A, S>(ctx: silly::Context<A, S> & , status: i32) {
    silly::reject_empty(ctx, status);
}

fn reject<A, S>(ctx: silly::Context<A, S> & ) {
    silly::reject(ctx);
}

fn decline<A, S>(ctx: silly::Context<A, S> & ) {
    silly::decline(ctx);
}

fn client_addr<A, S>(ctx: silly::Context<A, S> & ) -> silly::PeerAddress {
    return silly::client_addr(ctx);
}

fn actual_peer_addr<A, S>(ctx: silly::Context<A, S> & ) -> silly::PeerAddress {
    return silly::actual_peer_addr(ctx);
}

fn client_ip<A, S>(ctx: silly::Context<A, S> & ) -> const u8[:] {
    return silly::client_ip(ctx);
}

fn actual_peer_ip<A, S>(ctx: silly::Context<A, S> & ) -> const u8[:] {
    return silly::actual_peer_ip(ctx);
}

fn resolve_forwarding_endpoints<A, S>(ctx: silly::Context<A, S> & , need_peer: bool,
    need_local: bool) -> silly::ForwardingEndpoints {
        return silly::resolve_forwarding_endpoints(ctx, need_peer, need_local);
    }

fn env<A, S>(ctx: silly::Context<A, S> & , name: const u8[:]) -> silly::FieldValue {
    return silly::env(ctx, name);
}

fn request_env<A, S>(ctx: silly::Context<A, S> & ) -> silly::RequestEnvView {
    return silly::request_env(ctx);
}
