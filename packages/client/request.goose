namespace silly_client;

import quill from "../../vendors/quill";
import silly from "../..";

import std;

import .errors;
import .expect_policy;
import .http2_policy;
import .native;
import .pool_scheduler;
import .transport;
import .types;

const PROXY_KEEPALIVE_DEFAULT_MS = 2000;
const PROXY_KEEPALIVE_MAX_MS = 2147483647;

enum ContentDecoding {
    Raw,
    Automatic
}
struct RequestHeader {
    name: const u8[:],
    value: const u8[:]
}
struct RequestOptions {
    method: const u8[:] = "GET",
    headers: const RequestHeader[:] = [],
    body_mode: ClientBodyMode = ClientBodyMode.None,
    body: const u8[:] = "",
    body_length: i64 = -1,
    decoding: ContentDecoding = ContentDecoding.Raw,
    suppress_default_accept: bool = false,
    correlation: const u8[:] = "",
    capture_informational: bool = false,
    proxy_protocol: bool = false,
    proxy_header: u8[..112] = [],
    tls: UpstreamTlsOptions = UpstreamTlsOptions {
    },
    http2: UpstreamHttp2Options = UpstreamHttp2Options {
    },
    http3: UpstreamHttp3Options = UpstreamHttp3Options {
    },
    expect: UpstreamExpect = UpstreamExpect.Inherit,
    expect_timeout_ms: i64 = -1,
}

struct NativeSubmitOptions {
    hops: i64,
    capture_proxy_timing: bool,
    keepalive_timeout_ms: i64,
    pool: i64,
}

fn request_token(value: u8[:]) -> bool {
    return silly::valid_header_name(value);
}

fn request_name_equal(left: u8[:], right: u8[:]) -> bool {
    return silly::header_name_equal(left, right);
}

fn request_header_valid(header: RequestHeader, decoding: ContentDecoding) -> bool {
    if !request_token(header.name) {
        return false;
    }
    for name in["Content-Length", "Transfer-Encoding", "Trailer", "Connection", "Expect", "Upgrade"] {
        if request_name_equal(header.name, name) {
            return false;
        }
    }
    if decoding == ContentDecoding.Automatic && request_name_equal(header.name, "Accept-Encoding") {
        return false;
    }
    for byte in header.value {
        if (byte < 32 && byte != '\t') || byte == 127 {
            return false;
        }
    }
    return true;
}

fn request_headers(out: u8[>..]&, options: RequestOptions) -> ClientError {
    if options.headers.len > 128 {
        return ClientError.Limit;
    }
    var has_accept = false;
    for header in options.headers {
        has_accept = has_accept || request_name_equal(header.name, "Accept");
    }
    if options.suppress_default_accept && !has_accept {
        if options.headers.len == 128 {
            return ClientError.Limit;
        }
        out.append("Accept:\r\n");
    }
    for header in options.headers {
        if !request_header_valid(header, options.decoding) {
            return ClientError.Invalid;
        }
        let available = 16384 - out.len;
        if available < 4 || header.name.len > available - 4
            || header.value.len > available - 4 - header.name.len {
                return ClientError.Limit;
        }
        out.append(header.name);
        out.append(": ");
        out.append(header.value);
        out.append("\r\n");
    }
    return ClientError.None;
}

fn submit_request(client: Client, url: u8[:], options: RequestOptions = RequestOptions {
}) -> ClientSubmitResult {
    return submit_request_hop(client, url, options, NativeSubmitOptions {
        hops: 0,
        capture_proxy_timing: false,
        keepalive_timeout_ms: 0,
        pool: 0
    });
}

fn submit_proxy_request(client: Client, url: u8[:], options: RequestOptions,
    capture_proxy_timing: bool, keepalive_timeout_ms: i64 = PROXY_KEEPALIVE_DEFAULT_MS,
    pool: i64 = 0) -> ClientSubmitResult {
        return submit_request_hop(client, url, options, NativeSubmitOptions {
            hops: 0,
            capture_proxy_timing: capture_proxy_timing,
            keepalive_timeout_ms: keepalive_timeout_ms,
            pool: pool
        });
    }

fn submit_request_hop(client: Client, url: u8[:], options: RequestOptions,
    admission: NativeSubmitOptions) -> ClientSubmitResult {
        let hops = admission.hops;
        if options.method.len > 32 || !request_token(options.method) || options.body_length < - 1
            || options.correlation.len > 128 {
                outbound_failure(client, 1, hops, if options.correlation.len <= 128 {
                    options.correlation
                } else {
                    ""
                });
                return ClientSubmitResult {
                    ok: false,
                    error: ClientError.Invalid,
                    ..
                };
        }
        let resolved_tls = resolve_override_tls_options(options.tls);
        if !resolved_tls.ok {
            outbound_failure(client, 1, hops, if options.correlation.len <= 128 {
                options.correlation
            } else {
                ""
            });
            return ClientSubmitResult {
                ok: false,
                error: resolved_tls.error,
                ..
            };
        }
        let resolved_http2 = resolve_override_http2_options(options.http2);
        if !resolved_http2.ok {
            outbound_failure(client, 1, hops, if options.correlation.len <= 128 {
                options.correlation
            } else {
                ""
            });
            return ClientSubmitResult {
                ok: false,
                error: resolved_http2.error,
                ..
            };
        }
        let resolved_http3 = resolve_override_http3_options(options.http3);
        if !resolved_http3.ok {
            outbound_failure(client, 1, hops, if options.correlation.len <= 128 {
                options.correlation
            } else {
                ""
            });
            return ClientSubmitResult {
                ok: false,
                error: resolved_http3.error,
                ..
            };
        }
        if !valid_expect_timeout(options.expect_timeout_ms, true) {
            outbound_failure(client, 1, hops, if options.correlation.len <= 128 {
                options.correlation
            } else {
                ""
            });
            return ClientSubmitResult {
                ok: false,
                error: ClientError.Invalid,
                ..
            };
        }
        var headers: u8[>..] = [];
        let error = request_headers(headers, options);
        if error != ClientError.None {
            outbound_failure(client, if error == ClientError.Limit {
                10
            } else {
                1
            }, hops, options.correlation);
            return ClientSubmitResult {
                ok: false,
                error: error,
                ..
            };
        }
        return submit_http3_or_native(client, url, options, headers, admission, resolved_http3.policy);
    }

fn url_is_https(url: u8[:]) -> bool {
    return url.len >= 8 && url[0] == 'h' && url[1] == 't' && url[2] == 't' && url[3] == 'p'
        && url[4] == 's' && url[5] == ':' && url[6] == '/' && url[7] == '/';
}

fn url_is_unix(url: u8[:]) -> bool {
    if url.len < 5 {
        return false;
    }
    for i in 0..(url.len - 4) {
        if url[i] == 'u' && url[i + 1] == 'n' && url[i + 2] == 'i'
            && url[i + 3] == 'x' && url[i + 4] == ':' {
                return true;
        }
    }
    return false;
}

fn submit_http3_or_native(client: Client, url: u8[:], options: RequestOptions, headers: u8[:],
    admission: NativeSubmitOptions, policy: UpstreamHttp3Options) -> ClientSubmitResult {
        let eff_ratio = if policy.ratio >= 0 {
            policy.ratio
        } else {
            h3_client_ratio(client.epoch)
        };
        if eff_ratio <= 0 {
            return submit_native(client, url, options, headers, admission);
        }
        let is_https = url_is_https(url);
        let is_unix = url_is_unix(url);
        var roll = h3_next_roll(client.epoch);
        if is_https && !is_unix && !options.proxy_protocol
            && select_upstream_http3(is_https, is_unix, options.proxy_protocol, eff_ratio, roll) {
                let h3_res = h3_submit(client, url, options, headers, admission);
                if h3_res.ok {
                    return h3_res;
                }
        }
        return submit_native(client, url, options, headers, admission);
    }

fn submit_native(client: Client, url: u8[:], options: RequestOptions, headers: u8[:],
    admission: NativeSubmitOptions) -> ClientSubmitResult {
        let hops = admission.hops;
        let capture_proxy_timing = admission.capture_proxy_timing;
        let pool = admission.pool;
        let mode: i64 = match options.body_mode {
            None => 0,
            Buffered => 1,
            Stream => 2,
        };
        var settings: i64[>..] = [mode, options.body_length, if options.decoding == ContentDecoding.Automatic {
            1
        } else {
            0
        }, hops, if client.proxy_owned {
            if client.has_logger && quill::enabled(client.logger, quill::DEBUG) {
                2
            } else {
                1
            }
        } else {
            0
        }, admission.keepalive_timeout_ms];
        if options.capture_informational {
            settings[4] += 4;
        }
        if capture_proxy_timing {
            settings[4] += 8;
        }
        let has_tls_override = options.tls.verify_peer != UpstreamTlsVerify.Inherit
            || options.tls.ca_file.len > 0
            || options.tls.session_cache.mode != UpstreamTlsSessionCacheMode.Inherit;
        let has_h2_override = has_http2_override(options.http2);
        let has_expect = has_expect_override(options.expect, options.expect_timeout_ms);
        let result = if has_tls_override || has_h2_override || has_expect {
            submit_native_policy(client, url, options, headers, settings, pool)
        } else if options.proxy_protocol {
            settings.push(options.proxy_header.len);
            for byte in options.proxy_header {
                settings.push(byte);
            }
            for byte in options.correlation {
                settings.push(byte);
            }
            silly_client_request_with_proxy([client.epoch, pool], url, options.method, headers,
                options.body, settings)
        } else {
            for byte in options.correlation {
                settings.push(byte);
            }
            if pool != 0 {
                silly_client_pool_request([client.epoch, pool], url, options.method, headers,
                    options.body, settings)
            } else {
                silly_client_request(client.epoch, url, options.method, headers, options.body,
                    settings)
            }
        };
        if result < 0 {
            outbound_failure(client, -result, hops, options.correlation);
        }
        return native_submission(client, result, hops, pool);
    }

fn submit_native_policy(client: Client, url: u8[:], options: RequestOptions, headers: u8[:],
    settings: i64[>..]&, pool: i64) -> i64 {
        if options.proxy_protocol {
            settings.push(options.proxy_header.len);
            for byte in options.proxy_header {
                settings.push(byte);
            }
        }
        for byte in options.correlation {
            settings.push(byte);
        }
        let resolved = resolve_override_tls_options(options.tls);
        let tls_fields = pack_upstream_tls_fields(resolved.policy);
        let h2_fields = pack_override_http2_fields(options.http2);
        var texts: u8[>..] = [];
        texts.append(url);
        texts.append(options.method);
        texts.append(headers);
        texts.append(resolved.policy.ca_file);
        let lengths: i64[4] = [url.len, options.method.len, headers.len, resolved.policy.ca_file.len];
        let owner: i64[3] = [client.epoch, pool, if options.proxy_protocol {
            1
        } else {
            0
        }];
        if has_expect_override(options.expect, options.expect_timeout_ms) {
            let policy: i64[11] = [
                tls_fields[0], tls_fields[1], tls_fields[2], tls_fields[3], tls_fields[4], tls_fields[5],
                h2_fields[0], h2_fields[1], h2_fields[2],
                pack_client_expect_code(resolve_override_expect(options.expect)),
                options.expect_timeout_ms,
            ];
            return silly_client_request_with_policy(owner, texts, lengths, options.body, settings, policy);
        }
        let policy: i64[9] = [
            tls_fields[0], tls_fields[1], tls_fields[2], tls_fields[3], tls_fields[4], tls_fields[5],
            h2_fields[0], h2_fields[1], h2_fields[2],
        ];
        return silly_client_request_with_policy(owner, texts, lengths, options.body, settings, policy);
    }

fn native_submission(client: Client, result: i64, hops: i64, pool: i64) -> ClientSubmitResult {
    var submitted = ClientSubmitResult {
        ok: result > 0,
        request: ClientRequest {
            epoch: if result > 0 {
                client.epoch
            } else {
                0
            },
            token: if result > 0 {
                result
            } else {
                0
            },
            ..
        },
        error: if result < 0 {
            client_error(-result)
        } else {
            ClientError.None
        },
    };
    if result > 0 {
        submitted.request.pool_owned = pool != 0;
        if pool != 0 {
            service_pool_selection(client.epoch);
        }
        submitted.request.logger = client.logger;
        submitted.request.has_logger = client.has_logger;
        submitted.request.proxy_owned = client.proxy_owned;
        submitted.request.redirect_hops = hops;
    }
    return submitted;
}

fn write_upload(request: ClientRequest, bytes: u8[:]) -> ClientReadResult {
    if (request.token & H3_TOKEN_BIT) != 0 {
        return h3_write_upload(request, bytes);
    }
    return client_read_result(silly_client_upload(request.epoch, request.token, bytes));
}

fn finish_upload(request: ClientRequest) -> ClientOperation {
    if (request.token & H3_TOKEN_BIT) != 0 {
        return h3_finish_upload(request);
    }
    return client_operation(silly_client_upload_end(request.epoch, request.token));
}
