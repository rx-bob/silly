namespace client_http_test;

import client from "../../../packages/client";
import quill from "../../../vendors/quill";
import shared from "../shared";
import silly from "../../../";
import test_helpers from "../../support/shared";

import std;

import.client_http_decoding;
import.client_http_helpers;
import.client_http_methods;
import.client_http_responses;

extern fn test_pid() -> i32 = "getpid";

fn outbound_logging() {
    let path = str("/tmp/silly-client-outbound-", test_pid(), ".log");
    assert(write_file(path, ""));
    var logger = quill::new(quill::Config {
            level: quill::DEBUG,
            format: quill::Format.Json,
            output: quill::Output.File {
                path: path,
            },
            time: quill::Time.Off,
            ..
        });
    var client = client_http::start(silly_client::ClientOptions {
            logger: logger,
            ..
        });
    let invalid = silly_client::submit(client, "credential-marker");
    assert(!invalid.ok);
    var first = client_http::submit(client, "/redirect?private-query-marker", silly_client::RequestOptions {
            correlation: "correlation-42",
            ..
        });
    assert(client_http::body(client, first) == "redirect body");
    assert(silly_client::snapshot(first).ok);
    var url: u8[4096] = [0; 4096];
    let target = silly_client::redirect_url(first, url);
    assert(target.ok);
    var next = silly_client::follow_redirect(client, first, url[..target.count]);
    assert(next.ok);
    assert(client_http::body(client, next.request) == "none");
    assert(silly_client::release(first).ok);
    assert(silly_client::release(next.request).ok);
    var cancelled = client_http::submit(client, "/slow-upload?private-query-marker");
    assert(silly_client::abandon(cancelled).ok);
    client_test::finish(client);
    proxy_after_finish(logger);
    quill::close(logger);
    var output: u8[>..] = [];
    assert(read_file(path, output));
    var lines = 0;
    for byte in output {
        if byte == '\n' {
            lines += 1;
        }
    }
    assert(lines == 6);
    assert(find(output, "\"redirect_hop\":1") >= 0);
    assert(find(output, "\"correlation\":\"correlation-42\"") >= 0);
    let receipt_prefix = "\"status\":2,\"error\":0,\"phase\":4,\"status_code\":200,\"redirect_hop\":0,";
    assert(find(output, str(receipt_prefix, "\"correlation\":\"receipt-1\"")) >= 0);
    assert(find(output, str(receipt_prefix, "\"correlation\":\"receipt-2\"")) >= 0);
    assert(find(output, "credential-marker") < 0);
    assert(find(output, "private-query-marker") < 0);
    quiet_logging(path);
    delete_file(path);
}

fn proxy_after_finish(logger: quill::Logger) {
    var first = proxy_receipt_epoch(logger, "receipt-1");
    var copied = first;
    var second = proxy_receipt_epoch(logger, "receipt-2");
    assert(silly_client::abandon(second).error == silly_client::ClientError.Stale);
    assert(silly_client::abandon(first).error == silly_client::ClientError.Stale);
    assert(silly_client::abandon(copied).error == silly_client::ClientError.Stale);
}

fn proxy_receipt_epoch(logger: quill::Logger, correlation: u8[:]) -> silly_client::ClientRequest {
    var stopped = client_http::start();
    var proxy_client = stopped;
    proxy_client.logger = logger;
    proxy_client.has_logger = true;
    proxy_client.proxy_owned = true;
    var proxy_request = client_http::submit(proxy_client, "/auth?private-query-marker", silly_client::RequestOptions {
            correlation: correlation,
            ..
        });
    assert(client_http::body(proxy_client, proxy_request) == "none");
    assert(silly_client::snapshot(proxy_request).ok);
    assert(silly_client::snapshot(proxy_request).ok);
    client_test::finish(stopped);
    return proxy_request;
}

fn quiet_logging(path: u8[:]) {
    assert(write_file(path, ""));
    var info = quill::new(quill::Config {
            level: quill::INFO,
            format: quill::Format.Json,
            output: quill::Output.File {
                path: path,
            },
            time: quill::Time.Off,
            ..
        });
    var quiet = client_http::start(silly_client::ClientOptions {
            logger: info,
            ..
        });
    assert(!silly_client::submit(quiet, "credential-marker").ok);
    client_test::finish(quiet);
    quill::close(info);
    var output: u8[>..] = [];
    assert(read_file(path, output));
    assert(output.len == 0);
}

fn::main() {
    client_http_test::outbound_logging();
    client_http_methods::methods();
    client_http_methods::stream_upload(true);
    client_http_methods::stream_upload(false);
    client_http_methods::slow_producer();
    client_http_methods::duplex();
    client_http_methods::rejected_headers();
    client_http_methods::upload_bounds();
    client_http_methods::native_header_cap();
    client_http_responses::final_headers();
    client_http_responses::trailers();
    client_http_responses::interim_limit();
    client_http_responses::capture_informational();
    client_http_responses::capture_byte_limit();
    client_http_responses::bodyless_and_errors();
    client_http_responses::redirects();
    client_http_decoding::coding("/gzip", "gzip");
    client_http_decoding::coding("/deflate", "deflate");
    client_http_decoding::negotiation();
    client_http_decoding::decoded_pause();
    client_http_decoding::gzip_members();
    client_http_decoding::empty_member_progress();
    client_http_decoding::failures();
    client_http_decoding::collection();
    print("client methods, uploads, final headers, redirects, raw/decoded bodies and bounded collect passed");
}
