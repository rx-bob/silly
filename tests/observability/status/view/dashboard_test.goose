namespace dashboard_test;

import quill from "../../../../vendors/quill";
import silly from "../../../..";

import std;

fn selected(target: u8[:], allowed: i64, expected: i64, error: i32 = 0) {
    let mask, result = silly::status_selected_modules(target, allowed);
    assert(result == error);
    assert(mask == expected);
}

fn selections() {
    selected("/ops", silly::STATUS_ALL, silly::STATUS_ALL);
    selected("/ops?show=", 63, 0);
    selected("/ops?x=y&show=errors,events,ssl,unknown", 63, silly::STATUS_EVENTS | silly::STATUS_SSL);
    selected("/ops?show=events%2Crequests", silly::STATUS_REQUESTS, silly::STATUS_REQUESTS);
    selected("/ops?show=ssl&%73how=memory", 63, 0, 400);
    selected("/ops?show=%qq", 63, 0, 400);
    selected("/ops?show=missing", 63, 0);
}

fn dashboard() {
    var source = silly::StatusSource {
        expected: 1,
        epoch: 1,
        now: 10,
        started: 0,
        ..
    };
    source.frames[0].epoch = 1;
    source.frames[0].sampled = 10;
    source.frames[0].sequence = 1;
    source.frames[0].h2_pool_capacity = 2;
    source.frames[0].h2_pool_used = 2;
    source.frames[0].drain_outstanding = 1;
    var json: u8[>..] = [];
    assert(silly::status_json(source, silly::STATUS_ALL, json, 65536));
    var html: u8[>..] = [];
    assert(silly::status_dashboard(html, 65536, json, "/ops/private", silly::STATUS_ALL));
    assert(find(html, "HTTP/2 stream capacity") >= 0);
    assert(find(html, "2 / 2") >= 0);
    assert(find(html, "Unfinished drains") >= 0);
    assert(find(html, "Duration collection is off") >= 0);
    assert(find(html, "href='./private/json?show=main,requests,events,durations,memory,ssl'") >= 0);
    html.clear();
    json.clear();
    assert(silly::status_json(source, silly::STATUS_SSL, json, 65536));
    assert(silly::status_dashboard(html, 65536, json, "/ops/private/?secret=not-disclosed", silly::STATUS_SSL));
    assert(find(html, "<h2>TLS</h2>") >= 0);
    assert(find(html, "<h2>Events</h2>") < 0);
    assert(find(html, "href='./json?show=ssl'") >= 0);
    assert(find(html, "not-disclosed") < 0);
    html.clear();
    assert(!silly::status_dashboard(html, 500, json, "/ops", silly::STATUS_SSL));
    assert(html.len <= 500);
}

fn::main() {
    dashboard_test::selections();
    dashboard_test::dashboard();
}
