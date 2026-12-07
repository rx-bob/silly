void head_proof(void) {
    HeadProbe probe = { 0 };
    Scan first;
    silly_Limits_g5 limits;
    __CPROVER_havoc_object(&first);
    __CPROVER_havoc_object(&limits);
    ASSUME(silly_valid_g5(limits));
    ASSUME(scan_invariant(&first));
    probe.cursor = first.checked_bytes_g;
    probe.initial_line_start = first.line_start_g;
    ASSUME(probe.cursor <= limits.head_bytes_max_g && probe.cursor < INT64_MAX);
    first.result_g.tag = HEAD(NeedMore);
    probe.colon = arbitrary_i64();
    probe.current_byte = arbitrary_byte();
    probe.request_class = arbitrary_byte();
    probe.name_ok = arbitrary_byte() & 1;
    probe.value_ok = arbitrary_byte() & 1;

    int64_t long_length = arbitrary_i64();
    ASSUME(long_length >= probe.cursor + 1);
    Scan longer = first;
    silly_HeadResult_g5 short_result =
        silly_scan_head_g5(&probe, &first, &probe.head_base, probe.cursor + 1, limits);
    CHECK(!probe.stopped_at_cut, "one-octet delivery returns normally");
    probe.stopped_at_cut = 0;
    silly_HeadResult_g5 long_result =
        silly_scan_head_g5(&probe, &longer, &probe.head_base, long_length, limits);
    CHECK(short_result.tag == long_result.tag &&
              __CPROVER_array_equal((const unsigned char (*)[sizeof(Scan)]) & first,
                  (const unsigned char (*)[sizeof(Scan)]) & longer),
        "grouped and single-octet scans agree at the induction cut");
    CHECK(probe.cursor <= longer.checked_bytes_g && longer.checked_bytes_g <= probe.cursor + 1,
        "scanner consumes at most the presented octet");
    if (long_result.tag == HEAD(NeedMore)) {
        CHECK(probe.stopped_at_cut == (long_length > longer.checked_bytes_g),
            "active scan with more available input continues the loop");
        CHECK(longer.checked_bytes_g == probe.cursor + 1 && scan_invariant(&longer),
            "active scanner advances and reestablishes its induction domain");
    } else {
        CHECK(!probe.stopped_at_cut, "terminal scanner returns without reading its suffix");
    }
}

void head_pause_proof(void) {
    HeadProbe probe = { 0 };
    Scan s;
    silly_Limits_g5 limits;
    __CPROVER_havoc_object(&s);
    __CPROVER_havoc_object(&limits);
    ASSUME(s.checked_bytes_g >= 0);
    if (s.result_g.tag == HEAD(NeedMore)) {
        ASSUME(silly_valid_g5(limits) && s.checked_bytes_g <= limits.head_bytes_max_g);
    }
    Scan expected_state = s;
    int64_t length = s.checked_bytes_g;
    if (s.result_g.tag != HEAD(NeedMore)) {
        length = arbitrary_i64();
        ASSUME(length >= s.checked_bytes_g);
    } else if (length == limits.head_bytes_max_g) {
        expected_state.result_g.tag = HEAD(HeadLimit);
    }
    silly_HeadResult_g5 result = silly_scan_head_g5(&probe, &s, &probe.head_base, length, limits);
    CHECK(result.tag == expected_state.result_g.tag &&
              __CPROVER_array_equal((const unsigned char (*)[sizeof(Scan)]) & s,
                  (const unsigned char (*)[sizeof(Scan)]) & expected_state),
        "empty append or terminal scan preserves the cursor and parser state");
}

void eof_proof(void) {
    Scan scan;
    Reader r;
    __CPROVER_havoc_object(&scan);
    __CPROVER_havoc_object(&r);
    Scan finished_scan = scan;
    Reader finished_body = r;
    if (finished_scan.result_g.tag == HEAD(NeedMore)) {
        finished_scan.result_g.tag = HEAD(Truncated);
    }
    if (active(finished_body.status_g.tag)) {
        finished_body.status_g.tag = STATUS(Truncated);
    }
    CHECK(silly_finish_body_g5(&r).tag == finished_body.status_g.tag,
        "EOF after any active body pause truncates");
    CHECK(silly_finish_head_g5(&scan).tag == finished_scan.result_g.tag,
        "unfinished head truncates at EOF");
    same_reader(&r, &finished_body);
    CHECK(__CPROVER_array_equal((const unsigned char (*)[sizeof(Scan)]) & scan,
              (const unsigned char (*)[sizeof(Scan)]) & finished_scan),
        "EOF preserves the head cursor");
}
