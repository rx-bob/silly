void proof(void) {
    BodyProbe probe = { 0 };
    Reader entry;
    Reader before;
    Reader expected;
    __CPROVER_havoc_object(&entry);
    __CPROVER_havoc_object(&before);
    probe.entry = &entry;
    probe.before = &before;
    probe.expected = &expected;
    probe.input_size = arbitrary_i64();
    probe.output_size = arbitrary_i64();
    probe.work = arbitrary_i64();
    probe.consumed = arbitrary_i64();
    probe.produced = arbitrary_i64();
    ASSUME(probe.input_size >= 0 && probe.output_size >= 0 && probe.consumed >= 0 &&
           probe.consumed <= probe.input_size);
    ASSUME(probe.produced >= 0 && probe.produced <= probe.consumed &&
           probe.produced <= probe.output_size);
    ASSUME(probe.work <= 0 || probe.consumed <= probe.work);
    ASSUME(!active(before.status_g.tag) || before.status_g.tag == STATUS(Progress));
    if (before.phase_g.tag == PHASE(Data) && active(before.status_g.tag)) {
        ASSUME(before.remaining_g > 0 && before.decoded_bytes_g >= 0 &&
               before.remaining_g <= INT64_MAX - before.decoded_bytes_g);
    }
    probe.input_cell = arbitrary_byte();
    probe.saved_byte = probe.input_cell;
    probe.output_cell = arbitrary_byte();
    probe.initial_output = probe.output_cell;
    Reader reader = entry;
    Read result = silly_read_body_g5(&probe, &reader, &probe.input_cell, probe.input_size,
        &probe.output_cell, probe.output_size, probe.work, 0);
    CHECK(probe.output_cell == probe.initial_output && probe.input_cell == probe.saved_byte,
        "pause preserves both buffers");
    Reader final = entry;
    if (probe.at_cut) {
        final = before;
    }
    if (!probe.at_cut) {
        CHECK(!active(entry.status_g.tag) || probe.work <= 0, "valid active call reaches the loop");
        if (active(entry.status_g.tag)) {
            final.status_g.tag = STATUS(InvalidLimits);
        }
        CHECK(result.consumed_g == 0 && result.produced_g == 0,
            "terminal or invalid call consumes nothing");
    } else {
        CHECK(!probe.copy_called && !probe.metadata_called, "return consumes no unaccounted bytes");
        CHECK(result.consumed_g == probe.consumed && result.produced_g == probe.produced,
            "pause retains both cursors");
        if (active(before.status_g.tag)) {
            if (probe.consumed == probe.input_size) {
                final.status_g.tag = STATUS(NeedInput);
            } else if (probe.consumed == probe.work) {
                final.status_g.tag = STATUS(Progress);
            } else {
                CHECK(before.phase_g.tag == PHASE(Data) && probe.produced == probe.output_size,
                    "only exhausted output can block with input and work remaining");
                final.status_g.tag = STATUS(NeedOutput);
            }
        }
    }
    CHECK(result.status_g.tag == final.status_g.tag, "correct terminal or scheduling status");
    same_reader(&reader, &final);
}
