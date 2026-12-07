
static _Bool admissible(const Reader *r) {
    return r->decoded_bytes_g >= 0 && r->decoded_bytes_g <= r->limits_g.bytes_max_g &&
           (r->phase_g.tag != PHASE(Data) ||
               (r->remaining_g > 0 &&
                   r->remaining_g <= r->limits_g.bytes_max_g - r->decoded_bytes_g)) &&
           r->line_g.len <= r->line_bytes_g && r->line_bytes_g <= r->limits_g.line_bytes_max_g &&
           r->limits_g.line_bytes_max_g <= 8192 && r->overhead_bytes_g >= 0 &&
           r->trailer_bytes_g >= 0 && r->chunk_count_g >= 0 && r->trailer_count_g >= 0;
}

void constructor_proof(void) {
    gs_stack *previous_stacks = gs_stks;
    gs_stack stacks[2] = { 0 };
    Reader reader_storage = { 0 };
    l8192_u8 line_storage = { 0 };
    gs_stks = stacks;
    stacks[0].top = (uint8_t *)&reader_storage;
    stacks[1].top = (uint8_t *)&line_storage;
    silly_BodyLimits_g5 limits;
    silly_BodyFraming_g5 framing;
    __CPROVER_havoc_object(&limits);
    __CPROVER_havoc_object(&framing);
    Reader r;
    silly_new_body_reader_g5(framing, arbitrary_i64(), limits, &r, 0);
    gs_stks = previous_stacks;
    CHECK(
        !active(r.status_g.tag) || admissible(&r), "constructor establishes the induction domain");
}

void metadata_proof(void) {
    Reader reader;
    __CPROVER_havoc_object(&reader);
    ASSUME(admissible(&reader) && reader.phase_g.tag != PHASE(Data));
    reader.status_g.tag = STATUS(Progress);
    int64_t decoded = reader.decoded_bytes_g;
    silly_chunk_metadata_byte_g5(&reader, arbitrary_byte(), 0);
    CHECK(reader.decoded_bytes_g == decoded, "metadata emits no payload bytes");
    CHECK(!active(reader.status_g.tag) ||
              (reader.status_g.tag == STATUS(Progress) && admissible(&reader)),
        "metadata preserves the outer-loop induction domain");
}
