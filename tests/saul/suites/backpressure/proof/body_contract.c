typedef silly_BodyReader_g5 Reader;
typedef silly_BodyRead_g5 Read;

typedef struct {
    uint8_t input_cell;
    uint8_t output_cell;
    int64_t input_size;
    int64_t output_size;
    int64_t work;
    int64_t consumed;
    int64_t produced;
    int64_t count;
    Reader *entry;
    Reader *before;
    Reader *expected;
    _Bool at_cut;
    _Bool metadata_called;
    _Bool copy_called;
    _Bool wrote;
    int64_t copy_index;
    uint8_t saved_byte;
    uint8_t initial_output;
} BodyProbe;

#define STATUS(x) silly_BodyStatus_g5_##x##_g_k
#define PHASE(x) silly_BodyPhase_g5_##x##_g_k
#define FIXED silly_BodyFraming_g5_Fixed_g_k
#define CHECK(p, msg) __CPROVER_assert((p), msg)
#define ASSUME(p) __CPROVER_assume(p)

static int64_t arbitrary_i64(void) {
    int64_t n;
    __CPROVER_havoc_object(&n);
    return n;
}

static uint8_t arbitrary_byte(void) {
    uint8_t b;
    __CPROVER_havoc_object(&b);
    return b;
}

static uint8_t line_octet(Reader *r, int64_t index) {
    CHECK(index >= 0 && index < r->line_g.len && index < 8192, "metadata scratch read in bounds");
    return arbitrary_byte();
}

static int64_t smaller(int64_t a, int64_t b) {
    if (a < b) {
        return a;
    }
    return b;
}

static _Bool active(uint8_t status) {
    return status == STATUS(Progress) || status == STATUS(NeedInput) ||
           status == STATUS(NeedOutput);
}

static void same_reader(const Reader *a, const Reader *b) {
    CHECK(__CPROVER_array_equal((const unsigned char (*)[sizeof(Reader)])a,
              (const unsigned char (*)[sizeof(Reader)])b),
        "whole reader state agrees with serial execution");
}

static void cut(BodyProbe *probe, Reader *r, Read *result) {
    Reader initialized = *probe->entry;
    initialized.status_g.tag = STATUS(Progress);
    CHECK(active(probe->entry->status_g.tag) && probe->work > 0,
        "only an active configured call enters the loop");
    CHECK(result->consumed_g == 0 && result->produced_g == 0,
        "loop base has empty input/output prefixes");
    same_reader(r, &initialized);
    probe->at_cut = 1;

    *r = *probe->before;
    result->status_g.tag = arbitrary_byte();
    result->consumed_g = probe->consumed;
    result->produced_g = probe->produced;
    *probe->expected = *probe->before;
    probe->count = smaller(probe->before->remaining_g,
        smaller(probe->input_size - probe->consumed,
            smaller(probe->output_size - probe->produced, probe->work - probe->consumed)));
}

static void begin_copy(BodyProbe *probe, int64_t iterations) {
    CHECK(
        !probe->metadata_called && !probe->copy_called && probe->before->phase_g.tag == PHASE(Data),
        "one payload operation at this cursor");
    CHECK(iterations == probe->count && probe->count > 0, "maximal admissible payload prefix");
    probe->copy_called = 1;
    probe->copy_index = arbitrary_i64();
    ASSUME(0 <= probe->copy_index && probe->copy_index < iterations);
}

static uint8_t *destination(BodyProbe *probe, uint8_t *base, int64_t index) {
    CHECK(base == &probe->output_cell && index == probe->produced + probe->copy_index &&
              index >= 0 && index < probe->output_size,
        "exact writable destination for every copied byte");
    probe->wrote = 1;
    return &probe->output_cell;
}

static uint8_t source(BodyProbe *probe, uint8_t *base, int64_t index) {
    CHECK(base == &probe->input_cell && index == probe->consumed + probe->copy_index &&
              index >= 0 && index < probe->input_size,
        "exact readable source for every copied byte");
    return probe->input_cell;
}

static uint8_t metadata_input(BodyProbe *probe, uint8_t *base, int64_t index) {
    CHECK(base == &probe->input_cell && index == probe->consumed && index >= 0 &&
              index < probe->input_size,
        "metadata uses exactly the next wire byte");
    return probe->input_cell;
}

static void metadata(BodyProbe *probe, Reader *r, uint8_t byte, int64_t stack) {
    CHECK(!probe->copy_called && !probe->metadata_called &&
              probe->before->phase_g.tag != PHASE(Data) &&
              probe->before->status_g.tag == STATUS(Progress) && byte == probe->input_cell,
        "serial metadata call has identical arguments");
    same_reader(r, probe->before);
    probe->metadata_called = 1;
    __CPROVER_havoc_object(r);
    *probe->expected = *r;
}

static void backedge(BodyProbe *probe, Reader *r, Read *result) {
    CHECK(probe->input_cell == probe->saved_byte, "reader leaves the wire byte unchanged");
    CHECK(probe->consumed < probe->input_size && probe->consumed < probe->work &&
              probe->before->status_g.tag == STATUS(Progress),
        "active iteration has input and work");
    if (probe->before->phase_g.tag == PHASE(Data)) {
        CHECK(probe->copy_called && !probe->metadata_called && probe->wrote &&
                  probe->output_cell == probe->saved_byte,
            "every payload octet is copied unchanged");
        CHECK(probe->count > 0 && probe->count <= probe->input_size - probe->consumed &&
                  probe->count <= probe->output_size - probe->produced &&
                  probe->count <= probe->work - probe->consumed &&
                  probe->count <= probe->before->remaining_g,
            "bounded positive payload progress");
        probe->expected->remaining_g -= probe->count;
        probe->expected->decoded_bytes_g += probe->count;
        if (probe->expected->remaining_g == 0) {
            if (probe->expected->framing_g.tag == FIXED) {
                probe->expected->phase_g.tag = PHASE(Done);
                probe->expected->status_g.tag = STATUS(Complete);
            } else {
                probe->expected->phase_g.tag = PHASE(DataCR);
            }
        }
        CHECK(result->consumed_g == probe->consumed + probe->count &&
                  result->produced_g == probe->produced + probe->count,
            "exact payload cursor and output length");
    } else {
        CHECK(probe->metadata_called && !probe->copy_called &&
                  probe->output_cell == probe->initial_output &&
                  result->consumed_g == probe->consumed + 1 &&
                  result->produced_g == probe->produced,
            "one metadata byte, no output");
    }
    same_reader(r, probe->expected);
    ASSUME(0);
}
