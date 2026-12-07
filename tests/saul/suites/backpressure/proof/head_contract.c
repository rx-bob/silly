typedef silly_HeadScan_g5 Scan;

typedef struct {
    int64_t cursor;
    int64_t colon;
    int64_t initial_line_start;
    uint8_t current_byte;
    uint8_t request_class;
    uint8_t name_ok;
    uint8_t value_ok;
    uint8_t head_base;
    uint8_t line_base;
    uint8_t name_base;
    uint8_t value_base;
    _Bool stopped_at_cut;
} HeadProbe;

#define HEAD(x) silly_HeadResult_g5_##x##_g_k

static uint8_t head_octet(HeadProbe *probe, uint8_t *base, int64_t index) {
    CHECK(base == &probe->head_base && index == probe->cursor,
        "scanner reads only the current octet");
    return probe->current_byte;
}

static uint8_t *head_slice(HeadProbe *probe, uint8_t *actual_base, int64_t start, int64_t end,
    uint8_t *required_base, int64_t required_start, int64_t required_end, uint8_t *token) {
    CHECK(actual_base == required_base && start == required_start && end == required_end &&
              0 <= start && start <= end,
        "classifier sees the same bounded line subrange");
    return token;
}

static silly_ParsedHead_g5 classify_request(HeadProbe *probe, void *base, int64_t length) {
    CHECK(base == &probe->line_base && length == probe->cursor - 1,
        "request line excludes CRLF and suffix");
    silly_ParsedHead_g5 parsed = { 0 };
    parsed.result_g.tag = probe->request_class;
    return parsed;
}

static int64_t classify_colon(
    HeadProbe *probe, void *base, int64_t length, int64_t delimiter, int64_t start) {
    CHECK(base == &probe->line_base && length == probe->cursor - 1 - probe->initial_line_start &&
              delimiter == ':' && start == 0,
        "search current header line");
    if (probe->colon >= 0 && probe->colon < length) {
        return probe->colon;
    }
    return -1;
}

static uint8_t classify_name(HeadProbe *probe, void *base, int64_t length) {
    CHECK(base == &probe->name_base && length == probe->colon, "classify exact header name");
    return probe->name_ok;
}

static uint8_t classify_value(
    HeadProbe *probe, void *base, int64_t length, int64_t expected_length) {
    CHECK(base == &probe->value_base && length == expected_length, "classify exact header value");
    return probe->value_ok;
}

static _Bool scan_invariant(const Scan *s) {
    return 0 <= s->line_start_g && s->line_start_g <= s->checked_bytes_g &&
           (!s->pending_cr_g || s->line_start_g < s->checked_bytes_g) &&
           0 <= s->header_section_start_g && s->header_section_start_g <= s->line_start_g &&
           0 <= s->field_count_g && s->field_count_g <= s->line_start_g;
}
