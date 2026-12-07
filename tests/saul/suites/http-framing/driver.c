
void proof(void) {
    static gs_stack stacks[3];
    static silly_BodyReader_g5 reader;
    static silly_BodyReader_g5 constructor_reader;
    static l8192_u8 line;
    gs_stks = stacks;
    stacks[0].top = (uint8_t *)&reader;
    stacks[1].top = (uint8_t *)&constructor_reader;
    stacks[2].top = (uint8_t *)&line;
    uint8_t byte, tail;
    _Bool after_cr;
    __CPROVER_havoc_object(&byte);
    __CPROVER_havoc_object(&tail);
    __CPROVER_havoc_object(&after_cr);
    __CPROVER_assert(chunk_separator_g(byte, after_cr, 0), "chunk-data CRLF separator");
    __CPROVER_assert(
        chunk_terminator_g(byte, tail, 0), "chunked body stops at the empty trailer line");
    __CPROVER_assert(head_terminator_g(byte, tail), "request head stops at the empty line");
}
