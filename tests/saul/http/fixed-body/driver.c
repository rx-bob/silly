

static int64_t symbolic_i64(void) {
    int64_t value;
    __CPROVER_havoc_object(&value);
    return value;
}

void proof(void) {
    static gs_stack stacks[2];
    static silly_BodyReader_g5 reader_storage;
    static l8192_u8 line_storage;
    gs_stks = stacks;
    stacks[0].top = (uint8_t *)&reader_storage;
    stacks[1].top = (uint8_t *)&line_storage;
    int64_t length = symbolic_i64();
    int64_t already = symbolic_i64();
    int64_t offered = symbolic_i64();
    __CPROVER_assume(0 <= already && already <= length);
    __CPROVER_assume(0 <= offered && offered <= 8);
    __CPROVER_assert(fixed_step_g(length, already, offered, symbolic_i64(), 0),
                     "fixed-length read preserves the message boundary and bytes");
}
