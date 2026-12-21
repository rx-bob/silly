#ifndef SILLY_QUIC_TELEMETRY_H
#define SILLY_QUIC_TELEMETRY_H

#include "../quic_internal.h"

int64_t silly_quic_conn_telemetry_fill(
    const QuicConn *qc, QuicI64Slice out_i64, QuicBytes out_text);

int64_t silly_quic_engine_conn_telemetry(
    int64_t handle, int64_t conn_id, QuicI64Slice out_i64, QuicBytes out_text);

#endif
