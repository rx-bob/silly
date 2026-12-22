namespace standalone;

import silly from "../../..";

import http3.conns;
import http3.dispatch;
import http3.sched_runtime;

fn quic_drain_step(conn_table: H3ConnTable&, sched: http3::H3PriorityScheduler&, target: H3DispatchTarget,
    now_ms: i64, drain_deadline_ms: i64, has_timeout: bool) -> bool {
        let expired = has_timeout && now_ms >= drain_deadline_ms;
        for i in conn_table.slots.len {
            if conn_table.slots[i].active {
                let idle = conn_table.slots[i].conn.active == 0
                    && conn_table.slots[i].running_requests == 0
                    && conn_table.slots[i].streaming_requests == 0
                    && sched.active_count == 0;
                if idle || expired {
                    h3_close_with_err(conn_table, i, target, http3_wire::H3_NO_ERROR);
                }
            }
        }
        return (conn_table.active_count == 0 && sched.active_count == 0) || expired;
    }

fn maybe_publish_h3_status(epoch: i64, worker_idx: i64, conn_table: H3ConnTable&, draining: bool,
    h3_status_seq: i64&, h3_status_last_ms: i64&) {
        let status_now = silly::status_clock();
        if h3_status_last_ms >= 0 && status_now - h3_status_last_ms < silly::STATUS_PERIOD_MS {
            return;
        }
        h3_status_seq += 1;
        h3_status_last_ms = status_now;
        var frame = silly::H3StatusFrame {
            epoch: epoch,
            worker_idx: worker_idx,
            sequence: h3_status_seq,
            sampled_ms: status_now,
            ..
        };
        for ci in conn_table.slots.len {
            if conn_table.slots[ci].active {
                frame.connections += 1;
                frame.established += 1;
                frame.open_streams += conn_table.slots[ci].open_bidi_count;
                frame.running_streams += conn_table.slots[ci].running_requests;
                frame.streaming_streams += conn_table.slots[ci].streaming_requests;
                if draining {
                    frame.draining += 1;
                }
            }
        }
        silly::h3_status_publish(frame);
    }
