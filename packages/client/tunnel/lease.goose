namespace silly_client;

import native;
import pool_scheduler;
import tunnel.types;

fn tunnel_pool_reserve(lease: TunnelLeaseState&, url_out: u8[..2048]&,
    unix_out: u8[..256]&) -> bool {
        if lease.epoch == 0 || lease.pool_id <= 0 {
            return false;
        }
        var info_fields: i64[5] = [0; 5];
        var weights: i64[64] = [0; 64];
        var leases: i64[64] = [0; 64];
        var url_buf: u8[2048] = [0; 2048];
        var unix_buf: u8[256] = [0; 256];
        for attempt in 16 {
            let count = silly_client_tunnel_pool_info(lease.epoch, lease.pool_id, info_fields,
                weights, leases);
            if count <= 0 || count > 64 {
                return false;
            }
            let tried = lease.fields[1] as u64;
            let choice = pool_choose(info_fields[0], weights[..count], leases[..count], tried,
                PoolCursor {
                    member: info_fields[2],
                    remaining: info_fields[3],
                });
            if choice.member < 0 {
                return false;
            }
            var cursor_fields: i64[4] = [
                info_fields[4],
                choice.member,
                choice.cursor.member,
                choice.cursor.remaining,
            ];
            let reserved = silly_client_tunnel_pool_reserve(lease.epoch, lease.pool_id, lease.fields,
                cursor_fields, url_buf, unix_buf);
            if reserved == 0 {
                continue;
            }
            if reserved < 0 {
                return false;
            }
            url_out.clear();
            unix_out.clear();
            if cursor_fields[0] > 0 {
                url_out.append(url_buf[..cursor_fields[0]]);
            }
            if cursor_fields[1] > 0 {
                unix_out.append(unix_buf[..cursor_fields[1]]);
            }
            return true;
        }
        return false;
    }

fn tunnel_pool_retry_release(lease: TunnelLeaseState&) {
    if lease.epoch != 0 && lease.pool_id > 0 && lease.fields[0] >= 0 {
        let _ = silly_client_tunnel_pool_finish(lease.epoch, lease.pool_id, lease.fields, 0);
    }
}

fn tunnel_pool_grant(lease: TunnelLeaseState&) -> bool {
    if lease.epoch == 0 || lease.pool_id <= 0 {
        return true;
    }
    return silly_client_tunnel_pool_grant(lease.epoch, lease.pool_id, lease.fields) > 0;
}

fn tunnel_pool_finish(lease: TunnelLeaseState&, event: i64) {
    if lease.epoch != 0 && lease.pool_id > 0 && lease.fields[4] == 0 {
        let _ = silly_client_tunnel_pool_finish(lease.epoch, lease.pool_id, lease.fields, event);
    }
}
