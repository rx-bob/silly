namespace standalone;

import silly from "../../..";
import tls from "../../../packages/tls";

import std;

import managed.supervisor;
import ocsp.updater;
import tls.ocsp;

const OCSP_CHAIN_LIMIT = 262144;
const OCSP_TRANSFER_LIMIT = OCSP_CHAIN_LIMIT + 65536 + 64;
const OCSP_TRANSFER_RECORDS = 16;
const OCSP_TRANSFER_TIMEOUT_MS = 15000;

fn ocsp_transfer_wait(channel: silly_transport::Descriptor, interest: i32, deadline: i64) -> bool {
    let now = managed_clock_now();
    if now < 0 || now >= deadline {
        return false;
    }
    var events: i32[1] = [0];
    let result = silly_transport::poll([channel.fd], [interest], events, min(deadline - now, 100) as i32);
    return result.status == silly_transport::IoStatus.Ready || result.status == silly_transport::IoStatus.Interrupted;
}

fn ocsp_transfer_write(channel: silly_transport::Descriptor, bytes: u8[:], deadline: i64) -> bool {
    var offset = 0;
    while offset < bytes.len && ocsp_transfer_wait(channel, silly_transport::WRITE, deadline) {
        let result = silly_transport::write_parts(channel, bytes[offset..], "");
        if result.status == silly_transport::IoStatus.Ready {
            if result.count <= 0 {
                return false;
            }
            offset += result.count;
        } else if result.status != silly_transport::IoStatus.WouldBlock
            && result.status != silly_transport::IoStatus.Interrupted {
            return false;
        }
    }
    return offset == bytes.len;
}

fn ocsp_transfer_read(channel: silly_transport::Descriptor, output: u8[:], deadline: i64) -> bool {
    var offset = 0;
    while offset < output.len && ocsp_transfer_wait(channel, silly_transport::READ, deadline) {
        let result = silly_transport::read(channel, output[offset..]);
        if result.status == silly_transport::IoStatus.Ready {
            if result.count <= 0 {
                return false;
            }
            offset += result.count;
        } else if result.status != silly_transport::IoStatus.WouldBlock
            && result.status != silly_transport::IoStatus.Interrupted {
            return false;
        }
    }
    return offset == output.len;
}

fn ocsp_encode_nat(output: u8[:], input: i64) {
    var value = input;
    for index in 8 {
        output[index] = (value % 256) as u8;
        value /= 256;
    }
}

fn ocsp_decode_nat(input: u8[:]) -> i64 {
    if input.len < 8 || input[7] > 127 {
        return -1;
    }
    var value: i64 = 0;
    for index in 8 {
        value = value * 256 + input[7 - index];
    }
    return value;
}

fn ocsp_write_number(channel: silly_transport::Descriptor, number: i64, deadline: i64) -> bool {
    var header: u8[8] = [0; 8];
    ocsp_encode_nat(header, number);
    return ocsp_transfer_write(channel, header, deadline);
}

fn ocsp_read_number(channel: silly_transport::Descriptor, deadline: i64) -> i64 {
    var header: u8[8] = [0; 8];
    if !ocsp_transfer_read(channel, header, deadline) {
        return -1;
    }
    return ocsp_decode_nat(header);
}

fn ocsp_export(channel: silly_transport::Descriptor, jobs: OcspJob[:]) -> bool {
    let deadline = managed_deadline_after(OCSP_TRANSFER_TIMEOUT_MS);
    if deadline < 0 {
        return false;
    }
    var record: u8[OCSP_TRANSFER_LIMIT] = [0; OCSP_TRANSFER_LIMIT];
    for index in jobs.len {
        let job .= jobs[index];
        let chain_len = silly_tls::silly_tls_ocsp_member_chain(job.member, record[64..64 + OCSP_CHAIN_LIMIT]);
        if chain_len <= 0 || chain_len > OCSP_CHAIN_LIMIT {
            return false;
        }
        let pos = 64 + chain_len;
        let der_len = silly_tls::silly_tls_ocsp_select(job.member,
            silly_tls::silly_tls_ocsp_now(), record[pos..pos + 65536]);
        if der_len < 0 || der_len > 65536 {
            return false;
        }
        ocsp_encode_nat(record[..8], chain_len);
        ocsp_encode_nat(record[8..16], der_len);
        ocsp_encode_nat(record[16..24], job.lease.failures);
        ocsp_encode_nat(record[24..32], if job.lease.stopped {
                1
            } else {
                0
            });
        ocsp_encode_nat(record[32..40], job.lease.next_ms);
        ocsp_encode_nat(record[40..48], if job.publication.has_observation {
                job.publication.newest_this_update + 1
            } else {
                0
            });
        ocsp_encode_nat(record[48..56], if job.publication.status == silly_tls::OcspStatus.Good {
                0
            } else if job.publication.status == silly_tls::OcspStatus.Revoked {
                1
            } else {
                2
            });
        ocsp_encode_nat(record[56..64], silly_tls::silly_tls_ocsp_member_slot(job.member));
        if !ocsp_write_number(channel, pos + der_len, deadline) ||
        !ocsp_transfer_write(channel, record[..pos + der_len], deadline) {
            return false;
        }
    }
    return ocsp_write_number(channel, 0, deadline);
}

fn ocsp_import(channel: silly_transport::Descriptor, jobs: OcspJob[:]) -> bool {
    let deadline = managed_deadline_after(OCSP_TRANSFER_TIMEOUT_MS);
    let length = ocsp_read_number(channel, deadline);
    if length < 64 || length > OCSP_TRANSFER_LIMIT {
        return false;
    }
    var record: u8[OCSP_TRANSFER_LIMIT] = [0; OCSP_TRANSFER_LIMIT];
    if !ocsp_transfer_read(channel, record[..length], deadline) {
        return false;
    }
    let chain_len = ocsp_decode_nat(record[..8]);
    let der_len = ocsp_decode_nat(record[8..16]);
    let failures = ocsp_decode_nat(record[16..24]);
    let stopped = ocsp_decode_nat(record[24..32]);
    let next_ms = ocsp_decode_nat(record[32..40]);
    let observation = ocsp_decode_nat(record[40..48]);
    let status = ocsp_decode_nat(record[48..56]);
    let slot = ocsp_decode_nat(record[56..64]);
    if chain_len <= 0 || chain_len > OCSP_CHAIN_LIMIT || der_len < 0 || der_len > 65536 ||
    length != 64 + chain_len + der_len || failures < 0 || stopped < 0 || stopped > 1 ||
    next_ms < 0 || observation < 0 || status < 0 || status > 2 || slot < 0 {
        return false;
    }
    var chain: u8[OCSP_CHAIN_LIMIT] = [0; OCSP_CHAIN_LIMIT];
    for index in jobs.len {
        let job .= jobs[index];
        if slot != silly_tls::silly_tls_ocsp_member_slot(job.member) {
            continue;
        }
        let count = silly_tls::silly_tls_ocsp_member_chain(job.member, chain);
        if count != chain_len || chain[..count] != record[64..64 + chain_len] {
            continue;
        }
        if der_len > 0 {
            let result = silly_tls::ocsp_submit(job.member, record[64 + chain_len..length],
                silly_tls::silly_tls_ocsp_now(), job.publication);
            if result.outcome != silly_tls::OcspOutcome.Accepted {
                continue;
            }
            job.publication = result.state;
        } else if observation > 0 {
            job.publication.has_observation = true;
            job.publication.newest_this_update = observation - 1;
            job.publication.status = if status == 0 {
                silly_tls::OcspStatus.Good
            } else if status == 1 {
                silly_tls::OcspStatus.Revoked
            } else {
                silly_tls::OcspStatus.Unknown
            };
            job.publication.valid_until = -1;
        }
        job.lease.failures = failures;
        job.lease.stopped = stopped != 0;
        job.lease.next_ms = next_ms;
    }
    return true;
}

fn managed_ocsp_copy(old: silly_transport::Descriptor, next: silly_transport::Descriptor) -> bool {
    if old.fd < 0 || next.fd < 0 {
        return true;
    }
    if !managed_send(old, 'S') {
        return false;
    }
    let deadline = managed_deadline_after(OCSP_TRANSFER_TIMEOUT_MS);
    var record: u8[OCSP_TRANSFER_LIMIT] = [0; OCSP_TRANSFER_LIMIT];
    for _ in 0..OCSP_TRANSFER_RECORDS + 1 {
        let length = ocsp_read_number(old, deadline);
        if length == 0 {
            return true;
        }
        if length < 64 || length > record.len ||
        !ocsp_transfer_read(old, record[..length], deadline) ||
        !managed_send(next, 'I') ||
        !ocsp_write_number(next, length, deadline) ||
        !ocsp_transfer_write(next, record[..length], deadline) ||
        managed_receive(next, 1000) != 'I' {
            return false;
        }
    }
    return false;
}

fn ocsp_gate_ack(channel: silly_transport::Descriptor, expected: u8, timeout: i64) -> bool {
    var reply: u8[1] = [0];
    let deadline = managed_deadline_after(timeout);
    return deadline >= 0 && ocsp_transfer_read(channel, reply, deadline) && reply[0] == expected;
}
