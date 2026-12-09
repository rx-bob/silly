namespace standalone;

import silly from "../../..";
import tls from "../../../packages/tls";

import os;
import std;

import configuration.types;
import managed.supervisor;
import ocsp.publication;
import ocsp.scheduler;
import tls.ocsp;

extern fn silly_ocsp_spawn(program: const u8[:], chain: const u8[:], builtin: i64, fields: i64[:]) -> i64;

extern fn silly_ocsp_read(fd: i64, output: u8[:]) -> i64;

extern fn silly_ocsp_close(fd: i64) -> i64;

extern fn silly_ocsp_terminate(pid: i64) -> i64;

extern fn silly_ocsp_kill(pid: i64) -> i64;

extern fn silly_ocsp_reap(pid: i64) -> i64;

extern fn silly_ocsp_permanent_spawn(error: i64) -> i64;

extern fn silly_ocsp_fetch() -> i64;

struct OcspJob {
    member: i64 = 0,
    settings: OcspSettings = OcspSettings {
    },
    lease: OcspLease = OcspLease {
    },
    publication: silly_tls::OcspPublicationState = silly_tls::OcspPublicationState {
        enabled: true,
        revision: 1,
    },
    pid: i64 = -1,
    fd: i64 = -1,
    length: i64 = 0,
    deadline: i64 = 0,
    cancelled: bool = false,
    invalid: bool = false,
    output: u8[65537] = [0; 65537],
}

fn ocsp_log(settings: OcspSettings, message: const u8[:]) {
    write_stderr(str(settings.source, ":", settings.mark.line, ": listen.ssl OCSP: ", message, "\n"));
}

fn ocsp_finish(job: OcspJob&, result: OcspJobResult, settings: OcspSettings, now: i64) {
    let previous = job.lease.failures;
    let completion = ocsp_complete(job.lease, job.lease.token, result, now,
        settings.interval_seconds * 1000, settings.max_failures);
    if completion.clear {
        silly_tls::silly_tls_ocsp_clear(job.member);
        job.publication.valid_until = -1;
    }
    if result == OcspJobResult.Permanent {
        ocsp_log(settings, "permanent failure; refreshing stopped");
    } else if result == OcspJobResult.Temporary {
        ocsp_log(settings, if completion.clear {
                "temporary failure; status withdrawn"
            } else {
                "temporary failure"
            });
    } else if previous > 0 {
        ocsp_log(settings, "verified status refreshed");
    }
    job.pid = -1;
    job.fd = -1;
}

fn ocsp_launch(job: OcspJob&, program: const u8[:], settings: OcspSettings, now: i64) -> bool {
    if now < 0 || now > 9223372036854775807 - OCSP_JOB_TIMEOUT_MS {
        ocsp_finish(job, OcspJobResult.Permanent, settings, now);
        return false;
    }
    var chain: u8[262144] = [0; 262144];
    let length = silly_tls::silly_tls_ocsp_member_chain(job.member, chain);
    if length <= 0 || length > chain.len {
        ocsp_finish(job, OcspJobResult.Permanent, settings, now);
        return false;
    }
    var fields: i64[2] = [-1, -1];
    let error = silly_ocsp_spawn(program, chain[..length], if settings.command.len == 0 {
            1
        } else {
            0
        }, fields);
    if error != 0 {
        let outcome = if silly_ocsp_permanent_spawn(error) != 0 {
            OcspJobResult.Permanent
        } else {
            OcspJobResult.Temporary
        };
        ocsp_finish(job, outcome, settings, now);
        return false;
    }
    job.pid = fields[0];
    job.fd = fields[1];
    job.length = 0;
    job.invalid = false;
    job.cancelled = false;
    job.deadline = now + OCSP_JOB_TIMEOUT_MS;
    return true;
}

fn ocsp_read_job(job: OcspJob&) {
    if job.fd < 0 {
        return;
    }
    while job.length < job.output.len {
        let n = silly_ocsp_read(job.fd, job.output[job.length..]);
        if n == -2 {
            return;
        }
        if n <= 0 {
            job.invalid = job.invalid || n < 0;
            silly_ocsp_close(job.fd);
            job.fd = -1;
            return;
        }
        job.length += n;
    }
    job.invalid = true;
    silly_ocsp_close(job.fd);
    job.fd = -1;
}

fn ocsp_poll_job(job: OcspJob&, settings: OcspSettings, now: i64, stopping: bool) -> bool {
    if job.pid < 0 {
        return false;
    }
    ocsp_read_job(job);
    if stopping || job.invalid || now < 0 || now >= job.deadline {
        if !job.cancelled {
            silly_ocsp_terminate(job.pid);
            job.cancelled = true;
            job.deadline = if now < 0 || now > 9223372036854775557 {
                now
            } else {
                now + 250
            };
        } else if now >= job.deadline || now < 0 {
            silly_ocsp_kill(job.pid);
        }
    }
    let reaped = silly_ocsp_reap(job.pid);
    if reaped == 0 {
        return false;
    }
    ocsp_read_job(job);
    if job.fd >= 0 {
        silly_ocsp_close(job.fd);
        job.fd = -1;
        job.invalid = true;
    }
    if stopping {
        job.lease.token = 0;
        job.pid = -1;
        return true;
    }
    var outcome = OcspJobResult.Temporary;
    if !job.cancelled && !job.invalid && !stopping {
        if reaped == 3 {
            outcome = OcspJobResult.Permanent;
        } else if reaped == 1 && job.length > 0 {
            let transition = silly_tls::ocsp_submit(job.member, job.output[..job.length],
                silly_tls::silly_tls_ocsp_now(), job.publication);
            job.publication = transition.state;
            if transition.outcome == silly_tls::OcspOutcome.Accepted
                || transition.outcome == silly_tls::OcspOutcome.Withdrawn {
                outcome = OcspJobResult.Success;
            }
        }
    }
    ocsp_finish(job, outcome, settings, now);
    return true;
}

thread_fn ocsp_coordinator(context: i64, count: i64, cap: i64, policies: OcspSettings[..8],
    stop_fd: i32, gate_fd: i32, program: u8[..4096]) {
    var jobs: OcspJob[>..] = [];
    for index in count {
        let member = silly_tls::silly_tls_ocsp_context_member(context, index);
        let slot = silly_tls::silly_tls_ocsp_member_slot(member);
        if slot >= 0 && slot < policies.len {
            jobs.push(OcspJob {
                    member: member,
                    settings: policies[slot],
                });
            ocsp_log(policies[slot], "status updater prepared");
        }
    }
    var active: i64 = 0;
    var token: i64 = 0;
    var cursor: i64 = 0;
    var stopping = false;
    var paused = gate_fd >= 0;
    var acknowledge = false;
    var gate = silly_transport::Descriptor {
        fd: gate_fd
    };
    var fds: i32[..2] = [stop_fd];
    var interests: i32[..2] = [silly_transport::READ];
    var events: i32[..2] = [0];
    if gate_fd >= 0 {
        fds.push(gate_fd);
        interests.push(silly_transport::READ);
        events.push(0);
        if !managed_send(gate, 'R') {
            stopping = true;
        }
    }
    while !stopping || active > 0 {
        let pending = silly_transport::poll(fds, interests, events, 25);
        if pending.status != silly_transport::IoStatus.Interrupted &&
        (pending.status != silly_transport::IoStatus.Ready || events[0] != 0) {
            stopping = true;
        }
        if !stopping && gate_fd >= 0 && events[1] != 0 {
            var bytes: u8[1] = [0];
            let read = silly_transport::read(gate, bytes);
            if read.status == silly_transport::IoStatus.Ready && read.count == 1 {
                if bytes[0] == 'P' {
                    paused = true;
                    acknowledge = true;
                } else if bytes[0] == 'G' {
                    paused = false;
                    if !managed_send(gate, 'A') {
                        stopping = true;
                    }
                } else if paused && active == 0 && bytes[0] == 'S' {
                    if !ocsp_export(gate, jobs) {
                        stopping = true;
                    }
                } else if paused && active == 0 && bytes[0] == 'I' {
                    if !ocsp_import(gate, jobs) || !managed_send(gate, 'I') {
                        stopping = true;
                    }
                } else {
                    stopping = true;
                }
            } else if read.status != silly_transport::IoStatus.Interrupted &&
            read.status != silly_transport::IoStatus.WouldBlock {
                stopping = true;
            }
        }
        let now = managed_clock_now();
        if now < 0 {
            stopping = true;
        }
        for index in jobs.len {
            if ocsp_poll_job(jobs[index], jobs[index].settings, now, stopping || paused) {
                active -= 1;
            }
        }
        if acknowledge && active == 0 {
            acknowledge = false;
            if !managed_send(gate, 'Q') {
                stopping = true;
            }
        }
        let start = cursor;
        for index in jobs.len {
            if stopping || paused || active >= cap || token == 9223372036854775807 {
                break;
            }
            let selected = (start + index) % jobs.len;
            if ocsp_admit(jobs[selected].lease, now, token + 1, active, cap) {
                token += 1;
                cursor = (selected + 1) % jobs.len;
                let settings = jobs[selected].settings;
                let executable = if settings.command.len > 0 {
                    settings.command
                } else {
                    program
                };
                if ocsp_launch(jobs[selected], executable, settings, now) {
                    active += 1;
                }
            }
        }
    }
    var stop = silly_transport::Descriptor {
        fd: stop_fd,
    };
    silly_transport::close(stop);
    if gate.fd >= 0 {
        silly_transport::close(gate);
    }
}
