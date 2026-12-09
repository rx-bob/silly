namespace descriptor_subject;

import cli from "../../../../cmd/silly-server";
import silly from "../../../..";

import std;

import cli.descriptor_budget;
import cli.prepare;

struct Case {
    roots: i64 = 1,
    process: i64 = 0,
    connections: i64 = 8,
    address: const u8[:] = "127.0.0.1",
    has_address: bool = true,
    unix: bool = false,
    soft: u64 = 35,
    hard: u64 = 100,
    unlimited: bool = false,
    soft_unlimited: bool = false,
    sparse: bool = false,
    inherited: i64 = 0,
    failure: i64 = 0,
    name: const u8[:] = "inspect",
}

struct Snapshot {
    required: i64 = 0,
    soft: u64 = 0,
    hard: u64 = 0,
    requested: u64 = 0,
    ready: bool = false,
    pending: bool = false,
}

fn row(data: u8[>..]&, label: const u8[:], action: const u8[:], budget: standalone::DescriptorBudget,
    snapshot: Snapshot) {
    format(data, label, "\t", action, "\t{\"status\":\"accepted\",\"state\":{\"additional\":", budget.additional,
        ",\"required\":", snapshot.required, ",\"valid\":", budget.valid,
        ",\"eligible\":", snapshot.ready, ",\"requested\":", snapshot.requested,
        ",\"soft\":", snapshot.soft, ",\"hard\":", snapshot.hard, ",\"pending\":", snapshot.pending, "}}\n");
}

fn trace(data: u8[>..]&, spec: Case) {
    row(data, "init", "[]", standalone::DescriptorBudget {
        }, Snapshot {
        });
    let listeners = standalone::listener_budget(spec.unix, spec.has_address, spec.address);
    var prepared = standalone::PreparedSite {
        max_connections: spec.connections,
        ..
    };
    let options = standalone::site_options(prepared);
    let executor = prepared.executor_options;
    let application = standalone::server_options_valid_for_listeners(options, listeners);
    let budget = standalone::configured_descriptor_budget(options, spec.roots, listeners, spec.unix,
        executor, spec.process);
    var parent = 0;
    if spec.unix {
        parent = 1;
    }
    row(data, "budget", str("{\"name\":\"budget\",\"args\":[", spec.roots, ",", spec.connections, ",",
        listeners, ",", parent, ",", executor.capacity, ",", executor.workers, ",",
        spec.process, ",", application, "]}"),
        budget, Snapshot {
        });
    trace_decision(data, spec, budget);
}

struct System {
    reads: i64 = 0,
    sets: i64 = 0,
    occupied: i64 = 0,
    requested: u64 = 0,
    hard: u64 = 0,
    soft: u64 = 0,
}

fn trace_decision(data: u8[>..]&, spec: Case, budget: standalone::DescriptorBudget) {
    var system = System {
        hard: spec.hard,
        soft: spec.soft,
        ..
    };
    if spec.unlimited {
        system.hard = 0xffffffffffffffff;
    }
    if spec.soft_unlimited {
        system.soft = 0xffffffffffffffff;
    }
    fn get_limits() -> standalone::DescriptorLimits {
        system.reads += 1;
        var error = 0;
        if spec.failure == 1 || (spec.failure == 4 && system.reads == 2) {
            error = 5;
        }
        var hard = system.hard;
        if spec.failure == 6 && system.reads == 2 {
            hard -= 1;
        }
        return standalone::DescriptorLimits {
            soft: system.soft,
            hard: hard,
            soft_unlimited: spec.soft_unlimited,
            hard_unlimited: spec.unlimited,
            error: error,
            ..
        };
    }

    fn probe(fd: i32) -> i64 {
        if spec.failure == 2 {
            return -5;
        }
        if fd < 3 + spec.inherited || (spec.sparse && fd == 8) {
            system.occupied += 1;
            return 1;
        }
        return 0;
    }

    fn set_limits(value: u64, hard: u64) -> i64 {
        assert(hard == system.hard);
        system.sets += 1;
        system.requested = value;
        if spec.failure == 3 {
            return 1;
        }
        if spec.failure != 5 {
            system.soft = value;
        }
        return 0;
    }
    let decision = standalone::confirm_descriptor_budget(budget, get_limits, probe, set_limits);
    trace_outcomes(data, spec, budget, decision, system);
}

fn trace_outcomes(
    data: u8[>..]&,
    spec: Case,
    budget: standalone::DescriptorBudget,
    decision: standalone::DescriptorDecision,
    system: System,
) {
    let allowed = standalone::descriptor_startup_allowed(decision);
    let queried = system.reads > 0 && spec.failure != 1;
    let inventoried = queried && spec.failure != 2;
    var inspected_soft: u64 = 0;
    var inspected_hard: u64 = 0;
    if queried {
        inspected_soft = spec.soft;
        inspected_hard = spec.hard;
    }
    assert(system.sets <= 1);
    row(data, spec.name, str("{\"name\":\"inspect\",\"args\":[", system.occupied, ",", spec.soft, ",", spec.hard,
        ",", queried, ",", inventoried, "]}"), budget, Snapshot {
            required: decision.required,
            soft: inspected_soft,
            hard: inspected_hard,
            requested: system.requested,
            ready: allowed && system.sets == 0,
            pending: system.sets != 0,
        });
    if system.sets != 0 {
        let raised = spec.failure != 3;
        let verified = system.reads == 2 && spec.failure != 4;
        var confirmed = spec.soft;
        if verified {
            confirmed = decision.limits.soft;
        }
        var confirmed_hard = spec.hard;
        if verified && !spec.unlimited {
            confirmed_hard = decision.limits.hard;
        }
        row(data, "confirm", str("{\"name\":\"confirm\",\"args\":[", raised, ",", verified, ",",
            confirmed, ",", confirmed_hard, "]}"), budget, Snapshot {
                required: decision.required,
                soft: confirmed,
                hard: spec.hard,
                requested: system.requested,
                ready: allowed,
                ..
            });
    }
}

fn managed_roles(data: u8[>..]&) {
    let spec = Case {
        soft: 10,
        hard: 20,
        ..
    };
    for unix in[false, true] {
        for pid in[false, true] {
            let listeners = if unix {
                1
            } else {
                2
            };
            let ownership = (if unix {
                    1
                } else {
                    0
                }) + (if pid {
                    3
                } else {
                    0
                });
            row(data, "init", "[]", standalone::DescriptorBudget {
                }, Snapshot {
                });
            let master = standalone::master_descriptor_budget(listeners, unix, pid);
            row(data, "master", str("{\"name\":\"master_budget\",\"args\":[", listeners, ",", ownership, "]}"),
                master, Snapshot {
                });
            trace_decision(data, spec, master);
            row(data, "init", "[]", standalone::DescriptorBudget {
                }, Snapshot {
                });
            var prepared = standalone::PreparedSite {
                max_connections: spec.connections,
                ..
            };
            let options = standalone::site_options(prepared);
            let executor = prepared.executor_options;
            let application = standalone::server_options_valid_for_listeners(options, listeners);
            let budget = standalone::configured_descriptor_budget(options, spec.roots, listeners, unix,
                executor, standalone::process_descriptor_count(pid));
            let managed = standalone::managed_worker_descriptor_budget(budget, listeners, unix, pid);
            row(data, "managed", str("{\"name\":\"managed_budget\",\"args\":[", spec.roots, ",", spec.connections, ",",
                listeners, ",", executor.capacity, ",", executor.workers, ",", application, "]}"), managed, Snapshot {
                });
            var worker_spec = spec;
            worker_spec.inherited = listeners + 1;
            trace_decision(data, worker_spec, managed);
        }
    }
}

fn acme_roles(data: u8[>..]&) {
    let spec = Case {
        soft: 10,
        hard: 30,
        ..
    };
    for hard in[22, 23, 24] {
        row(data, "init", "[]", standalone::DescriptorBudget {
            }, Snapshot {
            });
        let budget = standalone::acme_challenge_descriptor_budget();
        row(data, "challenge", "{\"name\":\"acme_challenge_budget\",\"args\":[]}", budget, Snapshot {
            });
        var child_spec = spec;
        child_spec.inherited = 2;
        child_spec.hard = hard as u64;
        trace_decision(data, child_spec, budget);
    }
    for listeners in[1, 2, 4, 5] {
        for challenge in[1, 2, 4, 5] {
            for pid in[false, true] {
                let ownership = if pid {
                    3
                } else {
                    0
                };
                row(data, "init", "[]", standalone::DescriptorBudget {
                    }, Snapshot {
                    });
                let budget = standalone::master_descriptor_budget(listeners, false, pid, challenge);
                row(data, "acme", str("{\"name\":\"master_acme_budget\",\"args\":[",
                    listeners, ",", ownership, ",", challenge, "]}"), budget, Snapshot {
                    });
                trace_decision(data, spec, budget);
            }
        }
    }
}

fn ticket_roles(data: u8[>..]&) {
    let spec = Case {
        soft: 10,
        hard: 50
    };
    for listeners in[1, 2, 4] {
        for pid in[false, true] {
            let ownership = if pid {
                3
            } else {
                0
            };
            row(data, "init", "[]", standalone::DescriptorBudget {
                }, Snapshot {
                });
            let master = standalone::master_descriptor_budget(listeners, false, pid, 0, true);
            row(data, "ticket-master", str("{\"name\":\"master_ticket_budget\",\"args\":[",
                listeners, ",", ownership, "]}"), master, Snapshot {
                });
            var master_spec = spec;
            if listeners == 1 && !pid {
                master_spec.name = "ticket_master_exact";
            }
            trace_decision(data, master_spec, master);
            row(data, "init", "[]", standalone::DescriptorBudget {
                }, Snapshot {
                });
            var prepared = standalone::PreparedSite {
                max_connections: spec.connections
            };
            let options = standalone::site_options(prepared);
            let executor = prepared.executor_options;
            let application = standalone::server_options_valid_for_listeners(options, listeners);
            let budget = standalone::configured_descriptor_budget(options, spec.roots, listeners, false,
                executor, standalone::process_descriptor_count(pid));
            let managed = standalone::managed_worker_descriptor_budget(budget, listeners, false, pid, true);
            row(data, "ticket-worker", str("{\"name\":\"managed_ticket_budget\",\"args\":[", spec.roots,
                ",", spec.connections, ",", listeners, ",", executor.capacity, ",", executor.workers, ",",
                application, "]}"), managed, Snapshot {
                });
            var worker_spec = spec;
            worker_spec.inherited = listeners + 2;
            trace_decision(data, worker_spec, managed);
        }
    }
}

fn acme_ticket_roles(data: u8[>..]&) {
    let spec = Case {
        soft: 10,
        hard: 50
    };
    for listeners in[1, 2, 4] {
        for pid in[false, true] {
            let ownership = if pid {
                3
            } else {
                0
            };
            row(data, "init", "[]", standalone::DescriptorBudget {
                }, Snapshot {
                });
            let master = standalone::master_descriptor_budget(listeners, false, pid, listeners, true);
            row(data, "acme-ticket", str("{\"name\":\"master_acme_ticket_budget\",\"args\":[",
                listeners, ",", ownership, ",", listeners, "]}"), master, Snapshot {
                });
            trace_decision(data, spec, master);
        }
    }
}

fn ticket_candidate_roles(data: u8[>..]&) {
    for listeners in[1, 2, 4] {
        var spec = Case {
            soft: 10,
            hard: 50,
            inherited: listeners + 2
        };
        row(data, "init", "[]", standalone::DescriptorBudget {
            }, Snapshot {
            });
        let budget = standalone::ticket_candidate_descriptor_budget(listeners);
        row(data, "ticket-candidate", str("{\"name\":\"ticket_candidate_budget\",\"args\":[", listeners, "]}"),
            budget, Snapshot {
            });
        trace_decision(data, spec, budget);
    }
}

fn ocsp_roles(data: u8[>..]&) {
    for eligible in[0, 1, 4] {
        for cap in[1, 2, 10] {
            row(data, "init", "[]", standalone::DescriptorBudget {
                }, Snapshot {
                });
            let budget = standalone::DescriptorBudget {
                valid: true,
                additional: standalone::ocsp_descriptor_count(eligible, cap),
            };
            row(data, "ocsp-updater", str("{\"name\":\"ocsp_budget\",\"args\":[", eligible, ",", cap, "]}"),
                budget, Snapshot {
                });
        }
    }
    for listeners in[1, 2, 4] {
        row(data, "init", "[]", standalone::DescriptorBudget {
            }, Snapshot {
            });
        let budget = standalone::ocsp_candidate_descriptor_budget(listeners);
        row(data, "ocsp-candidate", str("{\"name\":\"ocsp_candidate_budget\",\"args\":[", listeners, "]}"),
            budget, Snapshot {
            });
    }
}
