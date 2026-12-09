namespace silly_tls;

const OCSP_MAX_DER = 65536;

enum OcspStatus {
    Good,
    Revoked,
    Unknown
}

enum OcspOutcome {
    Accepted,
    Withdrawn,
    Temporary,
    Stale
}

struct VerifiedOcsp {
    authenticated: bool = false,
    status: OcspStatus = OcspStatus.Unknown,
    this_update: i64 = -1,
    next_update: i64 = -1,
    certificate_expiry: i64 = -1,
    identity: i64 = 0,
}

struct NativeVerifiedOcsp {
    authenticated: i64 = 0,
    status: i64 = 2,
    this_update: i64 = -1,
    next_update: i64 = -1,
    certificate_expiry: i64 = -1,
    identity: i64 = 0,
}

struct OcspPublicationState {
    enabled: bool = false,
    revision: i64 = 0,
    has_observation: bool = false,
    newest_this_update: i64 = -1,
    status: OcspStatus = OcspStatus.Unknown,
    valid_until: i64 = -1,
}

struct OcspTransition {
    state: OcspPublicationState,
    outcome: OcspOutcome = OcspOutcome.Temporary,
}

fn ocsp_transition(state: OcspPublicationState, revision: i64,
    observation: VerifiedOcsp, now: i64) -> OcspTransition {
    if !state.enabled || revision != state.revision || now < 0 {
        return OcspTransition {
            state: state,
            outcome: OcspOutcome.Stale
        };
    }
    if !ocsp_observation_usable(observation, now) {
        return OcspTransition {
            state: state,
            outcome: OcspOutcome.Temporary
        };
    }
    var valid_until = if observation.next_update < observation.certificate_expiry {
        observation.next_update
    } else {
        observation.certificate_expiry
    };
    if valid_until <= now {
        return OcspTransition {
            state: state,
            outcome: OcspOutcome.Temporary
        };
    }
    if state.has_observation && observation.this_update < state.newest_this_update {
        return OcspTransition {
            state: state,
            outcome: OcspOutcome.Stale
        };
    }
    if observation.status == OcspStatus.Good {
        return ocsp_good_transition(state, observation, now, valid_until);
    }
    return ocsp_withdraw_transition(state, observation);
}

fn ocsp_observation_usable(observation: VerifiedOcsp, now: i64) -> bool {
    return observation.authenticated && observation.identity != 0 &&
    observation.this_update >= 0 && observation.next_update >= 0 &&
    observation.certificate_expiry >= 0 && observation.this_update <= now &&
    observation.next_update > now && observation.next_update > observation.this_update;
}

fn ocsp_good_transition(state: OcspPublicationState, observation: VerifiedOcsp,
    now: i64, valid_until: i64) -> OcspTransition {
    var accepted_until = valid_until;
    if state.has_observation && observation.this_update == state.newest_this_update {
        if state.status != OcspStatus.Good {
            return OcspTransition {
                state: state,
                outcome: OcspOutcome.Stale
            };
        }
        if state.valid_until < accepted_until {
            accepted_until = state.valid_until;
        }
        if accepted_until <= now {
            return OcspTransition {
                state: state,
                outcome: OcspOutcome.Stale
            };
        }
    }
    return OcspTransition {
        state: OcspPublicationState {
            enabled: state.enabled,
            revision: state.revision,
            has_observation: true,
            newest_this_update: observation.this_update,
            status: OcspStatus.Good,
            valid_until: accepted_until,
        },
        outcome: OcspOutcome.Accepted,
    };
}

fn ocsp_withdraw_transition(state: OcspPublicationState,
    observation: VerifiedOcsp) -> OcspTransition {
    if state.has_observation && observation.this_update == state.newest_this_update
        && state.status != OcspStatus.Good && state.status != observation.status {
        return OcspTransition {
            state: state,
            outcome: OcspOutcome.Stale,
        };
    }
    return OcspTransition {
        state: OcspPublicationState {
            enabled: state.enabled,
            revision: state.revision,
            has_observation: true,
            newest_this_update: observation.this_update,
            status: observation.status,
            valid_until: -1,
        },
        outcome: OcspOutcome.Withdrawn,
    };
}

fn ocsp_current(state: OcspPublicationState, revision: i64, now: i64) -> bool {
    return state.enabled && revision == state.revision && now >= 0 &&
    state.status == OcspStatus.Good && state.valid_until > now &&
    state.newest_this_update >= 0 && state.newest_this_update <= now;
}

extern fn silly_tls_ocsp_context_prepare(context: i64, custom: i64) -> i64;

extern fn silly_tls_ocsp_context_prepare_policies(context: i64, flags: const i64[:]) -> i64;

extern fn silly_tls_ocsp_context_member(context: i64, index: i64) -> i64;

extern fn silly_tls_ocsp_member_slot(member: i64) -> i64;

extern fn silly_tls_ocsp_member_chain(member: i64, output: u8[:]) -> i64;

extern fn silly_tls_ocsp_member_uri(member: i64, output: u8[:]) -> i64;

extern fn silly_tls_ocsp_verify(member: i64, der: const u8[:], now: i64) -> i64;

extern fn silly_tls_ocsp_verified_observation(verified: i64, output: NativeVerifiedOcsp&) -> i64;

extern fn silly_tls_ocsp_commit(member: i64, verified: i64, accept_good: i64) -> i64;

extern fn silly_tls_ocsp_discard(verified: i64) -> i64;

extern fn silly_tls_ocsp_clear(member: i64) -> i64;

extern fn silly_tls_ocsp_select(member: i64, now: i64, output: u8[:]) -> i64;

extern fn silly_tls_ocsp_now() -> i64;

fn verified_ocsp(native: NativeVerifiedOcsp) -> VerifiedOcsp {
    return VerifiedOcsp {
        authenticated: native.authenticated == 1,
        status: if native.status == 0 {
            OcspStatus.Good
        } else if native.status == 1 {
            OcspStatus.Revoked
        } else {
            OcspStatus.Unknown
        },
        this_update: native.this_update,
        next_update: native.next_update,
        certificate_expiry: native.certificate_expiry,
        identity: native.identity,
    };
}

fn ocsp_submit(member: i64, der: const u8[:], now: i64,
    state: OcspPublicationState) -> OcspTransition {
    let revision = state.revision;
    if der.len == 0 || der.len > OCSP_MAX_DER {
        return ocsp_transition(state, revision, VerifiedOcsp {
            }, now);
    }
    let verified = silly_tls_ocsp_verify(member, der, now);
    if verified == 0 {
        return ocsp_transition(state, revision, VerifiedOcsp {
            }, now);
    }
    var native = NativeVerifiedOcsp {
    };
    if silly_tls_ocsp_verified_observation(verified, native) == 0 {
        silly_tls_ocsp_discard(verified);
        return ocsp_transition(state, revision, VerifiedOcsp {
            }, now);
    }
    let result = ocsp_transition(state, revision, verified_ocsp(native), now);
    if result.outcome == OcspOutcome.Accepted {
        let committed = silly_tls_ocsp_commit(member, verified, 1);
        if committed == 0 {
            silly_tls_ocsp_discard(verified);
            return OcspTransition {
                state: state,
                outcome: OcspOutcome.Temporary
            };
        }
        if committed == 2 {
            return OcspTransition {
                state: state,
                outcome: OcspOutcome.Stale
            };
        }
    } else if result.outcome == OcspOutcome.Withdrawn {
        let committed = silly_tls_ocsp_commit(member, verified, 0);
        if committed == 0 {
            silly_tls_ocsp_discard(verified);
            return OcspTransition {
                state: state,
                outcome: OcspOutcome.Temporary
            };
        }
        if committed == 2 {
            return OcspTransition {
                state: state,
                outcome: OcspOutcome.Stale
            };
        }
    } else {
        silly_tls_ocsp_discard(verified);
    }
    return result;
}
