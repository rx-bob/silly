namespace standalone;

enum AcmeActivationResult {
    Ignored,
    Rejected,
    PersistFailed,
    GrantFailed,
    RollbackFailed,
    Activated,
}

struct AcmeSelection {
    revision: i64 = 0,
    version: i64 = 0,
}

struct AcmeSubmission {
    revision: i64,
    version: i64,
    complete: bool,
    validated: bool,
}

fn activate_acme_set<Persist, Grant, Restore>(
    selected: AcmeSelection&, submission: AcmeSubmission
) -> AcmeActivationResult {
    if submission.revision != selected.revision || submission.version <= selected.version {
        return AcmeActivationResult.Ignored;
    }
    if !submission.complete || !submission.validated {
        return AcmeActivationResult.Rejected;
    }
    let previous = selected.version;
    if !Persist(submission.version) {
        if !Restore(previous) {
            return AcmeActivationResult.RollbackFailed;
        }
        return AcmeActivationResult.PersistFailed;
    }
    if !Grant(submission.version) {
        if !Restore(previous) {
            return AcmeActivationResult.RollbackFailed;
        }
        return AcmeActivationResult.GrantFailed;
    }
    selected.version = submission.version;
    return AcmeActivationResult.Activated;
}

fn acme_recoverable_version(version: i64, complete: bool, validated: bool) -> i64 {
    if version > 0 && complete && validated {
        return version;
    }
    return 0;
}
