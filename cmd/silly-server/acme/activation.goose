namespace standalone;

import managed.generation;

enum AcmeActivationResult {
    Ignored,
    Rejected,
    PersistFailed,
    GrantFailed,
    RollbackFailed,
    ResumeFailed,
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

fn activate_acme_set<Prepare, Pause, Persist, Grant, Abort, Restore, Resume, Retire>(
    selected: AcmeSelection&, submission: AcmeSubmission, has_active: bool
) -> AcmeActivationResult {
    if submission.revision != selected.revision || submission.version <= selected.version {
        return AcmeActivationResult.Ignored;
    }
    if !submission.complete || !submission.validated {
        return AcmeActivationResult.Rejected;
    }
    // A candidate owns a pinned set through READY. Only after the old owner
    // acknowledges PAUSE can the durable selection change; abort first reaps
    // the candidate and then restores selection before permitting RESUME.
    var result = AcmeActivationResult.GrantFailed;
    var attempted = false;
    var restored = true;
    fn commit() -> bool {
        attempted = true;
        if !Persist(submission.version) {
            result = AcmeActivationResult.PersistFailed;
            return false;
        }
        return Grant();
    }

    fn abort() {
        Abort();
        if attempted {
            restored = Restore(selected.version);
            if !restored {
                result = AcmeActivationResult.RollbackFailed;
            }
        }
    }

    fn resume() -> bool {
        if !restored {
            return false;
        }
        if !Resume() {
            result = AcmeActivationResult.ResumeFailed;
            return false;
        }
        return true;
    }
    if !handoff_generation(has_active, Prepare, Pause, commit, abort, resume, Retire) {
        return result;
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
