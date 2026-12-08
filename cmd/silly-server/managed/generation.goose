namespace standalone;

// Callback order is the generation commit protocol. Preparation holds admission;
// grant is allowed only after the actual pause acknowledgement. Abort must reap
// the candidate before the old owner can resume, even on ambiguous activation.
fn handoff_generation<Prepare, Pause, Grant, Abort, Resume, Retire>(has_active: bool) -> bool {
    if !Prepare() {
        Abort();
        return false;
    }
    if has_active && !Pause() {
        Abort();
        Resume();
        return false;
    }
    if !Grant() {
        Abort();
        if has_active {
            Resume();
        }
        return false;
    }
    if has_active {
        Retire();
    }
    return true;
}
