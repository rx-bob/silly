namespace silly;

const H2_DRAIN_ANNOUNCEMENT_MS = 1000;

enum H2DrainPhase {
    Open,
    AnnouncementPending,
    AnnouncementQueued,
    AnnouncementWait,
    FinalPending,
    FinalQueued,
    HalfClosed,
    Expired,
}
