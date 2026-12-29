//! Labyrinth archive status report types.

use super::queue::PendingArchive;
use super::status::ArchiveStatus;

/// Archive status summary.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct ArchiveStatusReport {
    /// Rows waiting to be archived (not quarantined).
    pub pending: usize,
    /// Rows skipped by flush until quarantine retry.
    pub quarantined: Vec<PendingArchive>,
    /// Excluded members, dropped rows, and any pending remote deletion.
    pub status: ArchiveStatus,
}
