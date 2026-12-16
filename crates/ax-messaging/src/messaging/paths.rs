//! Path comparisons shared by the discovery and messaging surfaces.
//!
//! Two recorded paths can name the same location under different lexical
//! spellings (a symlink, a relative step, a trailing separator). The rules
//! here compare canonical forms when both sides exist and fall back to the
//! lexical form when they do not, so a caller never confuses "cannot
//! canonicalize" with "different".

use std::path::Path;

/// Whether two paths name the same configuration root. Existing paths compare
/// by canonical form; an absent path falls back to its lexical form.
pub(crate) fn same_root(left: &Path, right: &Path) -> bool {
    let normalize = |path: &Path| std::fs::canonicalize(path).unwrap_or_else(|_| path.to_owned());
    normalize(left) == normalize(right)
}

/// Whether a workspace path recorded in a binding or message names the same
/// place as `expected`.
///
/// Identical strings match without touching the filesystem. Otherwise both
/// sides must exist and canonicalize to the same path; a side that cannot be
/// resolved is a mismatch, never a guess.
pub(crate) fn same_recorded_workspace(recorded: &str, expected: &str) -> bool {
    if recorded == expected {
        return true;
    }
    let (Ok(recorded), Ok(expected)) = (
        std::fs::canonicalize(recorded),
        std::fs::canonicalize(expected),
    ) else {
        return false;
    };
    recorded == expected
}
