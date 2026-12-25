//! SMB search patterns and macOS metadata filtering.

// ── macOS noise filter ──────────────────────────────────────────────
// Files that macOS queries for every directory but never exist on Linux.

/// Match an SMB search pattern against a filename.
/// Supports '*' (any chars), '?' (single char), and literal matches.
pub fn smb_pattern_match(pattern: &str, name: &str) -> bool {
    if pattern == "*" {
        return true;
    }
    // Case-insensitive comparison for exact match (SMB is case-insensitive)
    if !pattern.contains('*') && !pattern.contains('?') {
        return pattern.eq_ignore_ascii_case(name);
    }
    // Simple wildcard matching
    let p: Vec<char> = pattern.chars().collect();
    let n: Vec<char> = name.chars().collect();
    // Backtrack only to the latest star. Recursing on every possible
    // match can exhaust the thread stack on long patterns.
    let (mut pi, mut ni) = (0, 0);
    let mut star = None;
    while ni < n.len() {
        if p.get(pi) == Some(&'*') {
            pi += 1;
            star = Some((pi, ni));
        } else if p
            .get(pi)
            .is_some_and(|c| *c == '?' || c.eq_ignore_ascii_case(&n[ni]))
        {
            pi += 1;
            ni += 1;
        } else if let Some((resume, matched)) = star {
            pi = resume;
            ni = matched + 1;
            star = Some((resume, ni));
        } else {
            return false;
        }
    }
    p[pi..].iter().all(|c| *c == '*')
}

pub fn is_apple_metadata(name: &str) -> bool {
    name == ".DS_Store"
        || name == ".localized"
        || name == ".hidden"
        || name.starts_with("._")
        || name == "Icon\r"
        || name == ".Spotlight-V100"
        || name == ".Trashes"
        || name == ".fseventsd"
        || name == ".TemporaryItems"
        || name == ".com.apple.timemachine.donotpresent"
        || name == ".metadata_never_index"
        || name == ".metadata_never_index_unless_rootfs"
        || name == ".metadata_direct_scope_only"
        || name == "mdssvc"
        || name == "MsFteWds"
}

/// Files we fake as existing empty files in the share root so macOS
/// Spotlight skips indexing the entire volume.
pub(crate) fn is_spotlight_inhibitor(name: &str) -> bool {
    name == ".metadata_never_index"
}
