//! Safety rules for deleting cloud media.
//!
//! Deleting from the cloud is the one operation in this crate that can lose
//! footage, so every decision is made here, by pure functions with no network
//! or filesystem access, and the caller only executes a plan these functions
//! approved. The rules:
//!
//! 1. **Explicit ids only.** Each target is a literal `mediaId`. `all`,
//!    wildcards, empty strings, repeats and anything that is not a plain id are
//!    refused ([`validate_ids`]).
//! 2. **A small cap.** At most [`MAX_PER_RUN`] ids per run.
//! 3. **Evidence for every id.** An id may be deleted only when one of these
//!    holds ([`plan`]):
//!    - *Cloud sibling*: another cloud item, **not** in this run's delete set,
//!      has exactly the same files: the same file names, sizes and MD5s, every
//!      MD5 present. That sibling is the copy that stays, so a run can never
//!      remove the last copy of a set of files.
//!    - *NAS manifest*: a manifest written by the NAS import lists the id with
//!      every file's name, size and MD5, each marked `verified`, and those match
//!      the cloud's files exactly.
//! 4. **All or nothing.** If any id in the run is refused, nothing is deleted
//!    ([`Plan::approved`]).
//!
//! The caller re-checks each id with fresh data right before its delete call
//! ([`recheck`]), so a plan cannot go stale between the dry run and the call.

use std::collections::{BTreeSet, HashMap, HashSet};
use std::fmt;

use serde::{Deserialize, Serialize};

use crate::model::{FilePart, MediaId};

/// Hard upper bound on ids per run. A caller may ask for fewer, never more.
pub const MAX_PER_RUN: usize = 5;

/// Why a list of ids was rejected before any planning.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum IdError {
    /// No ids were given.
    Empty,
    /// More ids than the cap allows.
    TooMany { given: usize, cap: usize },
    /// The requested cap is 0 or above [`MAX_PER_RUN`].
    BadCap(usize),
    /// A token that selects many items (`all`, `*`, `?`…) instead of one id.
    Selector(String),
    /// Not a plain id (empty, whitespace, path or URL characters…).
    Malformed(String),
    /// The same id appears twice.
    Repeated(String),
}

impl fmt::Display for IdError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            IdError::Empty => write!(f, "no media ids given"),
            IdError::TooMany { given, cap } => {
                write!(f, "{given} ids given, at most {cap} per run")
            }
            IdError::BadCap(c) => write!(f, "cap {c} is outside 1..={MAX_PER_RUN}"),
            IdError::Selector(s) => write!(
                f,
                "`{s}` selects many items; give explicit media ids, one per argument"
            ),
            IdError::Malformed(s) => write!(f, "`{s}` is not a plain media id"),
            IdError::Repeated(s) => write!(f, "`{s}` is given more than once"),
        }
    }
}

/// Check a list of raw command-line ids and return them as [`MediaId`]s.
///
/// `cap` is the caller's per-run limit, which must be in `1..=MAX_PER_RUN`.
pub fn validate_ids(raw: &[String], cap: usize) -> Result<Vec<MediaId>, IdError> {
    if cap == 0 || cap > MAX_PER_RUN {
        return Err(IdError::BadCap(cap));
    }
    if raw.is_empty() {
        return Err(IdError::Empty);
    }
    let mut seen = HashSet::new();
    let mut out = Vec::with_capacity(raw.len());
    for s in raw {
        let lower = s.trim().to_ascii_lowercase();
        if matches!(lower.as_str(), "all" | "any" | "every" | "everything" | "*")
            || s.contains(['*', '?', '%'])
        {
            return Err(IdError::Selector(s.clone()));
        }
        let plain = !s.is_empty()
            && s.len() <= 128
            && s.chars()
                .all(|c| c.is_ascii_alphanumeric() || c == '-' || c == '_');
        if !plain {
            return Err(IdError::Malformed(s.clone()));
        }
        if !seen.insert(s.clone()) {
            return Err(IdError::Repeated(s.clone()));
        }
        out.push(MediaId(s.clone()));
    }
    if out.len() > cap {
        return Err(IdError::TooMany {
            given: out.len(),
            cap,
        });
    }
    Ok(out)
}

/// One file of a cloud item, as compared by the rules: name, size and MD5.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
pub struct Fingerprint {
    pub file_name: String,
    pub size: u64,
    /// Lower-case hex MD5, or `None` when the cloud did not report one.
    pub md5: Option<String>,
}

impl Fingerprint {
    /// Build from a resolved [`FilePart`] (the signed URL is dropped).
    pub fn from_part(p: &FilePart) -> Self {
        Fingerprint {
            file_name: p.file_name.clone(),
            size: p.size,
            md5: normalise_md5(p.md5.as_deref()),
        }
    }
}

/// A valid MD5 is 32 hex digits, or standard base64 of 16 bytes (the cloud
/// reports file MD5s in base64, e.g. `x1A9MwvA8WiWA3wxqybLgQ==`); both are
/// normalised to lower-case hex. Anything else counts as missing.
fn normalise_md5(s: Option<&str>) -> Option<String> {
    use base64::Engine as _;
    if let Some(h) = normalise_hex(s, 32) {
        return Some(h);
    }
    let t = s?.trim();
    if t.len() != 24 {
        return None;
    }
    let bytes = base64::engine::general_purpose::STANDARD.decode(t).ok()?;
    (bytes.len() == 16).then(|| bytes.iter().map(|b| format!("{b:02x}")).collect())
}

/// A valid SHA-256 is 64 hex digits; anything else counts as missing.
fn normalise_sha256(s: Option<&str>) -> Option<String> {
    normalise_hex(s, 64)
}

fn normalise_hex(s: Option<&str>, len: usize) -> Option<String> {
    let s = s?.trim().to_ascii_lowercase();
    (s.len() == len && s.chars().all(|c| c.is_ascii_hexdigit())).then_some(s)
}

/// What the cloud says about one item: its id, display name and files.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CloudItem {
    pub id: MediaId,
    pub name: String,
    pub files: Vec<Fingerprint>,
    /// `false` when the resolved files disagree with the listing's file names
    /// (a file was dropped or added between the two answers). Such an item
    /// can be neither deleted on sibling evidence nor serve as the kept copy.
    pub consistent: bool,
}

impl CloudItem {
    /// Build from a resolved download (`parts`) of one item.
    pub fn from_parts(id: MediaId, name: impl Into<String>, parts: &[FilePart]) -> Self {
        CloudItem {
            id,
            name: name.into(),
            files: parts.iter().map(Fingerprint::from_part).collect(),
            consistent: true,
        }
    }

    /// Cross-check against the file names the listing gave for this item. An
    /// empty `listed` (the listing gave no names) also marks the item
    /// inconsistent: without names nothing proves no file was dropped.
    pub fn check_listed<'a>(mut self, listed: impl IntoIterator<Item = &'a str>) -> Self {
        let listed: BTreeSet<&str> = listed.into_iter().collect();
        let resolved: BTreeSet<&str> = self.files.iter().map(|f| f.file_name.as_str()).collect();
        self.consistent &= !listed.is_empty() && resolved == listed;
        self
    }

    /// The set of files, or `None` if any file lacks an MD5 or there are none,
    /// in which case the item can be neither deleted on sibling evidence nor
    /// serve as the kept copy.
    fn full_set(&self) -> Option<BTreeSet<Fingerprint>> {
        if self.files.iter().any(|f| f.md5.is_none()) {
            return None;
        }
        self.sized_set()
    }

    /// The set of files when the item is consistent, non-empty, every file has
    /// a size above 0 and no file name repeats; MD5s may be missing. Only a
    /// version 2 manifest (SHA-256 of the downloaded bytes) may rely on this.
    fn sized_set(&self) -> Option<BTreeSet<Fingerprint>> {
        if !self.consistent || self.files.is_empty() || self.files.iter().any(|f| f.size == 0) {
            return None;
        }
        let names: BTreeSet<&str> = self.files.iter().map(|f| f.file_name.as_str()).collect();
        // Two entries with one name would make a set smaller than the list;
        // such a listing is not trustworthy enough to delete on.
        (names.len() == self.files.len()).then(|| self.files.iter().cloned().collect())
    }
}

/// A NAS import manifest: what the NAS holds for each cloud item, checked by
/// the import against its own hashes. Written by the drain/import, read here.
///
/// Version 1 proves each file by the cloud's own MD5:
///
/// ```json
/// {"version": 1, "items": [
///   {"media_id": "abc123", "files": [
///     {"file_name": "VID_..._00_014.insv", "size": 123, "md5": "…32 hex…",
///      "nas_path": "/volume1/…/VID_..._00_014.insv", "verified": true}]}]}
/// ```
///
/// Version 2 (owner-approved 2026-12-17) is for items the cloud reports no
/// MD5 for. It is only for files that were downloaded from this cloud item:
/// `sha256_downloaded` is the hash of the bytes the cloud served,
/// `sha256_nas` the hash of the NAS copy; both must be given and equal, every
/// file's name and exact size must match the cloud's, and where the cloud and
/// the manifest both give an MD5 they must agree. The cloud never confirms
/// the SHA-256 itself, so the link to the cloud is the name and exact size.
///
/// ```json
/// {"version": 2, "items": [
///   {"media_id": "abc123", "source": "cloud_download", "files": [
///     {"file_name": "VID_..._00_014.insv", "size": 123,
///      "sha256_downloaded": "…64 hex…", "sha256_nas": "…64 hex…",
///      "nas_path": "/volume1/…/VID_..._00_014.insv", "verified": true}]}]}
/// ```
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct Manifest {
    pub version: u32,
    pub items: Vec<ManifestItem>,
}

/// One cloud item in a [`Manifest`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ManifestItem {
    pub media_id: String,
    /// Version 2 only: must be `cloud_download`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub source: Option<String>,
    pub files: Vec<ManifestFile>,
}

/// One file of a [`ManifestItem`], as found and hashed on the NAS.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ManifestFile {
    pub file_name: String,
    pub size: u64,
    /// Required in version 1; optional in version 2 (checked when given).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub md5: Option<String>,
    /// Version 2: SHA-256 of the bytes downloaded from the cloud.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub sha256_downloaded: Option<String>,
    /// Version 2: SHA-256 of the NAS copy.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub sha256_nas: Option<String>,
    pub nas_path: String,
    /// `true` only when the import hashed the NAS file and it matched.
    pub verified: bool,
}

/// The manifest format versions this code understands.
pub const MANIFEST_VERSIONS: [u32; 2] = [1, 2];

/// The only `source` a version 2 manifest item may give.
pub const V2_SOURCE: &str = "cloud_download";

impl Manifest {
    /// Parse a manifest from JSON text, refusing unknown versions.
    pub fn parse(text: &str) -> Result<Self, String> {
        let m: Manifest = serde_json::from_str(text).map_err(|e| format!("bad manifest: {e}"))?;
        if !MANIFEST_VERSIONS.contains(&m.version) {
            return Err(format!(
                "manifest version {} is not supported (expected 1 or 2)",
                m.version
            ));
        }
        Ok(m)
    }

    fn get(&self, id: &MediaId) -> Option<&ManifestItem> {
        self.items.iter().find(|i| i.media_id == id.0)
    }
}

/// Why one id may be deleted.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Evidence {
    /// An identical item stays in the cloud.
    CloudSibling { kept: MediaId },
    /// The NAS holds verified copies of every file.
    NasManifest {
        nas_paths: Vec<String>,
        /// How each file was proven: `"MD5"` (version 1) or
        /// `"SHA-256 + size"` (version 2).
        proof: &'static str,
    },
    /// The owner told us to delete this id although the rules refuse it.
    /// Only ids named with `--override-id` get this, never one that is not
    /// found, and the refusal it overrides is kept for the audit log.
    OwnerOverride {
        /// What the rules said (the refusal being overridden).
        refused: String,
        /// The owner's words, date and time, as given on the command line.
        reason: String,
    },
}

/// At most this many ids may be overridden in one run.
pub const MAX_OVERRIDES: usize = 2;

/// Shortest accepted `--override-reason` (it must quote the owner's go).
pub const MIN_OVERRIDE_REASON: usize = 20;

/// Ids the owner explicitly ordered deleted despite a refusal, with why.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Override {
    pub ids: Vec<MediaId>,
    pub reason: String,
}

/// Check `--override-id`/`--override-reason`: every override id must be one
/// of this run's targets, at most [`MAX_OVERRIDES`], no repeats, and the
/// reason at least [`MIN_OVERRIDE_REASON`] characters. No ids and no reason
/// means no override.
pub fn validate_override(
    ids: &[String],
    reason: Option<&str>,
    targets: &[MediaId],
) -> Result<Option<Override>, String> {
    let reason = reason.map(str::trim).filter(|r| !r.is_empty());
    match (ids.is_empty(), reason) {
        (true, None) => return Ok(None),
        (true, Some(_)) => return Err("--override-reason needs at least one --override-id".into()),
        (false, None) => return Err("--override-id needs --override-reason".into()),
        (false, Some(_)) => {}
    }
    let reason = reason.unwrap_or_default();
    if reason.chars().count() < MIN_OVERRIDE_REASON {
        return Err(format!(
            "--override-reason must quote the owner's go (at least {MIN_OVERRIDE_REASON} characters)"
        ));
    }
    if ids.len() > MAX_OVERRIDES {
        return Err(format!(
            "at most {MAX_OVERRIDES} ids may be overridden per run"
        ));
    }
    let mut out: Vec<MediaId> = Vec::new();
    for i in ids {
        let id = MediaId(i.trim().to_string());
        if !targets.contains(&id) {
            return Err(format!("override id {} is not one of this run's ids", id.0));
        }
        if out.contains(&id) {
            return Err(format!("override id {} is repeated", id.0));
        }
        out.push(id);
    }
    Ok(Some(Override {
        ids: out,
        reason: reason.to_string(),
    }))
}

/// Turn a refusal into [`Evidence::OwnerOverride`] for an overridden id.
/// Approved decisions keep their own evidence; a missing item stays refused.
pub fn apply_override(mut d: Decision, ov: Option<&Override>) -> Decision {
    if let (Some(ov), Err(r)) = (ov, &d.verdict) {
        if *r != Refusal::NotFound && ov.ids.contains(&d.id) {
            d.verdict = Ok(Evidence::OwnerOverride {
                refused: r.to_string(),
                reason: ov.reason.clone(),
            });
        }
    }
    d
}

impl fmt::Display for Evidence {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Evidence::CloudSibling { kept } => {
                write!(f, "identical copy {kept} stays in the cloud")
            }
            Evidence::NasManifest { nas_paths, proof } => {
                write!(
                    f,
                    "verified on the NAS ({} file(s), {proof})",
                    nas_paths.len()
                )
            }
            Evidence::OwnerOverride { refused, reason } => {
                write!(f, "OWNER OVERRIDE ({reason}); the rules said: {refused}")
            }
        }
    }
}

/// Why one id may not be deleted.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Refusal {
    /// The id is not in the cloud listing.
    NotFound,
    /// The cloud reported no files, a file without an MD5 or size, or files
    /// that disagree with its own listing.
    IncompleteChecksums,
    /// No sibling matched and the manifest has no entry for the id.
    NoEvidence,
    /// Same-name items exist but differ (size or MD5): not proven duplicates.
    SiblingsDiffer(Vec<MediaId>),
    /// The only identical copies are themselves in this run's delete set.
    LastCopy(Vec<MediaId>),
    /// The manifest entry exists but does not prove a verified NAS copy.
    ManifestMismatch(String),
}

impl fmt::Display for Refusal {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let ids = |v: &[MediaId]| {
            v.iter()
                .map(|i| i.0.as_str())
                .collect::<Vec<_>>()
                .join(", ")
        };
        match self {
            Refusal::NotFound => write!(f, "not found in the cloud listing"),
            Refusal::IncompleteChecksums => {
                write!(
                    f,
                    "the cloud gave no files, a file without an MD5 or size, or files that disagree with its listing"
                )
            }
            Refusal::NoEvidence => write!(
                f,
                "no identical copy stays in the cloud and no NAS manifest entry"
            ),
            Refusal::SiblingsDiffer(v) => write!(
                f,
                "same-name item(s) {} differ in size or MD5, so they are not duplicates",
                ids(v)
            ),
            Refusal::LastCopy(v) => write!(
                f,
                "every identical copy ({}) is also in this run; one must stay",
                ids(v)
            ),
            Refusal::ManifestMismatch(why) => {
                write!(f, "NAS manifest does not prove a copy: {why}")
            }
        }
    }
}

/// The verdict for one id.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Decision {
    pub id: MediaId,
    /// Display name, when the item was found.
    pub name: Option<String>,
    /// The files that would be deleted, when the item was found.
    pub files: Vec<Fingerprint>,
    pub verdict: Result<Evidence, Refusal>,
}

/// The verdicts for a whole run.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Plan {
    pub decisions: Vec<Decision>,
}

impl Plan {
    /// `true` only when every id has evidence (all or nothing).
    pub fn approved(&self) -> bool {
        !self.decisions.is_empty() && self.decisions.iter().all(|d| d.verdict.is_ok())
    }
}

/// Decide every target. `cloud` holds what the cloud reported for the targets
/// and for any other items that could be their siblings (callers include at
/// least every item sharing a target's name or file names).
pub fn plan(targets: &[MediaId], cloud: &[CloudItem], manifest: Option<&Manifest>) -> Plan {
    let by_id: HashMap<&MediaId, &CloudItem> = cloud.iter().map(|c| (&c.id, c)).collect();
    let in_run: HashSet<&MediaId> = targets.iter().collect();
    let decisions = targets
        .iter()
        .map(|id| decide(id, by_id.get(id).copied(), cloud, &in_run, manifest))
        .collect();
    Plan { decisions }
}

/// Re-decide one id with fresh cloud data, right before its delete call.
/// `others_in_run` are the ids of this run not yet deleted, plus those already
/// deleted (which no longer count as kept copies either way).
pub fn recheck(
    id: &MediaId,
    cloud: &[CloudItem],
    others_in_run: &[MediaId],
    manifest: Option<&Manifest>,
) -> Decision {
    let mut in_run: HashSet<&MediaId> = others_in_run.iter().collect();
    in_run.insert(id);
    let target = cloud.iter().find(|c| &c.id == id);
    decide(id, target, cloud, &in_run, manifest)
}

fn decide(
    id: &MediaId,
    target: Option<&CloudItem>,
    cloud: &[CloudItem],
    in_run: &HashSet<&MediaId>,
    manifest: Option<&Manifest>,
) -> Decision {
    let Some(target) = target else {
        return Decision {
            id: id.clone(),
            name: None,
            files: Vec::new(),
            verdict: Err(Refusal::NotFound),
        };
    };
    let verdict = verdict_for(target, cloud, in_run, manifest);
    Decision {
        id: id.clone(),
        name: Some(target.name.clone()),
        files: target.files.clone(),
        verdict,
    }
}

fn verdict_for(
    target: &CloudItem,
    cloud: &[CloudItem],
    in_run: &HashSet<&MediaId>,
    manifest: Option<&Manifest>,
) -> Result<Evidence, Refusal> {
    let Some(set) = target.full_set() else {
        // Without cloud MD5s only a version 2 manifest can prove the item.
        if let Some(m) = manifest.filter(|m| m.version == 2) {
            if let (Some(entry), Some(sized)) = (m.get(&target.id), target.sized_set()) {
                return manifest_v2_verdict(entry, &sized);
            }
        }
        return Err(Refusal::IncompleteChecksums);
    };

    // 1. Cloud sibling: identical files, outside this run. Pick the
    //    lexically smallest id so the choice is stable across runs.
    let identical: Vec<&CloudItem> = cloud
        .iter()
        .filter(|c| c.id != target.id && c.full_set().as_ref() == Some(&set))
        .collect();
    let mut kept: Vec<&MediaId> = identical
        .iter()
        .map(|c| &c.id)
        .filter(|cid| !in_run.contains(cid))
        .collect();
    kept.sort_by(|a, b| a.0.cmp(&b.0));
    if let Some(k) = kept.first() {
        return Ok(Evidence::CloudSibling { kept: (*k).clone() });
    }

    // 2. NAS manifest.
    if let Some(m) = manifest {
        if let Some(entry) = m.get(&target.id) {
            return if m.version == 2 {
                manifest_v2_verdict(entry, &set)
            } else {
                manifest_verdict(entry, &set)
            };
        }
    }

    // 3. Explain the refusal as precisely as possible.
    if !identical.is_empty() {
        let mut v: Vec<MediaId> = identical.iter().map(|c| c.id.clone()).collect();
        v.sort_by(|a, b| a.0.cmp(&b.0));
        return Err(Refusal::LastCopy(v));
    }
    let names: HashSet<&str> = target.files.iter().map(|f| f.file_name.as_str()).collect();
    let mut differ: Vec<MediaId> = cloud
        .iter()
        .filter(|c| c.id != target.id)
        .filter(|c| {
            c.name == target.name || c.files.iter().any(|f| names.contains(f.file_name.as_str()))
        })
        .map(|c| c.id.clone())
        .collect();
    if !differ.is_empty() {
        differ.sort_by(|a, b| a.0.cmp(&b.0));
        return Err(Refusal::SiblingsDiffer(differ));
    }
    Err(Refusal::NoEvidence)
}

/// Checks shared by both manifest versions: every file verified, with a NAS
/// path.
fn manifest_common(entry: &ManifestItem) -> Result<(), Refusal> {
    let mismatch = |s: String| Err(Refusal::ManifestMismatch(s));
    if let Some(f) = entry.files.iter().find(|f| !f.verified) {
        return mismatch(format!("{} is not marked verified", f.file_name));
    }
    if let Some(f) = entry.files.iter().find(|f| f.nas_path.trim().is_empty()) {
        return mismatch(format!("{} has no NAS path", f.file_name));
    }
    Ok(())
}

fn manifest_verdict(
    entry: &ManifestItem,
    cloud_set: &BTreeSet<Fingerprint>,
) -> Result<Evidence, Refusal> {
    let mismatch = |s: String| Err(Refusal::ManifestMismatch(s));
    manifest_common(entry)?;
    let mut nas = BTreeSet::new();
    for f in &entry.files {
        let Some(md5) = normalise_md5(f.md5.as_deref()) else {
            return mismatch(format!("{} has no valid MD5", f.file_name));
        };
        nas.insert(Fingerprint {
            file_name: f.file_name.clone(),
            size: f.size,
            md5: Some(md5),
        });
    }
    if nas.len() != entry.files.len() {
        return mismatch("a file is listed twice".into());
    }
    if &nas != cloud_set {
        let missing: Vec<&str> = cloud_set
            .difference(&nas)
            .map(|f| f.file_name.as_str())
            .collect();
        return mismatch(format!(
            "files differ from the cloud (cloud files without a matching NAS copy: {})",
            if missing.is_empty() {
                "none, but the NAS lists extra files".to_string()
            } else {
                missing.join(", ")
            }
        ));
    }
    Ok(Evidence::NasManifest {
        nas_paths: entry.files.iter().map(|f| f.nas_path.clone()).collect(),
        proof: "MD5",
    })
}

/// Version 2: files downloaded from this cloud item and hashed (SHA-256) both
/// as downloaded and on the NAS. Matched to the cloud one-to-one by name and
/// exact size; every file the cloud gives an MD5 for must carry the same MD5.
fn manifest_v2_verdict(
    entry: &ManifestItem,
    cloud_set: &BTreeSet<Fingerprint>,
) -> Result<Evidence, Refusal> {
    let mismatch = |s: String| Err(Refusal::ManifestMismatch(s));
    if entry.source.as_deref() != Some(V2_SOURCE) {
        return mismatch(format!("version 2 needs \"source\": \"{V2_SOURCE}\""));
    }
    manifest_common(entry)?;
    let cloud: HashMap<&str, &Fingerprint> = cloud_set
        .iter()
        .map(|f| (f.file_name.as_str(), f))
        .collect();
    let mut seen: HashSet<&str> = HashSet::new();
    for f in &entry.files {
        let name = f.file_name.as_str();
        if !seen.insert(name) {
            return mismatch("a file is listed twice".into());
        }
        let down = normalise_sha256(f.sha256_downloaded.as_deref());
        let nas = normalise_sha256(f.sha256_nas.as_deref());
        match (down, nas) {
            (Some(d), Some(n)) if d == n => {}
            (Some(_), Some(_)) => {
                return mismatch(format!("{name}: NAS SHA-256 differs from the download"))
            }
            _ => return mismatch(format!("{name} has no valid SHA-256 pair")),
        }
        let Some(c) = cloud.get(name) else {
            return mismatch(format!("{name} is not a file of the cloud item"));
        };
        if c.size != f.size {
            return mismatch(format!(
                "{name}: size {} differs from the cloud's {}",
                f.size, c.size
            ));
        }
        if f.md5.is_some() && normalise_md5(f.md5.as_deref()).is_none() {
            return mismatch(format!("{name} has an invalid MD5"));
        }
        // Where the cloud gives an MD5 it must be matched: version 2 never
        // proves a file by name and size alone when a stronger check exists.
        if let Some(cm) = &c.md5 {
            match normalise_md5(f.md5.as_deref()) {
                Some(nm) if &nm == cm => {}
                Some(_) => return mismatch(format!("{name}: MD5 differs from the cloud's")),
                None => {
                    return mismatch(format!(
                        "{name}: the cloud gives an MD5, so the manifest must give it too"
                    ))
                }
            }
        }
    }
    let missing: Vec<&str> = cloud
        .keys()
        .filter(|n| !seen.contains(*n))
        .copied()
        .collect::<BTreeSet<_>>()
        .into_iter()
        .collect();
    if !missing.is_empty() {
        return mismatch(format!(
            "files differ from the cloud (cloud files without a matching NAS copy: {})",
            missing.join(", ")
        ));
    }
    Ok(Evidence::NasManifest {
        nas_paths: entry.files.iter().map(|f| f.nas_path.clone()).collect(),
        proof: "SHA-256 + size",
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    const A: &str = "0123456789abcdef0123456789abcdef";
    const B: &str = "fedcba9876543210fedcba9876543210";

    fn id(s: &str) -> MediaId {
        MediaId(s.into())
    }
    fn fp(name: &str, size: u64, md5: Option<&str>) -> Fingerprint {
        Fingerprint {
            file_name: name.into(),
            size,
            md5: md5.map(str::to_string),
        }
    }
    fn item(i: &str, files: Vec<Fingerprint>) -> CloudItem {
        CloudItem {
            id: id(i),
            name: "VID_1_00_001.insv".into(),
            files,
            consistent: true,
        }
    }
    fn dup() -> Vec<Fingerprint> {
        vec![
            fp("VID_1_00_001.insv", 100, Some(A)),
            fp("LRV_1_01_001.lrv", 10, Some(B)),
        ]
    }
    fn s(v: &[&str]) -> Vec<String> {
        v.iter().map(|x| x.to_string()).collect()
    }

    // ----- validate_ids -----

    #[test]
    fn ids_accepts_plain_ids() {
        assert_eq!(
            validate_ids(&s(&["a1", "B-2_c"]), 5).unwrap(),
            vec![id("a1"), id("B-2_c")]
        );
    }

    #[test]
    fn ids_refuses_selectors() {
        for bad in ["all", "ALL", " all ", "*", "every", "abc*", "a?b", "a%"] {
            assert!(
                matches!(validate_ids(&s(&[bad]), 5), Err(IdError::Selector(_))),
                "{bad}"
            );
        }
    }

    #[test]
    fn ids_refuses_malformed() {
        for bad in [
            "",
            " ",
            "a b",
            "../x",
            "a/b",
            "https://x",
            "a\nb",
            &"x".repeat(129),
        ] {
            assert!(
                matches!(validate_ids(&s(&[bad]), 5), Err(IdError::Malformed(_))),
                "{bad:?}"
            );
        }
    }

    #[test]
    fn ids_refuses_empty_repeats_and_over_cap() {
        assert_eq!(validate_ids(&[], 5), Err(IdError::Empty));
        assert_eq!(
            validate_ids(&s(&["a", "a"]), 5),
            Err(IdError::Repeated("a".into()))
        );
        assert_eq!(
            validate_ids(&s(&["a", "b", "c", "d", "e", "f"]), 5),
            Err(IdError::TooMany { given: 6, cap: 5 })
        );
        assert_eq!(
            validate_ids(&s(&["a", "b"]), 1),
            Err(IdError::TooMany { given: 2, cap: 1 })
        );
    }

    #[test]
    fn ids_cap_cannot_exceed_hard_limit() {
        assert_eq!(validate_ids(&s(&["a"]), 0), Err(IdError::BadCap(0)));
        assert_eq!(
            validate_ids(&s(&["a"]), MAX_PER_RUN + 1),
            Err(IdError::BadCap(6))
        );
    }

    // ----- sibling evidence -----

    #[test]
    fn identical_sibling_outside_run_is_evidence() {
        let cloud = vec![item("t", dup()), item("k", dup())];
        let p = plan(&[id("t")], &cloud, None);
        assert!(p.approved());
        assert_eq!(
            p.decisions[0].verdict,
            Ok(Evidence::CloudSibling { kept: id("k") })
        );
    }

    #[test]
    fn file_order_does_not_matter_and_md5_case_is_normalised() {
        let mut rev = dup();
        rev.reverse();
        let cloud = vec![item("t", dup()), item("k", rev)];
        assert!(plan(&[id("t")], &cloud, None).approved());
        let up = CloudItem::from_parts(
            id("u"),
            "n",
            &[FilePart {
                file_name: "f".into(),
                size: 1,
                url: "https://x/f?sig".into(),
                md5: Some(A.to_uppercase()),
            }],
        );
        assert_eq!(up.files[0].md5.as_deref(), Some(A));
    }

    #[test]
    fn both_copies_in_one_run_is_refused_as_last_copy() {
        let cloud = vec![item("t", dup()), item("k", dup())];
        let p = plan(&[id("t"), id("k")], &cloud, None);
        assert!(!p.approved());
        assert_eq!(
            p.decisions[0].verdict,
            Err(Refusal::LastCopy(vec![id("k")]))
        );
        assert_eq!(
            p.decisions[1].verdict,
            Err(Refusal::LastCopy(vec![id("t")]))
        );
    }

    #[test]
    fn three_copies_two_deleted_keeps_the_third() {
        let cloud = vec![item("a", dup()), item("b", dup()), item("c", dup())];
        let p = plan(&[id("a"), id("b")], &cloud, None);
        assert!(p.approved());
        for d in &p.decisions {
            assert_eq!(d.verdict, Ok(Evidence::CloudSibling { kept: id("c") }));
        }
    }

    #[test]
    fn same_name_different_size_is_not_a_duplicate() {
        let mut other = dup();
        other[0].size = 101;
        let cloud = vec![item("t", dup()), item("k", other)];
        let p = plan(&[id("t")], &cloud, None);
        assert_eq!(
            p.decisions[0].verdict,
            Err(Refusal::SiblingsDiffer(vec![id("k")]))
        );
    }

    #[test]
    fn same_size_different_md5_is_not_a_duplicate() {
        let mut other = dup();
        other[1].md5 = Some(A.into());
        let cloud = vec![item("t", dup()), item("k", other)];
        assert!(matches!(
            plan(&[id("t")], &cloud, None).decisions[0].verdict,
            Err(Refusal::SiblingsDiffer(_))
        ));
    }

    #[test]
    fn subset_or_superset_of_files_is_not_a_duplicate() {
        let cloud = vec![item("t", dup()), item("k", dup()[..1].to_vec())];
        assert!(!plan(&[id("t")], &cloud, None).approved());
        let mut more = dup();
        more.push(fp("VID_1_10_001.insv", 100, Some(B)));
        let cloud = vec![item("t", dup()), item("k", more)];
        assert!(!plan(&[id("t")], &cloud, None).approved());
    }

    #[test]
    fn missing_md5_on_target_or_sibling_refuses() {
        let mut nomd5 = dup();
        nomd5[0].md5 = None;
        let cloud = vec![item("t", nomd5.clone()), item("k", nomd5.clone())];
        assert_eq!(
            plan(&[id("t")], &cloud, None).decisions[0].verdict,
            Err(Refusal::IncompleteChecksums)
        );
        let cloud = vec![item("t", dup()), item("k", nomd5)];
        assert!(matches!(
            plan(&[id("t")], &cloud, None).decisions[0].verdict,
            Err(Refusal::SiblingsDiffer(_))
        ));
    }

    #[test]
    fn zero_size_or_listing_mismatch_refuses() {
        let mut z = dup();
        z[1].size = 0;
        let cloud = vec![item("t", z.clone()), item("k", z)];
        assert_eq!(
            plan(&[id("t")], &cloud, None).decisions[0].verdict,
            Err(Refusal::IncompleteChecksums)
        );
        // Listing says two files; resolve returned one (a file was dropped).
        let one = dup()[..1].to_vec();
        let t = item("t", one.clone()).check_listed(["VID_1_00_001.insv", "LRV_1_01_001.lrv"]);
        assert!(!t.consistent);
        let cloud = vec![t, item("k", one.clone())];
        assert_eq!(
            plan(&[id("t")], &cloud, None).decisions[0].verdict,
            Err(Refusal::IncompleteChecksums)
        );
        // An inconsistent sibling can't be the kept copy either.
        let k = item("k", dup()).check_listed(["VID_1_00_001.insv"]);
        let cloud = vec![item("t", dup()), k];
        assert!(!plan(&[id("t")], &cloud, None).approved());
        // Matching names keep it consistent; absent names do not.
        assert!(
            item("t", dup())
                .check_listed(["LRV_1_01_001.lrv", "VID_1_00_001.insv"])
                .consistent
        );
        assert!(!item("t", dup()).check_listed([]).consistent);
    }

    #[test]
    fn invalid_md5_counts_as_missing() {
        assert_eq!(normalise_md5(Some("abc")), None);
        assert_eq!(normalise_md5(Some(&"z".repeat(32))), None);
        assert_eq!(normalise_md5(None), None);
    }

    #[test]
    fn no_files_or_repeated_files_refuses() {
        let cloud = vec![item("t", vec![]), item("k", vec![])];
        assert_eq!(
            plan(&[id("t")], &cloud, None).decisions[0].verdict,
            Err(Refusal::IncompleteChecksums)
        );
        let twice = vec![fp("a", 1, Some(A)), fp("a", 1, Some(A))];
        let cloud = vec![item("t", twice.clone()), item("k", twice)];
        assert_eq!(
            plan(&[id("t")], &cloud, None).decisions[0].verdict,
            Err(Refusal::IncompleteChecksums)
        );
    }

    #[test]
    fn unknown_id_and_lonely_item_refuse() {
        let cloud = vec![CloudItem {
            id: id("t"),
            name: "solo".into(),
            files: dup(),
            consistent: true,
        }];
        let p = plan(&[id("nope"), id("t")], &cloud, None);
        assert_eq!(p.decisions[0].verdict, Err(Refusal::NotFound));
        assert_eq!(p.decisions[1].verdict, Err(Refusal::NoEvidence));
        assert!(!p.approved());
    }

    #[test]
    fn one_refusal_blocks_the_whole_run() {
        let cloud = vec![item("t", dup()), item("k", dup())];
        let p = plan(&[id("t"), id("missing")], &cloud, None);
        assert!(p.decisions[0].verdict.is_ok());
        assert!(!p.approved());
        assert!(!Plan { decisions: vec![] }.approved());
    }

    #[test]
    fn kept_copy_choice_is_stable() {
        let cloud = vec![item("t", dup()), item("z", dup()), item("m", dup())];
        assert_eq!(
            plan(&[id("t")], &cloud, None).decisions[0].verdict,
            Ok(Evidence::CloudSibling { kept: id("m") })
        );
    }

    // ----- recheck -----

    #[test]
    fn recheck_refuses_when_sibling_vanished_or_changed() {
        let fresh = vec![item("t", dup())];
        assert_eq!(
            recheck(&id("t"), &fresh, &[], None).verdict,
            Err(Refusal::NoEvidence)
        );
        let fresh = vec![item("t", dup()), item("k", dup())];
        assert!(recheck(&id("t"), &fresh, &[], None).verdict.is_ok());
        // `k` was deleted earlier in this run: it no longer counts as kept.
        assert!(recheck(&id("t"), &fresh, &[id("k")], None).verdict.is_err());
    }

    // ----- manifest evidence -----

    fn manifest_for(i: &str, files: &[(&str, u64, &str, bool)]) -> Manifest {
        Manifest {
            version: 1,
            items: vec![ManifestItem {
                media_id: i.into(),
                source: None,
                files: files
                    .iter()
                    .map(|(n, sz, m, v)| ManifestFile {
                        file_name: n.to_string(),
                        size: *sz,
                        md5: Some(m.to_string()),
                        sha256_downloaded: None,
                        sha256_nas: None,
                        nas_path: format!("/nas/{n}"),
                        verified: *v,
                    })
                    .collect(),
            }],
        }
    }

    #[test]
    fn verified_manifest_is_evidence() {
        let cloud = vec![CloudItem {
            id: id("t"),
            name: "solo".into(),
            files: dup(),
            consistent: true,
        }];
        let m = manifest_for(
            "t",
            &[
                ("LRV_1_01_001.lrv", 10, B, true),
                ("VID_1_00_001.insv", 100, &A.to_uppercase(), true),
            ],
        );
        let p = plan(&[id("t")], &cloud, Some(&m));
        assert!(p.approved());
        assert!(
            matches!(&p.decisions[0].verdict, Ok(Evidence::NasManifest { nas_paths, proof: "MD5" }) if nas_paths.len() == 2)
        );
    }

    #[test]
    fn sibling_wins_over_manifest() {
        let cloud = vec![item("t", dup()), item("k", dup())];
        let m = manifest_for("t", &[("x", 1, A, true)]);
        assert_eq!(
            plan(&[id("t")], &cloud, Some(&m)).decisions[0].verdict,
            Ok(Evidence::CloudSibling { kept: id("k") })
        );
    }

    #[test]
    fn manifest_refusals() {
        let cloud = vec![CloudItem {
            id: id("t"),
            name: "solo".into(),
            files: dup(),
            consistent: true,
        }];
        let cases: Vec<(Manifest, &str)> = vec![
            (
                manifest_for(
                    "t",
                    &[
                        ("VID_1_00_001.insv", 100, A, false),
                        ("LRV_1_01_001.lrv", 10, B, true),
                    ],
                ),
                "not marked verified",
            ),
            (
                manifest_for(
                    "t",
                    &[
                        ("VID_1_00_001.insv", 100, "bad", true),
                        ("LRV_1_01_001.lrv", 10, B, true),
                    ],
                ),
                "no valid MD5",
            ),
            (
                manifest_for("t", &[("VID_1_00_001.insv", 100, A, true)]),
                "LRV_1_01_001.lrv",
            ),
            (
                manifest_for(
                    "t",
                    &[
                        ("VID_1_00_001.insv", 99, A, true),
                        ("LRV_1_01_001.lrv", 10, B, true),
                    ],
                ),
                "VID_1_00_001.insv",
            ),
            (
                manifest_for(
                    "t",
                    &[
                        ("VID_1_00_001.insv", 100, A, true),
                        ("LRV_1_01_001.lrv", 10, B, true),
                        ("extra", 1, A, true),
                    ],
                ),
                "extra files",
            ),
            (
                manifest_for(
                    "t",
                    &[
                        ("VID_1_00_001.insv", 100, A, true),
                        ("VID_1_00_001.insv", 100, A, true),
                        ("LRV_1_01_001.lrv", 10, B, true),
                    ],
                ),
                "listed twice",
            ),
        ];
        for (m, want) in cases {
            match &plan(&[id("t")], &cloud, Some(&m)).decisions[0].verdict {
                Err(Refusal::ManifestMismatch(why)) => {
                    assert!(why.contains(want), "{why} / {want}")
                }
                other => panic!("expected mismatch {want}, got {other:?}"),
            }
        }
        let mut m = manifest_for(
            "t",
            &[
                ("VID_1_00_001.insv", 100, A, true),
                ("LRV_1_01_001.lrv", 10, B, true),
            ],
        );
        m.items[0].files[0].nas_path = " ".into();
        assert!(matches!(
            plan(&[id("t")], &cloud, Some(&m)).decisions[0].verdict,
            Err(Refusal::ManifestMismatch(_))
        ));
    }

    #[test]
    fn manifest_for_other_id_is_no_evidence() {
        let cloud = vec![CloudItem {
            id: id("t"),
            name: "solo".into(),
            files: dup(),
            consistent: true,
        }];
        let m = manifest_for("other", &[("VID_1_00_001.insv", 100, A, true)]);
        assert_eq!(
            plan(&[id("t")], &cloud, Some(&m)).decisions[0].verdict,
            Err(Refusal::NoEvidence)
        );
    }

    // ----- manifest version 2 (SHA-256 of downloaded bytes) -----

    const S1: &str = "1111111111111111111111111111111111111111111111111111111111111111";
    const S2: &str = "2222222222222222222222222222222222222222222222222222222222222222";

    /// (name, size, sha256_downloaded, sha256_nas, md5)
    type V2File<'a> = (
        &'a str,
        u64,
        Option<&'a str>,
        Option<&'a str>,
        Option<&'a str>,
    );

    fn v2(i: &str, source: Option<&str>, files: &[V2File]) -> Manifest {
        Manifest {
            version: 2,
            items: vec![ManifestItem {
                media_id: i.into(),
                source: source.map(str::to_string),
                files: files
                    .iter()
                    .map(|(n, sz, d, h, m)| ManifestFile {
                        file_name: n.to_string(),
                        size: *sz,
                        md5: m.map(str::to_string),
                        sha256_downloaded: d.map(str::to_string),
                        sha256_nas: h.map(str::to_string),
                        nas_path: format!("/nas/{n}"),
                        verified: true,
                    })
                    .collect(),
            }],
        }
    }

    /// A cloud item with no MD5s (the case version 2 exists for).
    fn no_md5() -> Vec<Fingerprint> {
        vec![fp("a.insv", 10, None), fp("b.insv", 20, None)]
    }

    fn good_v2() -> Manifest {
        v2(
            "t",
            Some(V2_SOURCE),
            &[
                ("a.insv", 10, Some(S1), Some(S1), None),
                ("b.insv", 20, Some(S2), Some(&S2.to_uppercase()), None),
            ],
        )
    }

    #[test]
    fn v2_proves_items_without_cloud_md5() {
        let cloud = vec![item("t", no_md5())];
        let d = &plan(&[id("t")], &cloud, Some(&good_v2())).decisions[0];
        assert!(
            matches!(&d.verdict, Ok(Evidence::NasManifest { nas_paths, proof: "SHA-256 + size" }) if nas_paths.len() == 2),
            "{:?}",
            d.verdict
        );
        // A file with a cloud MD5 needs that MD5 in the manifest too, also when
        // every file has one (v2 never falls back to name and size there).
        let cloud = vec![item(
            "t",
            vec![fp("a.insv", 10, Some(A)), fp("b.insv", 20, None)],
        )];
        assert!(matches!(
            &plan(&[id("t")], &cloud, Some(&good_v2())).decisions[0].verdict,
            Err(Refusal::ManifestMismatch(w)) if w.contains("must give it too")
        ));
        let cloud = vec![item(
            "t",
            vec![fp("a.insv", 10, Some(A)), fp("b.insv", 20, Some(B))],
        )];
        assert!(matches!(
            &plan(&[id("t")], &cloud, Some(&good_v2())).decisions[0].verdict,
            Err(Refusal::ManifestMismatch(w)) if w.contains("must give it too")
        ));
        // v1 still refuses an item without cloud MD5s.
        let m1 = manifest_for("t", &[("a.insv", 10, A, true), ("b.insv", 20, B, true)]);
        let cloud = vec![item("t", no_md5())];
        assert_eq!(
            plan(&[id("t")], &cloud, Some(&m1)).decisions[0].verdict,
            Err(Refusal::IncompleteChecksums)
        );
        // No v2 entry for the id: refused as before.
        assert_eq!(
            plan(&[id("t")], &cloud, Some(&v2("other", Some(V2_SOURCE), &[]))).decisions[0].verdict,
            Err(Refusal::IncompleteChecksums)
        );
    }

    #[test]
    fn v2_refusals() {
        let a = |d, h, m| ("a.insv", 10u64, d, h, m);
        let b = ("b.insv", 20u64, Some(S2), Some(S2), None);
        let cases: Vec<(Manifest, &str)> = vec![
            (v2("t", None, &[a(Some(S1), Some(S1), None), b]), "source"),
            (
                v2("t", Some("card"), &[a(Some(S1), Some(S1), None), b]),
                "source",
            ),
            (
                v2("t", Some(V2_SOURCE), &[a(Some(S1), Some(S2), None), b]),
                "differs from the download",
            ),
            (
                v2("t", Some(V2_SOURCE), &[a(None, Some(S1), None), b]),
                "no valid SHA-256",
            ),
            (
                v2("t", Some(V2_SOURCE), &[a(Some(S1), None, None), b]),
                "no valid SHA-256",
            ),
            (
                v2(
                    "t",
                    Some(V2_SOURCE),
                    &[a(Some("abc"), Some("abc"), None), b],
                ),
                "no valid SHA-256",
            ),
            (
                v2("t", Some(V2_SOURCE), &[a(Some(S1), Some(S1), None)]),
                "b.insv",
            ),
            (
                v2(
                    "t",
                    Some(V2_SOURCE),
                    &[
                        a(Some(S1), Some(S1), None),
                        b,
                        ("c.insv", 5, Some(S1), Some(S1), None),
                    ],
                ),
                "not a file of the cloud item",
            ),
            (
                v2(
                    "t",
                    Some(V2_SOURCE),
                    &[a(Some(S1), Some(S1), None), a(Some(S1), Some(S1), None), b],
                ),
                "listed twice",
            ),
            (
                v2(
                    "t",
                    Some(V2_SOURCE),
                    &[("a.insv", 11, Some(S1), Some(S1), None), b],
                ),
                "size 11",
            ),
            (
                v2(
                    "t",
                    Some(V2_SOURCE),
                    &[a(Some(S1), Some(S1), Some("zz")), b],
                ),
                "invalid MD5",
            ),
        ];
        let cloud = vec![item("t", no_md5())];
        for (m, want) in &cases {
            match &plan(&[id("t")], &cloud, Some(m)).decisions[0].verdict {
                Err(Refusal::ManifestMismatch(why)) => {
                    assert!(why.contains(want), "{why} !~ {want}")
                }
                other => panic!("expected mismatch containing {want}, got {other:?}"),
            }
        }
        // A cloud MD5 must be matched exactly.
        let cloud = vec![item(
            "t",
            vec![fp("a.insv", 10, Some(A)), fp("b.insv", 20, None)],
        )];
        let m = v2("t", Some(V2_SOURCE), &[a(Some(S1), Some(S1), Some(B)), b]);
        assert!(matches!(
            &plan(&[id("t")], &cloud, Some(&m)).decisions[0].verdict,
            Err(Refusal::ManifestMismatch(w)) if w.contains("MD5 differs")
        ));
        let m = v2("t", Some(V2_SOURCE), &[a(Some(S1), Some(S1), Some(A)), b]);
        assert!(plan(&[id("t")], &cloud, Some(&m)).decisions[0]
            .verdict
            .is_ok());
        // Unverified file or empty NAS path: refused as in version 1.
        let mut m = good_v2();
        m.items[0].files[0].verified = false;
        assert!(
            plan(&[id("t")], &[item("t", no_md5())], Some(&m)).decisions[0]
                .verdict
                .is_err()
        );
        let mut m = good_v2();
        m.items[0].files[1].nas_path = " ".into();
        assert!(matches!(
            &plan(&[id("t")], &[item("t", no_md5())], Some(&m)).decisions[0].verdict,
            Err(Refusal::ManifestMismatch(w)) if w.contains("no NAS path")
        ));
    }

    #[test]
    fn v2_still_needs_a_sound_cloud_listing() {
        let m = good_v2();
        let bad: Vec<CloudItem> = vec![
            CloudItem {
                consistent: false,
                ..item("t", no_md5())
            },
            item("t", vec![]),
            item("t", vec![fp("a.insv", 0, None), fp("b.insv", 20, None)]),
            item("t", vec![fp("a.insv", 10, None), fp("a.insv", 20, None)]),
        ];
        for c in bad {
            assert_eq!(
                plan(&[id("t")], &[c], Some(&m)).decisions[0].verdict,
                Err(Refusal::IncompleteChecksums)
            );
        }
        // A cloud sibling still never counts without MD5s, even with a v2 manifest.
        let cloud = vec![item("t", no_md5()), item("k", no_md5())];
        let m = v2("x", Some(V2_SOURCE), &[]);
        assert_eq!(
            plan(&[id("t")], &cloud, Some(&m)).decisions[0].verdict,
            Err(Refusal::IncompleteChecksums)
        );
        // Recheck uses the same rule.
        assert!(
            recheck(&id("t"), &[item("t", no_md5())], &[], Some(&good_v2()))
                .verdict
                .is_ok()
        );
    }

    #[test]
    fn md5_accepts_hex_and_base64() {
        // The cloud's base64 form and its hex form are the same MD5.
        let hex = "c7503d330bc0f16896037c31ab26cb81";
        assert_eq!(
            normalise_md5(Some("x1A9MwvA8WiWA3wxqybLgQ==")).as_deref(),
            Some(hex)
        );
        assert_eq!(
            normalise_md5(Some(" C7503D330BC0F16896037C31AB26CB81 ")).as_deref(),
            Some(hex)
        );
        for bad in [
            "",
            "x1A9MwvA8WiWA3wxqybLgQ",
            "x1A9MwvA8WiWA3wxqybLg!==",
            "x1A9MwvA8WiWA3wxqybLgR==",
            "x1A9MwvA8WiWA3wxqybLg-==",
            "x1A9MwvA8WiWA3wxqyb_gQ==",
            "AAAAAAAAAAAAAAAAAAAAAAAAAAAA",
            "zz",
        ] {
            assert_eq!(normalise_md5(Some(bad)), None, "{bad}");
        }
        assert_eq!(normalise_md5(None), None);
        // A cloud base64 MD5 is then checked against a hex manifest MD5.
        let part = |n: &str, size: u64, md5: Option<&str>| FilePart {
            file_name: n.into(),
            size,
            url: String::new(),
            md5: md5.map(str::to_string),
        };
        let cloud = vec![CloudItem::from_parts(
            id("t"),
            "t",
            &[
                part("a.insv", 10, Some("x1A9MwvA8WiWA3wxqybLgQ==")),
                part("b.insv", 20, None),
            ],
        )];
        assert_eq!(cloud[0].files[0].md5.as_deref(), Some(hex));
        let file = |m| {
            [
                ("a.insv", 10, Some(S1), Some(S1), m),
                ("b.insv", 20, Some(S2), Some(S2), None),
            ]
        };
        let ok = v2("t", Some(V2_SOURCE), &file(Some(hex)));
        assert!(plan(&[id("t")], &cloud, Some(&ok)).decisions[0]
            .verdict
            .is_ok());
        let wrong = v2("t", Some(V2_SOURCE), &file(Some(A)));
        assert!(matches!(
            &plan(&[id("t")], &cloud, Some(&wrong)).decisions[0].verdict,
            Err(Refusal::ManifestMismatch(w)) if w.contains("MD5 differs")
        ));
    }

    #[test]
    fn override_rules() {
        let t = vec![id("a"), id("b"), id("c")];
        let r = "Helio, 2026-12-19 8:47 PM ET: get rid of them";
        let ok = validate_override(&["a".into(), "b".into()], Some(r), &t)
            .unwrap()
            .unwrap();
        assert_eq!(ok.ids, vec![id("a"), id("b")]);
        assert_eq!(validate_override(&[], None, &t), Ok(None));
        assert_eq!(validate_override(&[], Some("  "), &t), Ok(None));
        for (ids, reason, want) in [
            (vec![], Some(r), "needs at least one"),
            (vec!["a"], None, "needs --override-reason"),
            (vec!["a"], Some("too short"), "at least 20"),
            (vec!["a", "b", "c"], Some(r), "at most 2"),
            (vec!["z"], Some(r), "not one of this run's ids"),
            (vec!["a", "a"], Some(r), "repeated"),
        ] {
            let ids: Vec<String> = ids.iter().map(|s| s.to_string()).collect();
            let e = validate_override(&ids, reason, &t).unwrap_err();
            assert!(e.contains(want), "{e} !~ {want}");
        }
    }

    #[test]
    fn override_applies_only_to_named_refusals() {
        let ov = Override {
            ids: vec![id("t")],
            reason: "Helio, 2026-12-19 8:47 PM ET: get rid of them".into(),
        };
        let cloud = vec![
            item("t", vec![fp("a.insv", 10, None)]),
            item("u", vec![fp("b.insv", 5, None)]),
        ];
        let p = plan(&[id("t"), id("u"), id("gone")], &cloud, None);
        let d: Vec<Decision> = p
            .decisions
            .into_iter()
            .map(|d| apply_override(d, Some(&ov)))
            .collect();
        match &d[0].verdict {
            Ok(Evidence::OwnerOverride { refused, reason }) => {
                assert!(refused.contains("MD5"), "{refused}");
                assert!(reason.contains("get rid of them"));
            }
            other => panic!("{other:?}"),
        }
        // Not named: still refused. Not found: refused even when named.
        assert!(d[1].verdict.is_err());
        let gone = Override {
            ids: vec![id("gone")],
            ..ov.clone()
        };
        let p = plan(&[id("gone")], &cloud, None);
        assert_eq!(
            apply_override(p.decisions[0].clone(), Some(&gone)).verdict,
            Err(Refusal::NotFound)
        );
        // Approved ids keep their own evidence; no override changes nothing.
        let cloud = vec![item("t", dup()), item("k", dup())];
        let p = plan(&[id("t")], &cloud, None);
        assert_eq!(
            apply_override(p.decisions[0].clone(), Some(&ov)).verdict,
            Ok(Evidence::CloudSibling { kept: id("k") })
        );
        let p = plan(&[id("u")], &[item("u", vec![fp("b.insv", 5, None)])], None);
        assert!(apply_override(p.decisions[0].clone(), None)
            .verdict
            .is_err());
        let e = Evidence::OwnerOverride {
            refused: "x".into(),
            reason: "y".into(),
        };
        assert!(e.to_string().starts_with("OWNER OVERRIDE (y)"));
    }

    #[test]
    fn manifest_parse_checks_version() {
        assert!(Manifest::parse(r#"{"version":1,"items":[]}"#).is_ok());
        assert!(Manifest::parse(r#"{"version":2,"items":[]}"#).is_ok());
        assert!(Manifest::parse(r#"{"version":3,"items":[]}"#)
            .unwrap_err()
            .contains("version 3"));
        // A version 1 file without "md5" parses but can never pass.
        let m = Manifest::parse(
            r#"{"version":1,"items":[{"media_id":"t","files":[{"file_name":"a","size":1,"nas_path":"/a","verified":true}]}]}"#,
        )
        .unwrap();
        assert_eq!(m.items[0].files[0].md5, None);
        let cloud = vec![item("t", vec![fp("a", 1, Some(A))])];
        assert!(matches!(
            &plan(&[id("t")], &cloud, Some(&m)).decisions[0].verdict,
            Err(Refusal::ManifestMismatch(w)) if w.contains("no valid MD5")
        ));
        assert!(Manifest::parse("not json")
            .unwrap_err()
            .starts_with("bad manifest"));
    }

    #[test]
    fn messages_name_the_ids() {
        assert!(Refusal::LastCopy(vec![id("k")]).to_string().contains('k'));
        assert!(Refusal::SiblingsDiffer(vec![id("a"), id("b")])
            .to_string()
            .contains("a, b"));
        assert!(Evidence::CloudSibling { kept: id("k") }
            .to_string()
            .contains('k'));
        assert!(IdError::Selector("all".into())
            .to_string()
            .contains("explicit"));
        for r in [
            Refusal::NotFound,
            Refusal::IncompleteChecksums,
            Refusal::NoEvidence,
            Refusal::ManifestMismatch("x".into()),
        ] {
            assert!(!r.to_string().is_empty());
        }
        for e in [
            IdError::Empty,
            IdError::TooMany { given: 6, cap: 5 },
            IdError::BadCap(9),
            IdError::Malformed("x".into()),
            IdError::Repeated("x".into()),
        ] {
            assert!(!e.to_string().is_empty());
        }
        assert!(Evidence::NasManifest {
            nas_paths: vec!["/a".into()],
            proof: "SHA-256 + size",
        }
        .to_string()
        .contains("1 file(s), SHA-256 + size"));
    }
}
