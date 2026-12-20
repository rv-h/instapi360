//! The guarded `delete` and `restore` commands.
//!
//! `delete` moves cloud items to the Insta360 recycle bin, never further. It
//! is a dry run unless `--yes-delete` is given, takes at most five explicit ids,
//! and every id needs evidence that a copy survives (an identical item that
//! stays live in the cloud, or a verified NAS manifest). The rules live in
//! [`instapi360_cloud::delete_guard`]; this module gathers the cloud data they
//! need, prints the plan, writes the audit log and executes one id at a time,
//! re-checking each id with fresh data right before its call and verifying the
//! result right after.

use std::collections::HashSet;
use std::io::Write;
use std::path::{Path, PathBuf};

use anyhow::{anyhow, bail, Context, Result};
use instapi360_cloud::delete_guard::{self, CloudItem, Decision, Evidence, Manifest};
use instapi360_cloud::{
    redact_urls, Client, FilePart, Media, MediaId, MediaPage, PageCursor, Session,
};
use serde_json::json;

/// The cloud calls the commands need. [`Client`] implements it; tests use a fake.
pub trait CloudOps {
    async fn list_page(&self, s: &Session, c: PageCursor) -> instapi360_cloud::Result<MediaPage>;
    async fn parts(&self, s: &Session, id: &MediaId) -> instapi360_cloud::Result<Vec<FilePart>>;
    async fn recycle(&self, s: &Session, id: &MediaId) -> instapi360_cloud::Result<()>;
    async fn recover(&self, s: &Session, id: &MediaId) -> instapi360_cloud::Result<()>;
    async fn recycle_page(&self, s: &Session, c: PageCursor)
        -> instapi360_cloud::Result<MediaPage>;
}

impl CloudOps for Client {
    async fn list_page(&self, s: &Session, c: PageCursor) -> instapi360_cloud::Result<MediaPage> {
        self.list_media(s, c).await
    }
    async fn parts(&self, s: &Session, id: &MediaId) -> instapi360_cloud::Result<Vec<FilePart>> {
        self.resolve_download(s, id).await
    }
    async fn recycle(&self, s: &Session, id: &MediaId) -> instapi360_cloud::Result<()> {
        self.recycle_media(s, id).await
    }
    async fn recover(&self, s: &Session, id: &MediaId) -> instapi360_cloud::Result<()> {
        self.recover_media(s, id).await
    }
    async fn recycle_page(
        &self,
        s: &Session,
        c: PageCursor,
    ) -> instapi360_cloud::Result<MediaPage> {
        self.list_recycle_bin(s, c).await
    }
}

/// Options of one `delete` run.
pub struct DeleteArgs {
    pub ids: Vec<String>,
    pub max: usize,
    pub manifest: Option<Manifest>,
    /// Where the manifest came from (path and SHA-256), for the audit log.
    pub manifest_source: Option<String>,
    pub yes_delete: bool,
    /// `--override-id` values (checked against the ids by
    /// [`delete_guard::validate_override`]).
    pub override_ids: Vec<String>,
    /// `--override-reason`: the owner's words, date and time.
    pub override_reason: Option<String>,
}

/// Where the command writes: the user's terminal and the append-only audit log.
pub struct Sinks<'a> {
    pub out: &'a mut dyn Write,
    pub audit: &'a mut dyn Write,
}

/// One run at a time per machine: a lock file created exclusively, removed
/// when the run ends. Two concurrent runs could otherwise each keep the copy
/// the other deletes.
pub struct RunLock(PathBuf);

impl RunLock {
    pub fn acquire(path: &Path) -> Result<RunLock> {
        if let Some(dir) = path.parent() {
            std::fs::create_dir_all(dir)?;
        }
        let mut f = match std::fs::OpenOptions::new().write(true).create_new(true).open(path) {
            Ok(f) => f,
            Err(e) if e.kind() == std::io::ErrorKind::AlreadyExists => bail!(
                "another delete/restore run holds {} (if no run is active, a crashed run left it: remove it by hand)",
                path.display()
            ),
            Err(e) => return Err(e).with_context(|| format!("creating lock {}", path.display())),
        };
        let _ = writeln!(f, "pid {}", std::process::id());
        Ok(RunLock(path.to_path_buf()))
    }
}

impl Drop for RunLock {
    fn drop(&mut self) {
        let _ = std::fs::remove_file(&self.0);
    }
}

/// Page size for listings, and a bound on pages so a misbehaving API cannot
/// loop forever.
const PAGE: u32 = 100;
const MAX_PAGES: u32 = 1000;

/// A whole listing, and whether it is known complete: either the API's
/// `total` was reported on every page and the items received reach it, or no
/// page reported a total and the listing is empty (an empty answer may
/// leave the total out). A non-empty listing without a
/// total, or pages that mix with and without one, are never complete: a
/// server that caps its page size would make a short page look like the end.
#[derive(Debug)]
struct Listing {
    items: Vec<Media>,
    complete: bool,
}

async fn list_all<F, Fut>(fetch: F) -> Result<Listing>
where
    F: Fn(PageCursor) -> Fut,
    Fut: std::future::Future<Output = instapi360_cloud::Result<MediaPage>>,
{
    let mut cursor = PageCursor::first(PAGE);
    let mut items = Vec::new();
    let mut total = None;
    let mut every_page_total = true;
    let mut no_page_total = true;
    for _ in 0..MAX_PAGES {
        let page = fetch(cursor.clone()).await?;
        every_page_total &= page.total.is_some();
        no_page_total &= page.total.is_none();
        let short = (page.items.len() as u32) < cursor.count;
        total = page.total.or(total);
        items.extend(page.items);
        match page.next {
            Some(n) => cursor = n,
            None => {
                let complete = (every_page_total && total.is_some_and(|t| items.len() as u64 >= t))
                    || (no_page_total && short && items.is_empty());
                return Ok(Listing { items, complete });
            }
        }
    }
    bail!("listing did not end after {MAX_PAGES} pages")
}

fn part_names(m: &Media) -> HashSet<&str> {
    m.parts.iter().map(|p| p.file_name.as_str()).collect()
}

/// The listing items that could be a target's duplicate: the targets and every
/// item sharing a target's name or one of its file names.
fn candidates<'a>(listing: &'a [Media], targets: &[MediaId]) -> Vec<&'a Media> {
    let tset: HashSet<&MediaId> = targets.iter().collect();
    let tgt: Vec<&Media> = listing.iter().filter(|m| tset.contains(&m.id)).collect();
    listing
        .iter()
        .filter(|m| {
            tset.contains(&m.id)
                || tgt
                    .iter()
                    .any(|t| t.name == m.name || !part_names(t).is_disjoint(&part_names(m)))
        })
        .collect()
}

/// Resolve the files (names, sizes, MD5s) of each listed item and cross-check
/// them against the listing's own file names.
async fn resolve<O: CloudOps>(ops: &O, s: &Session, items: &[&Media]) -> Result<Vec<CloudItem>> {
    let mut out = Vec::with_capacity(items.len());
    for m in items {
        let parts = ops
            .parts(s, &m.id)
            .await
            .with_context(|| format!("resolving files of {}", m.id))?;
        out.push(
            CloudItem::from_parts(m.id.clone(), m.name.clone(), &parts)
                .check_listed(m.parts.iter().map(|p| p.file_name.as_str())),
        );
    }
    Ok(out)
}

/// What the recycle bin listing showed. `complete` is false when the listing
/// cannot prove it is whole; then only presence (`ids.contains`) is evidence,
/// never absence.
struct Bin {
    ids: HashSet<MediaId>,
    complete: bool,
}

async fn bin_listing<O: CloudOps>(ops: &O, s: &Session) -> Result<Bin> {
    let bin = list_all(|c| ops.recycle_page(s, c))
        .await
        .context("listing the recycle bin")?;
    Ok(Bin {
        ids: bin.items.into_iter().map(|m| m.id).collect(),
        complete: bin.complete,
    })
}

/// The ids in the recycle bin, where absence must mean "not in the bin".
/// Fails closed: an incomplete bin listing could hide a kept copy.
async fn bin_ids<O: CloudOps>(ops: &O, s: &Session) -> Result<HashSet<MediaId>> {
    let bin = bin_listing(ops, s).await?;
    if !bin.complete {
        bail!("the recycle bin listing can't be shown complete (it reports no total and is not empty, or has fewer items than its total)");
    }
    Ok(bin.ids)
}

/// Gather fresh cloud data for `targets` and their possible duplicates. Items
/// that are in the recycle bin never count, even if a lagging listing still
/// shows them as live. When the bin listing is not complete, no other item is
/// gathered, so a cloud copy can't serve as evidence (it might be in the
/// bin); only NAS manifest evidence can then approve an id. Returns the items
/// and whether the bin listing was complete.
async fn gather<O: CloudOps>(
    ops: &O,
    s: &Session,
    targets: &[MediaId],
) -> Result<(Vec<CloudItem>, bool)> {
    let listing = list_all(|c| ops.list_page(s, c))
        .await
        .context("listing cloud media")?;
    let bin = bin_listing(ops, s).await?;
    let live: Vec<Media> = listing
        .items
        .into_iter()
        .filter(|m| !bin.ids.contains(&m.id))
        .collect();
    let picked: Vec<&Media> = if bin.complete {
        candidates(&live, targets)
    } else {
        let t: HashSet<&MediaId> = targets.iter().collect();
        live.iter().filter(|m| t.contains(&m.id)).collect()
    };
    Ok((resolve(ops, s, &picked).await?, bin.complete))
}

fn now_utc() -> String {
    time::OffsetDateTime::now_utc()
        .format(&time::format_description::well_known::Rfc3339)
        .unwrap_or_default()
}

fn audit(sink: &mut dyn Write, event: &str, d: Option<&Decision>, detail: &str) -> Result<()> {
    let line = json!({
        "time_utc": now_utc(),
        "event": event,
        "media_id": d.map(|d| d.id.0.clone()),
        "name": d.and_then(|d| d.name.clone()),
        "files": d.map(|d| &d.files),
        "evidence": d.and_then(|d| d.verdict.as_ref().ok().map(|e| e.to_string())),
        "detail": redact_urls(detail),
    });
    writeln!(sink, "{line}").context("writing the audit log")?;
    sink.flush().context("flushing the audit log")
}

/// Audit on a path that is already failing: report a log failure on stderr
/// rather than hide it behind the original error.
fn audit_or_warn(sink: &mut dyn Write, event: &str, d: Option<&Decision>, detail: &str) {
    if let Err(e) = audit(sink, event, d, detail) {
        eprintln!("warning: could not write `{event}` to the audit log: {e:#}");
    }
}

fn print_decision(out: &mut dyn Write, d: &Decision, dry: bool) -> Result<()> {
    let name = d.name.as_deref().unwrap_or("?");
    match &d.verdict {
        Ok(e) => {
            let verb = if dry { "WOULD RECYCLE" } else { "RECYCLE" };
            writeln!(out, "{verb}  {}  {name}", d.id)?;
            for f in &d.files {
                writeln!(
                    out,
                    "    {}  {} bytes  md5 {}",
                    f.file_name,
                    f.size,
                    f.md5.as_deref().unwrap_or("-")
                )?;
            }
            writeln!(out, "    evidence: {e}")?;
        }
        Err(r) => writeln!(out, "REFUSED  {}  {name}: {r}", d.id)?,
    }
    Ok(())
}

fn ids_text(v: &[MediaId]) -> String {
    if v.is_empty() {
        "none".into()
    } else {
        v.iter()
            .map(|i| i.0.as_str())
            .collect::<Vec<_>>()
            .join(", ")
    }
}

/// Run `delete`. Returns the ids moved to the recycle bin (empty on a dry run).
pub async fn run_delete<O: CloudOps>(
    ops: &O,
    s: &Session,
    args: &DeleteArgs,
    sinks: Sinks<'_>,
) -> Result<Vec<MediaId>> {
    let Sinks { out, audit: log } = sinks;
    let targets = delete_guard::validate_ids(&args.ids, args.max).map_err(|e| anyhow!("{e}"))?;
    let ov = delete_guard::validate_override(
        &args.override_ids,
        args.override_reason.as_deref(),
        &targets,
    )
    .map_err(|e| anyhow!("{e}"))?;
    let dry = !args.yes_delete;
    audit(
        log,
        "run_start",
        None,
        &json!({
            "ids": ids_text(&targets),
            "yes_delete": args.yes_delete,
            "max": args.max,
            "manifest": args.manifest_source,
            "override_ids": ov.as_ref().map(|o| ids_text(&o.ids)),
            "override_reason": ov.as_ref().map(|o| o.reason.clone()),
        })
        .to_string(),
    )?;
    let (cloud, bin_complete) = gather(ops, s, &targets).await.inspect_err(|e| {
        audit_or_warn(log, "gather_failed", None, &format!("{e:#}"));
    })?;
    if !bin_complete {
        let note = "the recycle bin listing can't be shown complete, so identical cloud copies don't count as evidence in this run; only a NAS manifest can approve an id";
        writeln!(out, "NOTE: {note}")?;
        audit(log, "bin_incomplete", None, note)?;
    }
    let mut plan = delete_guard::plan(&targets, &cloud, args.manifest.as_ref());
    plan.decisions = plan
        .decisions
        .into_iter()
        .map(|d| delete_guard::apply_override(d, ov.as_ref()))
        .collect();

    for d in &plan.decisions {
        print_decision(out, d, dry)?;
        audit(log, if dry { "dry_run" } else { "planned" }, Some(d), "")?;
        if let Ok(Evidence::OwnerOverride { refused, reason }) = &d.verdict {
            audit(
                log,
                "override",
                Some(d),
                &format!("{reason}; overrides: {refused}"),
            )?;
        }
    }
    if !plan.approved() {
        bail!("refused: nothing was deleted (every id needs evidence; see REFUSED above)");
    }
    if dry {
        writeln!(
            out,
            "DRY RUN: nothing was deleted. Add --yes-delete to move these {} item(s) to the recycle bin.",
            targets.len()
        )?;
        return Ok(Vec::new());
    }

    let mut done = Vec::new();
    for id in &targets {
        // Fresh data right before the call: the plan may be stale.
        let fresh = match gather(ops, s, std::slice::from_ref(id)).await {
            Ok((f, _)) => f,
            Err(e) => {
                audit_or_warn(log, "recheck_failed", None, &format!("{id}: {e:#}"));
                return Err(e.context(format!(
                    "re-checking {id}; stopped. Recycled so far: {}",
                    ids_text(&done)
                )));
            }
        };
        let d = delete_guard::apply_override(
            delete_guard::recheck(id, &fresh, &targets, args.manifest.as_ref()),
            ov.as_ref(),
        );
        if let Err(r) = &d.verdict {
            audit(log, "refused_on_recheck", Some(&d), &r.to_string())?;
            bail!(
                "{id} refused on re-check ({r}); stopped. Recycled so far: {}",
                ids_text(&done)
            );
        }
        if let Ok(Evidence::OwnerOverride { refused, reason }) = &d.verdict {
            audit(
                log,
                "override",
                Some(&d),
                &format!("on re-check: {reason}; overrides: {refused}"),
            )?;
        }
        audit(log, "intent", Some(&d), "to_recycle")?;
        if let Err(e) = ops.recycle(s, id).await {
            audit_or_warn(log, "failed", Some(&d), &e.to_string());
            bail!(
                "recycling {id} failed ({}); stopped. Recycled so far: {}",
                redact_urls(&e.to_string()),
                ids_text(&done)
            );
        }
        audit(log, "recycled", Some(&d), "")?;
        done.push(id.clone());
        if let Err(e) = verify(ops, s, &d, log).await {
            audit_or_warn(log, "verify_failed", Some(&d), &format!("{e:#}"));
            return Err(e);
        }
        audit(log, "verified", Some(&d), "")?;
        writeln!(
            out,
            "recycled {id}: restorable with `instapi360 restore {id}` until Insta360 purges the recycle bin (retention period unknown)"
        )?;
    }
    Ok(done)
}

/// After a recycle: the id is in the recycle bin; the kept copy (sibling
/// evidence) is live, outside the bin and has the same files, or else the
/// recycled id is restored at once; and the id is gone from a complete listing.
async fn verify<O: CloudOps>(
    ops: &O,
    s: &Session,
    d: &Decision,
    log: &mut dyn Write,
) -> Result<()> {
    // The kept copy first: if it is gone, undo this id before anything else.
    if let Ok(Evidence::CloudSibling { kept }) = &d.verdict {
        let why = match (
            bin_ids(ops, s).await,
            list_all(|c| ops.list_page(s, c)).await,
        ) {
            (Ok(bin), Ok(listing)) => kept_intact(ops, s, kept, d, &listing, &bin).await.err(),
            (Err(e), _) | (_, Err(e)) => Some(format!(
                "kept copy {kept} could not be checked ({})",
                redact_urls(&format!("{e:#}"))
            )),
        };
        if let Some(why) = why {
            audit_or_warn(log, "kept_copy_lost", Some(d), &why);
            return match recover_checked(ops, s, &d.id).await {
                Ok(note) => {
                    let detail = if note.is_empty() {
                        "automatic: kept copy not intact".to_string()
                    } else {
                        format!("automatic: kept copy not intact; {note}")
                    };
                    audit_or_warn(log, "restored", Some(d), &detail);
                    Err(anyhow!(
                        "{why}; {} was restored from the recycle bin; stopped",
                        d.id
                    ))
                }
                Err(e) => {
                    let e = redact_urls(&format!("{e:#}"));
                    audit_or_warn(log, "restore_failed", Some(d), &e);
                    Err(anyhow!(
                        "{why}; restoring {} FAILED ({e}): restore it with `instapi360 restore {}`",
                        d.id,
                        d.id
                    ))
                }
            };
        }
    }
    // Presence in the bin is proof even when the bin listing is incomplete.
    let bin = bin_listing(ops, s).await?;
    if !bin.ids.contains(&d.id) {
        bail!("{} is not in the recycle bin after the call; stopped", d.id);
    }
    let listing = list_all(|c| ops.list_page(s, c))
        .await
        .context("listing cloud media")?;
    if !listing.complete {
        bail!("{} is in the recycle bin, but the cloud listing came back incomplete, so its removal from the listing can't be confirmed; stopped", d.id);
    }
    if listing.items.iter().any(|m| m.id == d.id) {
        bail!("{} is still listed after the call; stopped", d.id);
    }
    Ok(())
}

/// Note added to a `restored` audit line when the bin listing could not be
/// shown complete, so "not in the bin" rests on the live listing alone.
const BIN_UNPROVEN: &str = "recycle bin listing incomplete: out-of-bin not proven";

/// Call `recover` and check the item is back: out of the bin and listed.
/// Returns a note for the audit detail ("" when the bin listing was complete).
async fn recover_checked<O: CloudOps>(ops: &O, s: &Session, id: &MediaId) -> Result<&'static str> {
    ops.recover(s, id).await?;
    let bin = bin_listing(ops, s).await?;
    let listing = list_all(|c| ops.list_page(s, c))
        .await
        .context("listing cloud media")?;
    if bin.ids.contains(id) || !listing.items.iter().any(|m| &m.id == id) {
        bail!("{id} is not back in the cloud listing (or still in the recycle bin) after the call");
    }
    Ok(if bin.complete { "" } else { BIN_UNPROVEN })
}

async fn kept_intact<O: CloudOps>(
    ops: &O,
    s: &Session,
    kept: &MediaId,
    d: &Decision,
    listing: &Listing,
    bin: &HashSet<MediaId>,
) -> std::result::Result<(), String> {
    if bin.contains(kept) {
        return Err(format!("kept copy {kept} is in the recycle bin"));
    }
    if !listing.items.iter().any(|m| &m.id == kept) {
        return Err(format!("kept copy {kept} is not in the cloud listing"));
    }
    let parts = ops.parts(s, kept).await.map_err(|e| {
        format!(
            "kept copy {kept} no longer resolves ({})",
            redact_urls(&e.to_string())
        )
    })?;
    let k = CloudItem::from_parts(kept.clone(), "", &parts);
    let mut a = k.files.clone();
    let mut b = d.files.clone();
    a.sort();
    b.sort();
    if a != b {
        return Err(format!("kept copy {kept} no longer matches"));
    }
    Ok(())
}

/// Run `restore`: move explicit ids back out of the recycle bin, then check
/// each is live and out of the bin.
pub async fn run_restore<O: CloudOps>(
    ops: &O,
    s: &Session,
    ids: &[String],
    sinks: Sinks<'_>,
) -> Result<()> {
    let Sinks { out, audit: log } = sinks;
    let ids =
        delete_guard::validate_ids(ids, delete_guard::MAX_PER_RUN).map_err(|e| anyhow!("{e}"))?;
    for id in &ids {
        let d = Decision {
            id: id.clone(),
            name: None,
            files: vec![],
            verdict: Err(delete_guard::Refusal::NoEvidence),
        };
        audit(log, "restore_intent", Some(&d), "recover")?;
        let note = match recover_checked(ops, s, id).await {
            Ok(note) => note,
            Err(e) => {
                let e = redact_urls(&format!("{e:#}"));
                audit_or_warn(log, "restore_failed", Some(&d), &e);
                bail!("restoring {id} failed: {e}");
            }
        };
        audit(log, "restored", Some(&d), note)?;
        if note.is_empty() {
            writeln!(out, "restored {id}")?;
        } else {
            writeln!(out, "restored {id} (note: {note})")?;
        }
    }
    Ok(())
}

/// Print the recycle bin.
pub async fn run_recycle_bin<O: CloudOps>(ops: &O, s: &Session, out: &mut dyn Write) -> Result<()> {
    let bin = list_all(|c| ops.recycle_page(s, c))
        .await
        .context("listing the recycle bin")?;
    for m in &bin.items {
        writeln!(out, "{}\t{}\t{}", m.id, m.size_original, m.name)?;
    }
    writeln!(out, "{} item(s) in the recycle bin", bin.items.len())?;
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use instapi360_cloud::{Error, MediaKind};
    use std::cell::RefCell;
    use std::collections::HashMap;

    const A: &str = "0123456789abcdef0123456789abcdef";
    const B: &str = "fedcba9876543210fedcba9876543210";

    /// An in-memory cloud.
    #[derive(Default)]
    struct Fake {
        live: RefCell<Vec<Media>>,
        bin: RefCell<Vec<Media>>,
        files: RefCell<HashMap<String, Vec<FilePart>>>,
        calls: RefCell<Vec<String>>,
        fail_recycle: bool,
        recycle_does_nothing: bool,
        /// Change the kept copy's files during the run (after first gather).
        mutate_after_parts_calls: Option<(usize, String)>,
        /// The live listing still shows items that are in the bin.
        lagging_listing: bool,
        /// The listing reports a larger total than it returns.
        short_listing: bool,
        /// A concurrent actor recycles this id when the first recycle happens.
        concurrent_recycle: Option<String>,
        recover_does_nothing: bool,
        fail_recover: bool,
        /// The bin listing reports a larger total than it returns.
        short_bin: bool,
        /// The bin listing reports no total at all.
        bin_no_total: bool,
        /// The bin listing never shows this id (a lagging bin).
        bin_hides: Option<String>,
        /// `list_page` fails from this call number on (1-based).
        fail_list_from: Option<usize>,
    }

    fn part(n: &str, size: u64, md5: Option<&str>) -> FilePart {
        FilePart {
            file_name: n.into(),
            size,
            url: format!("https://cdn/{n}?sig=S"),
            md5: md5.map(Into::into),
        }
    }

    impl Fake {
        fn add(&self, id: &str, name: &str, parts: Vec<FilePart>) {
            self.live.borrow_mut().push(Media {
                id: MediaId(id.into()),
                name: name.into(),
                kind: MediaKind::Insv360,
                size_original: parts.iter().map(|p| p.size).sum(),
                time_unix: None,
                camera: None,
                parts: parts
                    .iter()
                    .map(|p| FilePart {
                        url: String::new(),
                        md5: None,
                        size: 0,
                        ..p.clone()
                    })
                    .collect(),
            });
            self.files.borrow_mut().insert(id.into(), parts);
        }
        fn dupes() -> Fake {
            let f = Fake::default();
            let p = vec![
                part("VID_1_00_014.insv", 100, Some(A)),
                part("LRV_1_01_014.lrv", 10, Some(B)),
            ];
            f.add("keep", "VID_1_00_014.insv", p.clone());
            f.add("dupe", "VID_1_00_014.insv", p);
            f.add(
                "other",
                "VID_2_00_001.insv",
                vec![part("VID_2_00_001.insv", 5, Some(A))],
            );
            f
        }
        fn move_to_bin(&self, id: &MediaId) {
            let mut live = self.live.borrow_mut();
            if let Some(i) = live.iter().position(|m| &m.id == id) {
                self.bin.borrow_mut().push(live.remove(i));
            }
        }
        fn recycles(&self) -> Vec<String> {
            self.calls
                .borrow()
                .iter()
                .filter(|c| c.starts_with("recycle "))
                .cloned()
                .collect()
        }
    }

    fn page(items: Vec<Media>) -> MediaPage {
        let total = Some(items.len() as u64);
        MediaPage {
            items,
            total,
            next: None,
        }
    }

    impl CloudOps for Fake {
        async fn list_page(
            &self,
            _: &Session,
            _: PageCursor,
        ) -> instapi360_cloud::Result<MediaPage> {
            let n = {
                let mut c = self.calls.borrow_mut();
                c.push("list".into());
                c.iter().filter(|c| *c == "list").count()
            };
            if self.fail_list_from.is_some_and(|k| n >= k) {
                return Err(Error::Api {
                    code: 503,
                    message: "busy".into(),
                });
            }
            let mut items = self.live.borrow().clone();
            if self.lagging_listing {
                items.extend(self.bin.borrow().iter().cloned());
            }
            let mut p = page(items);
            if self.short_listing {
                p.total = p.total.map(|t| t + 1);
            }
            Ok(p)
        }
        async fn parts(
            &self,
            _: &Session,
            id: &MediaId,
        ) -> instapi360_cloud::Result<Vec<FilePart>> {
            let n = {
                let mut c = self.calls.borrow_mut();
                c.push(format!("parts {id}"));
                c.iter().filter(|c| c.starts_with("parts ")).count()
            };
            if let Some((after, who)) = &self.mutate_after_parts_calls {
                if n > *after {
                    if let Some(v) = self.files.borrow_mut().get_mut(who) {
                        v[0].size += 1;
                    }
                }
            }
            if !self.live.borrow().iter().any(|m| &m.id == id) {
                return Err(Error::Api {
                    code: 404,
                    message: "gone".into(),
                });
            }
            Ok(self.files.borrow()[&id.0].clone())
        }
        async fn recycle(&self, _: &Session, id: &MediaId) -> instapi360_cloud::Result<()> {
            self.calls.borrow_mut().push(format!("recycle {id}"));
            if self.fail_recycle {
                return Err(Error::Api {
                    code: 500,
                    message: "boom".into(),
                });
            }
            if !self.recycle_does_nothing {
                self.move_to_bin(id);
                if let Some(other) = &self.concurrent_recycle {
                    self.move_to_bin(&MediaId(other.clone()));
                }
            }
            Ok(())
        }
        async fn recover(&self, _: &Session, id: &MediaId) -> instapi360_cloud::Result<()> {
            self.calls.borrow_mut().push(format!("recover {id}"));
            if self.fail_recover {
                return Err(Error::Api {
                    code: 500,
                    message: "nope https://cdn/x?Signature=SECRET".into(),
                });
            }
            if !self.recover_does_nothing {
                let mut bin = self.bin.borrow_mut();
                if let Some(i) = bin.iter().position(|m| &m.id == id) {
                    self.live.borrow_mut().push(bin.remove(i));
                }
            }
            Ok(())
        }
        async fn recycle_page(
            &self,
            _: &Session,
            _: PageCursor,
        ) -> instapi360_cloud::Result<MediaPage> {
            let items: Vec<Media> = self
                .bin
                .borrow()
                .iter()
                .filter(|m| Some(&m.id.0) != self.bin_hides.as_ref())
                .cloned()
                .collect();
            let mut p = page(items);
            if self.bin_no_total {
                p.total = None;
            }
            if self.short_bin {
                p.total = p.total.map(|t| t + 1);
            }
            Ok(p)
        }
    }

    fn args(ids: &[&str], yes: bool) -> DeleteArgs {
        DeleteArgs {
            ids: ids.iter().map(|s| s.to_string()).collect(),
            max: 5,
            manifest: None,
            manifest_source: None,
            yes_delete: yes,
            override_ids: vec![],
            override_reason: None,
        }
    }

    struct Run {
        res: Result<Vec<MediaId>>,
        out: String,
        audit: Vec<serde_json::Value>,
    }

    async fn run(f: &Fake, a: DeleteArgs) -> Run {
        let (mut out, mut log) = (Vec::new(), Vec::new());
        let res = run_delete(
            f,
            &Session::from_token("t"),
            &a,
            Sinks {
                out: &mut out,
                audit: &mut log,
            },
        )
        .await;
        Run {
            res,
            out: String::from_utf8(out).unwrap(),
            audit: String::from_utf8(log)
                .unwrap()
                .lines()
                .map(|l| serde_json::from_str(l).unwrap())
                .collect(),
        }
    }

    fn events(r: &Run) -> Vec<String> {
        r.audit
            .iter()
            .map(|v| v["event"].as_str().unwrap().to_string())
            .collect()
    }

    #[tokio::test]
    async fn dry_run_is_the_default_and_calls_nothing() {
        let f = Fake::dupes();
        let r = run(&f, args(&["dupe"], false)).await;
        assert!(r.res.as_ref().unwrap().is_empty());
        assert!(f.recycles().is_empty());
        assert!(r.out.contains("WOULD RECYCLE  dupe"));
        assert!(r.out.contains("identical copy keep stays"));
        assert!(r.out.contains("DRY RUN: nothing was deleted"));
        assert!(
            !r.out.contains("sig=S"),
            "signed URLs must never be printed"
        );
        assert_eq!(events(&r), vec!["run_start", "dry_run"]);
    }

    #[tokio::test]
    async fn real_run_recycles_verifies_and_audits() {
        let f = Fake::dupes();
        let r = run(&f, args(&["dupe"], true)).await;
        assert_eq!(*r.res.as_ref().unwrap(), vec![MediaId("dupe".into())]);
        assert_eq!(f.recycles(), vec!["recycle dupe"]);
        assert_eq!(
            events(&r),
            vec!["run_start", "planned", "intent", "recycled", "verified"]
        );
        assert_eq!(r.audit[2]["media_id"], "dupe");
        assert!(r.audit[2]["files"][0]["md5"].is_string());
        assert!(r.out.contains("instapi360 restore dupe"));
        assert!(f.live.borrow().iter().any(|m| m.id.0 == "keep"));
    }

    #[tokio::test]
    async fn refuses_without_evidence_and_calls_nothing() {
        let f = Fake::dupes();
        let r = run(&f, args(&["other"], true)).await;
        assert!(r
            .res
            .as_ref()
            .unwrap_err()
            .to_string()
            .contains("nothing was deleted"));
        assert!(f.recycles().is_empty());
        assert!(r.out.contains("REFUSED  other"));
    }

    #[tokio::test]
    async fn refuses_deleting_both_copies() {
        let f = Fake::dupes();
        let r = run(&f, args(&["dupe", "keep"], true)).await;
        assert!(r.res.is_err());
        assert!(f.recycles().is_empty());
        assert!(r.out.contains("one must stay"));
    }

    #[tokio::test]
    async fn one_bad_id_blocks_the_good_one() {
        let f = Fake::dupes();
        let r = run(&f, args(&["dupe", "unknown"], true)).await;
        assert!(r.res.is_err());
        assert!(f.recycles().is_empty());
    }

    #[tokio::test]
    async fn bad_ids_are_refused_before_any_call() {
        for ids in [
            vec!["all"],
            vec![],
            vec!["a", "b", "c", "d", "e", "f"],
            vec!["x/y"],
        ] {
            let f = Fake::dupes();
            let r = run(&f, args(&ids, true)).await;
            assert!(r.res.is_err(), "{ids:?}");
            assert!(f.calls.borrow().is_empty(), "{ids:?} made calls");
            assert!(r.audit.is_empty());
        }
        let f = Fake::dupes();
        let mut a = args(&["dupe"], true);
        a.max = 6;
        assert!(run(&f, a).await.res.is_err());
    }

    #[tokio::test]
    async fn api_failure_stops_and_is_audited() {
        let f = Fake {
            fail_recycle: true,
            ..Fake::dupes()
        };
        let r = run(&f, args(&["dupe"], true)).await;
        assert!(r
            .res
            .as_ref()
            .unwrap_err()
            .to_string()
            .contains("Recycled so far: none"));
        assert_eq!(events(&r), vec!["run_start", "planned", "intent", "failed"]);
    }

    #[tokio::test]
    async fn silent_no_op_is_caught_by_verification() {
        let f = Fake {
            recycle_does_nothing: true,
            ..Fake::dupes()
        };
        let r = run(&f, args(&["dupe"], true)).await;
        assert!(r
            .res
            .as_ref()
            .unwrap_err()
            .to_string()
            .contains("not in the recycle bin"));
        assert_eq!(events(&r).last().unwrap(), "verify_failed");
    }

    #[tokio::test]
    async fn kept_copy_changing_before_the_call_stops_the_run() {
        // The first gather resolves both items (2 parts calls); from then on
        // the kept copy reports a different size, so the re-check refuses.
        let f = Fake {
            mutate_after_parts_calls: Some((2, "keep".into())),
            ..Fake::dupes()
        };
        let r = run(&f, args(&["dupe"], true)).await;
        assert!(r
            .res
            .as_ref()
            .unwrap_err()
            .to_string()
            .contains("refused on re-check"));
        assert!(f.recycles().is_empty());
        assert_eq!(
            events(&r),
            vec!["run_start", "planned", "refused_on_recheck"]
        );
    }

    #[tokio::test]
    async fn manifest_evidence_allows_a_lonely_item() {
        let f = Fake::dupes();
        let mut a = args(&["other"], true);
        a.manifest = Some(
            Manifest::parse(&format!(
                r#"{{"version":1,"items":[{{"media_id":"other","files":[{{"file_name":"VID_2_00_001.insv","size":5,"md5":"{A}","nas_path":"/nas/VID_2_00_001.insv","verified":true}}]}}]}}"#
            ))
            .unwrap(),
        );
        let r = run(&f, a).await;
        assert_eq!(*r.res.as_ref().unwrap(), vec![MediaId("other".into())]);
        assert!(r.audit[1]["evidence"].as_str().unwrap().contains("NAS"));
    }

    #[tokio::test]
    async fn audit_failure_aborts_before_the_call() {
        struct Broken;
        impl Write for Broken {
            fn write(&mut self, _: &[u8]) -> std::io::Result<usize> {
                Err(std::io::Error::other("disk full"))
            }
            fn flush(&mut self) -> std::io::Result<()> {
                Ok(())
            }
        }
        let f = Fake::dupes();
        let mut out = Vec::new();
        let res = run_delete(
            &f,
            &Session::from_token("t"),
            &args(&["dupe"], true),
            Sinks {
                out: &mut out,
                audit: &mut Broken,
            },
        )
        .await;
        assert!(res.unwrap_err().to_string().contains("audit"));
        assert!(f.recycles().is_empty());
    }

    #[tokio::test]
    async fn restore_and_bin_listing() {
        let f = Fake::dupes();
        run(&f, args(&["dupe"], true)).await.res.unwrap();
        let mut bin_out = Vec::new();
        run_recycle_bin(&f, &Session::from_token("t"), &mut bin_out)
            .await
            .unwrap();
        let b = String::from_utf8(bin_out).unwrap();
        assert!(b.contains("dupe") && b.contains("1 item(s)"));
        let (mut out, mut log) = (Vec::new(), Vec::new());
        run_restore(
            &f,
            &Session::from_token("t"),
            &["dupe".into()],
            Sinks {
                out: &mut out,
                audit: &mut log,
            },
        )
        .await
        .unwrap();
        assert!(f.calls.borrow().contains(&"recover dupe".to_string()));
        assert!(String::from_utf8(log).unwrap().contains("restored"));
        let err = run_restore(
            &f,
            &Session::from_token("t"),
            &["all".into()],
            Sinks {
                out: &mut out,
                audit: &mut Vec::new(),
            },
        )
        .await;
        assert!(err.is_err());
        let mut out = Vec::new();
        run_recycle_bin(&f, &Session::from_token("t"), &mut out)
            .await
            .unwrap();
        let s = String::from_utf8(out).unwrap();
        assert!(s.contains("0 item(s)"));
        assert!(f.live.borrow().iter().any(|m| m.id.0 == "dupe"));
    }

    async fn restore(f: &Fake, ids: &[&str]) -> (Result<()>, String) {
        let (mut out, mut log) = (Vec::new(), Vec::new());
        let ids: Vec<String> = ids.iter().map(|s| s.to_string()).collect();
        let res = run_restore(
            f,
            &Session::from_token("t"),
            &ids,
            Sinks {
                out: &mut out,
                audit: &mut log,
            },
        )
        .await;
        (res, String::from_utf8(log).unwrap())
    }

    #[tokio::test]
    async fn restore_that_does_nothing_is_reported() {
        let f = Fake {
            recover_does_nothing: true,
            ..Fake::dupes()
        };
        run(&f, args(&["dupe"], true)).await.res.unwrap();
        let (res, log) = restore(&f, &["dupe"]).await;
        assert!(res.unwrap_err().to_string().contains("not back"));
        assert!(log.contains("restore_failed"));
        assert!(!log.contains("\"restored\""));
    }

    #[tokio::test]
    async fn restore_api_error_is_logged_without_urls() {
        let f = Fake {
            fail_recover: true,
            ..Fake::dupes()
        };
        let (res, log) = restore(&f, &["dupe"]).await;
        let e = res.unwrap_err().to_string();
        assert!(
            !e.contains("Signature") && !log.contains("Signature"),
            "{e} / {log}"
        );
        assert!(log.contains("restore_failed"));
    }

    #[tokio::test]
    async fn kept_copy_already_in_bin_is_never_evidence() {
        // Run 1 recycled `keep`; a lagging listing still shows it as live.
        let f = Fake {
            lagging_listing: true,
            ..Fake::dupes()
        };
        f.move_to_bin(&MediaId("keep".into()));
        let r = run(&f, args(&["dupe"], true)).await;
        assert!(r.res.is_err());
        assert!(f.recycles().is_empty());
        assert!(r.out.contains("REFUSED  dupe"), "{}", r.out);
    }

    #[tokio::test]
    async fn kept_copy_recycled_concurrently_is_restored_at_once() {
        let f = Fake {
            concurrent_recycle: Some("keep".into()),
            ..Fake::dupes()
        };
        let r = run(&f, args(&["dupe"], true)).await;
        let e = r.res.as_ref().unwrap_err().to_string();
        assert!(e.contains("was restored"), "{e}");
        assert!(f.calls.borrow().contains(&"recover dupe".to_string()));
        assert!(f.live.borrow().iter().any(|m| m.id.0 == "dupe"));
        let ev = events(&r);
        assert!(
            ev.contains(&"kept_copy_lost".to_string()) && ev.contains(&"restored".to_string()),
            "{ev:?}"
        );
    }

    #[tokio::test]
    async fn incomplete_bin_listing_disables_cloud_copy_evidence() {
        // The kept copy might be hidden in an incomplete bin, so it can't
        // count: the duplicate is refused and nothing is recycled.
        let f = Fake {
            short_bin: true,
            ..Fake::dupes()
        };
        let r = run(&f, args(&["dupe"], true)).await;
        assert!(r.res.is_err());
        assert!(f.recycles().is_empty());
        assert!(
            r.out
                .contains("NOTE: the recycle bin listing can't be shown complete"),
            "{}",
            r.out
        );
        assert!(r.out.contains("REFUSED  dupe"), "{}", r.out);
        assert!(r.out.contains("no identical copy stays"), "{}", r.out);
        assert!(events(&r).contains(&"bin_incomplete".to_string()));
    }

    #[tokio::test]
    async fn manifest_run_works_with_a_non_empty_bin_without_total() {
        let f = Fake {
            bin_no_total: true,
            ..Fake::dupes()
        };
        f.move_to_bin(&MediaId("keep".into()));
        let mut a = args(&["other"], true);
        a.manifest = Some(
            Manifest::parse(&format!(
                r#"{{"version":1,"items":[{{"media_id":"other","files":[{{"file_name":"VID_2_00_001.insv","size":5,"md5":"{A}","nas_path":"/nas/VID_2_00_001.insv","verified":true}}]}}]}}"#
            ))
            .unwrap(),
        );
        let r = run(&f, a).await;
        assert_eq!(
            *r.res.as_ref().unwrap(),
            vec![MediaId("other".into())],
            "{}",
            r.out
        );
        assert!(events(&r).contains(&"verified".to_string()));
        // "keep" stays in a bin without a total, so restoring "other" can't
        // prove it left the bin: the restore says so in the audit line.
        let (res, log) = restore(&f, &["other"]).await;
        res.unwrap();
        assert!(
            log.contains("\"restored\"") && log.contains(BIN_UNPROVEN),
            "{log}"
        );
    }

    #[tokio::test]
    async fn v2_manifest_recycles_an_item_without_cloud_md5() {
        let f = Fake::default();
        f.add(
            "old",
            "VID_3_00_001.insv",
            vec![
                part("VID_3_00_001.insv", 7, None),
                part("LRV_3_01_001.lrv", 3, None),
            ],
        );
        let sha = "ab".repeat(32);
        let file = |n: &str, sz: u64| {
            format!(
                r#"{{"file_name":"{n}","size":{sz},"sha256_downloaded":"{sha}","sha256_nas":"{sha}","nas_path":"/nas/{n}","verified":true}}"#
            )
        };
        let text = format!(
            r#"{{"version":2,"items":[{{"media_id":"old","source":"cloud_download","files":[{},{}]}}]}}"#,
            file("VID_3_00_001.insv", 7),
            file("LRV_3_01_001.lrv", 3)
        );
        // Without the manifest: refused, nothing called.
        let r = run(&f, args(&["old"], true)).await;
        assert!(r.res.is_err() && f.recycles().is_empty());
        let mut a = args(&["old"], true);
        a.manifest = Some(Manifest::parse(&text).unwrap());
        let r = run(&f, a).await;
        assert_eq!(
            *r.res.as_ref().unwrap(),
            vec![MediaId("old".into())],
            "{}",
            r.out
        );
        assert!(r.out.contains("SHA-256 + size"), "{}", r.out);
        assert!(events(&r).contains(&"verified".to_string()));
    }

    #[tokio::test]
    async fn owner_override_recycles_only_the_named_refused_id() {
        let f = Fake::default();
        f.add(
            "odd",
            "VID_9_00_001.insv",
            vec![part("VID_9_00_001.insv", 7, None)],
        );
        f.add(
            "other",
            "VID_8_00_001.insv",
            vec![part("VID_8_00_001.insv", 7, None)],
        );
        let reason = "Helio, 2026-12-19 8:47 PM ET: get rid of them";
        // Bad override arguments stop the run before any call.
        let mut a = args(&["odd"], true);
        a.override_ids = vec!["other".into()];
        a.override_reason = Some(reason.into());
        assert!(run(&f, a)
            .await
            .res
            .unwrap_err()
            .to_string()
            .contains("not one of this run"));
        // A named override plus an unnamed refused id: the whole run is refused.
        let mut a = args(&["odd", "other"], true);
        a.override_ids = vec!["odd".into()];
        a.override_reason = Some(reason.into());
        let r = run(&f, a).await;
        assert!(r.res.is_err() && f.recycles().is_empty(), "{}", r.out);
        assert!(r.out.contains("OWNER OVERRIDE"), "{}", r.out);
        // Dry run with an override: shown and audited, nothing called.
        let mut a = args(&["odd"], false);
        a.override_ids = vec!["odd".into()];
        a.override_reason = Some(reason.into());
        let r = run(&f, a).await;
        assert!(r.res.as_ref().unwrap().is_empty() && f.recycles().is_empty());
        assert!(
            r.out.contains("OWNER OVERRIDE") && r.out.contains("DRY RUN"),
            "{}",
            r.out
        );
        assert_eq!(events(&r), vec!["run_start", "dry_run", "override"]);
        // Only the named id: recycled, verified, and the override is audited.
        let mut a = args(&["odd"], true);
        a.override_ids = vec!["odd".into()];
        a.override_reason = Some(reason.into());
        let r = run(&f, a).await;
        assert_eq!(
            *r.res.as_ref().unwrap(),
            vec![MediaId("odd".into())],
            "{}",
            r.out
        );
        let ev = events(&r);
        assert!(
            ev.contains(&"override".to_string()) && ev.contains(&"verified".to_string()),
            "{ev:?}"
        );
        let ov = r.audit.iter().find(|e| e["event"] == "override").unwrap();
        assert!(ov.to_string().contains("get rid of them"), "{ov}");
        let start = r.audit.iter().find(|e| e["event"] == "run_start").unwrap();
        assert!(start.to_string().contains("override_reason"), "{start}");
    }

    #[tokio::test]
    async fn automatic_restore_that_does_nothing_is_reported() {
        let f = Fake {
            concurrent_recycle: Some("keep".into()),
            recover_does_nothing: true,
            ..Fake::dupes()
        };
        let r = run(&f, args(&["dupe"], true)).await;
        let e = r.res.as_ref().unwrap_err().to_string();
        assert!(e.contains("FAILED") && e.contains("not back"), "{e}");
        let ev = events(&r);
        assert!(
            ev.contains(&"restore_failed".to_string()) && !ev.contains(&"restored".to_string()),
            "{ev:?}"
        );
    }

    #[tokio::test]
    async fn kept_copy_is_checked_even_if_bin_lags() {
        // The recycled id never shows in the bin listing (lag), and the kept
        // copy vanished: the kept-copy check runs first and restores.
        let f = Fake {
            concurrent_recycle: Some("keep".into()),
            bin_hides: Some("dupe".into()),
            ..Fake::dupes()
        };
        let r = run(&f, args(&["dupe"], true)).await;
        let e = r.res.as_ref().unwrap_err().to_string();
        assert!(e.contains("was restored"), "{e}");
        assert!(!e.contains("not in the recycle bin"), "{e}");
        assert!(events(&r).contains(&"kept_copy_lost".to_string()));
    }

    #[tokio::test]
    async fn kept_check_errors_fail_toward_restoring() {
        // Calls 1 and 2 are the plan and re-check listings; the kept-copy
        // check's listing (3) and the restore's check fail.
        let f = Fake {
            fail_list_from: Some(3),
            ..Fake::dupes()
        };
        let r = run(&f, args(&["dupe"], true)).await;
        let e = r.res.as_ref().unwrap_err().to_string();
        assert!(
            e.contains("could not be checked") && e.contains("FAILED"),
            "{e}"
        );
        assert!(f.calls.borrow().contains(&"recover dupe".to_string()));
        let ev = events(&r);
        assert!(
            ev.contains(&"kept_copy_lost".to_string())
                && ev.contains(&"restore_failed".to_string()),
            "{ev:?}"
        );
    }

    #[tokio::test]
    async fn failed_automatic_restore_says_so() {
        let f = Fake {
            concurrent_recycle: Some("keep".into()),
            fail_recover: true,
            ..Fake::dupes()
        };
        let r = run(&f, args(&["dupe"], true)).await;
        let e = r.res.as_ref().unwrap_err().to_string();
        assert!(
            e.contains("FAILED") && e.contains("instapi360 restore dupe"),
            "{e}"
        );
        assert!(!e.contains("Signature"));
        assert!(events(&r).contains(&"restore_failed".to_string()));
    }

    #[tokio::test]
    async fn incomplete_listing_fails_verification() {
        let f = Fake {
            short_listing: true,
            ..Fake::dupes()
        };
        let r = run(&f, args(&["dupe"], true)).await;
        assert!(r
            .res
            .as_ref()
            .unwrap_err()
            .to_string()
            .contains("incomplete"));
        assert_eq!(events(&r).last().unwrap(), "verify_failed");
    }

    #[tokio::test]
    async fn dropped_file_in_resolve_refuses() {
        // The listing names two files, resolve returns one, and the sibling
        // holds only that one: not a duplicate.
        let f = Fake::default();
        let one = vec![part("VID_3_00_001.insv", 9, Some(A))];
        f.add("t", "VID_3_00_001.insv", one.clone());
        f.live.borrow_mut()[0]
            .parts
            .push(part("VID_3_10_001.insv", 0, None));
        f.add("k", "VID_3_00_001.insv", one);
        let r = run(&f, args(&["t"], true)).await;
        assert!(r.res.is_err());
        assert!(f.recycles().is_empty());
    }

    #[tokio::test]
    async fn run_start_records_the_options() {
        let f = Fake::dupes();
        let mut a = args(&["dupe"], false);
        a.manifest_source = Some("m.json sha256 abc".into());
        let r = run(&f, a).await;
        let d = r.audit[0]["detail"].as_str().unwrap();
        assert!(
            d.contains("\"yes_delete\":false")
                && d.contains("m.json sha256 abc")
                && d.contains("\"max\":5"),
            "{d}"
        );
    }

    /// Accepts `n` lines, then fails every write.
    struct FailAfter(usize, Vec<u8>);
    impl Write for FailAfter {
        fn write(&mut self, b: &[u8]) -> std::io::Result<usize> {
            if self.0 == 0 {
                return Err(std::io::Error::other("disk full"));
            }
            if b.contains(&b'\n') {
                self.0 -= 1;
            }
            self.1.extend_from_slice(b);
            Ok(b.len())
        }
        fn flush(&mut self) -> std::io::Result<()> {
            Ok(())
        }
    }

    #[tokio::test]
    async fn audit_failure_after_the_call_stops_the_run() {
        // run_start, planned and intent are written; `recycled` fails.
        let f = Fake::dupes();
        let mut out = Vec::new();
        let mut log = FailAfter(3, Vec::new());
        let res = run_delete(
            &f,
            &Session::from_token("t"),
            &args(&["dupe"], true),
            Sinks {
                out: &mut out,
                audit: &mut log,
            },
        )
        .await;
        assert!(res.unwrap_err().to_string().contains("audit"));
        assert_eq!(f.recycles(), vec!["recycle dupe"]);
        // And a warning path that cannot write still returns the real error.
        let f = Fake {
            fail_recycle: true,
            ..Fake::dupes()
        };
        let mut log = FailAfter(3, Vec::new());
        let res = run_delete(
            &f,
            &Session::from_token("t"),
            &args(&["dupe"], true),
            Sinks {
                out: &mut out,
                audit: &mut log,
            },
        )
        .await;
        assert!(res
            .unwrap_err()
            .to_string()
            .contains("recycling dupe failed"));
    }

    #[test]
    fn run_lock_is_exclusive_and_released() {
        let dir = std::env::temp_dir().join(format!("instapi360-lock-{}", std::process::id()));
        let p = dir.join("sub").join("delete.lock");
        let _ = std::fs::remove_dir_all(&dir);
        {
            let _a = RunLock::acquire(&p).unwrap();
            let e = RunLock::acquire(&p).err().unwrap().to_string();
            assert!(e.contains("another delete/restore run"), "{e}");
        }
        assert!(!p.exists());
        drop(RunLock::acquire(&p).unwrap());
        // A path that can't be created is a plain error, not "another run".
        let file = dir.join("plain-file");
        std::fs::write(&file, b"x").unwrap();
        let e = RunLock::acquire(&file.join("x").join("delete.lock"))
            .err()
            .unwrap()
            .to_string();
        assert!(!e.contains("another"), "{e}");
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[tokio::test]
    async fn candidates_match_by_file_name_too() {
        let f = Fake::default();
        let p = vec![part("VID_9_00_001.insv", 7, Some(A))];
        f.add("t", "Renamed in app", p.clone());
        f.add("k", "VID_9_00_001.insv", p);
        let r = run(&f, args(&["t"], false)).await;
        assert!(r.out.contains("identical copy k stays"), "{}", r.out);
    }

    fn media(id: &str) -> Media {
        Media {
            id: MediaId(id.into()),
            name: id.into(),
            kind: MediaKind::Other,
            size_original: 0,
            time_unix: None,
            camera: None,
            parts: vec![],
        }
    }

    #[tokio::test]
    async fn listing_completeness_rules() {
        let one = |items: Vec<Media>, total: Option<u64>| {
            let p = MediaPage {
                items,
                total,
                next: None,
            };
            move |_c: PageCursor| {
                let p = p.clone();
                async move { Ok(p) }
            }
        };
        // Empty bin without a total: short last page, complete.
        assert!(list_all(one(vec![], None)).await.unwrap().complete);
        // A short but non-empty page without a total is not proof of the end
        // (the server may cap its page size).
        assert!(
            !list_all(one(vec![media("a")], None))
                .await
                .unwrap()
                .complete
        );
        // Total reached / not reached.
        assert!(
            list_all(one(vec![media("a")], Some(1)))
                .await
                .unwrap()
                .complete
        );
        assert!(
            !list_all(one(vec![media("a")], Some(2)))
                .await
                .unwrap()
                .complete
        );
        // A full last page without a total is not proof of the end.
        let full: Vec<Media> = (0..PAGE).map(|i| media(&i.to_string())).collect();
        assert!(!list_all(one(full, None)).await.unwrap().complete);
        // Pages that mix with and without a total are never complete.
        let calls = std::cell::Cell::new(0);
        let mixed = list_all(|c: PageCursor| {
            calls.set(calls.get() + 1);
            let first = calls.get() == 1;
            async move {
                Ok(MediaPage {
                    items: if first {
                        (0..PAGE).map(|i| media(&i.to_string())).collect()
                    } else {
                        vec![]
                    },
                    total: if first { Some(1000) } else { None },
                    next: if first { Some(c.next()) } else { None },
                })
            }
        })
        .await
        .unwrap();
        assert!(!mixed.complete);
    }

    #[tokio::test]
    async fn empty_bin_without_total_lets_the_dry_run_through() {
        let f = Fake {
            bin_no_total: true,
            ..Fake::dupes()
        };
        let r = run(&f, args(&["dupe"], false)).await;
        assert!(r.res.is_ok(), "{:?}", r.res);
        assert!(r.out.contains("WOULD RECYCLE  dupe"));
    }

    #[tokio::test]
    async fn endless_listing_is_bounded() {
        let res = list_all(|c| async move {
            Ok(MediaPage {
                items: vec![],
                total: None,
                next: Some(c.next()),
            })
        })
        .await;
        assert!(res.unwrap_err().to_string().contains("did not end"));
    }
}
