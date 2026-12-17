//! The guarded `delete` and `restore` commands.
//!
//! `delete` moves cloud items to the Insta360 recycle bin, never further. It
//! is a dry run unless `--yes-delete` is given, takes at most five explicit ids,
//! and every id needs evidence that a copy survives (an identical item that
//! stays in the cloud, or a verified NAS manifest). The rules live in
//! [`instapi360_cloud::delete_guard`]; this module gathers the cloud data they
//! need, prints the plan, writes the audit log and executes one id at a time,
//! re-checking each id with fresh data right before its call and verifying the
//! result right after.

use std::collections::HashSet;
use std::io::Write;

use anyhow::{anyhow, bail, Context, Result};
use instapi360_cloud::delete_guard::{self, CloudItem, Decision, Evidence, Manifest};
use instapi360_cloud::{Client, FilePart, Media, MediaId, MediaPage, PageCursor, Session};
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
    pub yes_delete: bool,
}

/// Where the command writes: the user's terminal and the append-only audit log.
pub struct Sinks<'a> {
    pub out: &'a mut dyn Write,
    pub audit: &'a mut dyn Write,
}

/// Page size for listings, and a bound on pages so a misbehaving API cannot
/// loop forever.
const PAGE: u32 = 100;
const MAX_PAGES: u32 = 1000;

async fn list_all<F, Fut>(fetch: F) -> Result<Vec<Media>>
where
    F: Fn(PageCursor) -> Fut,
    Fut: std::future::Future<Output = instapi360_cloud::Result<MediaPage>>,
{
    let mut cursor = PageCursor::first(PAGE);
    let mut all = Vec::new();
    for _ in 0..MAX_PAGES {
        let page = fetch(cursor.clone()).await?;
        all.extend(page.items);
        match page.next {
            Some(n) => cursor = n,
            None => return Ok(all),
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

/// Resolve the files (names, sizes, MD5s) of each listed item.
async fn resolve<O: CloudOps>(ops: &O, s: &Session, items: &[&Media]) -> Result<Vec<CloudItem>> {
    let mut out = Vec::with_capacity(items.len());
    for m in items {
        let parts = ops
            .parts(s, &m.id)
            .await
            .with_context(|| format!("resolving files of {}", m.id))?;
        out.push(CloudItem::from_parts(m.id.clone(), m.name.clone(), &parts));
    }
    Ok(out)
}

/// Gather fresh cloud data for `targets` and their possible duplicates.
async fn gather<O: CloudOps>(ops: &O, s: &Session, targets: &[MediaId]) -> Result<Vec<CloudItem>> {
    let listing = list_all(|c| ops.list_page(s, c))
        .await
        .context("listing cloud media")?;
    resolve(ops, s, &candidates(&listing, targets)).await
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
        "detail": detail,
    });
    writeln!(sink, "{line}").context("writing the audit log")?;
    sink.flush().context("flushing the audit log")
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

/// Run `delete`. Returns the ids moved to the recycle bin (empty on a dry run).
pub async fn run_delete<O: CloudOps>(
    ops: &O,
    s: &Session,
    args: &DeleteArgs,
    sinks: Sinks<'_>,
) -> Result<Vec<MediaId>> {
    let Sinks { out, audit: log } = sinks;
    let targets = delete_guard::validate_ids(&args.ids, args.max).map_err(|e| anyhow!("{e}"))?;
    let cloud = gather(ops, s, &targets).await?;
    let plan = delete_guard::plan(&targets, &cloud, args.manifest.as_ref());
    let dry = !args.yes_delete;

    for d in &plan.decisions {
        print_decision(out, d, dry)?;
        audit(log, if dry { "dry_run" } else { "planned" }, Some(d), "")?;
    }
    if !plan.approved() {
        bail!("refused: nothing was deleted (every id needs evidence; see REFUSED above)");
    }
    if dry {
        writeln!(out, "DRY RUN: nothing was deleted. Add --yes-delete to move these {} item(s) to the recycle bin.", targets.len())?;
        return Ok(Vec::new());
    }

    let mut done = Vec::new();
    for id in &targets {
        // Fresh data right before the call: the plan may be stale.
        let fresh = gather(ops, s, std::slice::from_ref(id)).await?;
        let d = delete_guard::recheck(id, &fresh, &targets, args.manifest.as_ref());
        if let Err(r) = &d.verdict {
            audit(log, "refused_on_recheck", Some(&d), &r.to_string())?;
            bail!(
                "{id} refused on re-check ({r}); stopped. Recycled so far: {}",
                ids_text(&done)
            );
        }
        audit(log, "intent", Some(&d), "to_recycle")?;
        if let Err(e) = ops.recycle(s, id).await {
            audit(log, "failed", Some(&d), &e.to_string())?;
            bail!(
                "recycling {id} failed ({e}); stopped. Recycled so far: {}",
                ids_text(&done)
            );
        }
        audit(log, "recycled", Some(&d), "")?;
        done.push(id.clone());
        verify(ops, s, &d).await.inspect_err(|e| {
            let _ = audit(log, "verify_failed", Some(&d), &e.to_string());
        })?;
        audit(log, "verified", Some(&d), "")?;
        writeln!(
            out,
            "recycled {id} (restorable with `instapi360 restore {id}`)"
        )?;
    }
    Ok(done)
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

/// After a recycle: the id is in the recycle bin and no longer listed, and the
/// kept copy (sibling evidence) still resolves with the same files.
async fn verify<O: CloudOps>(ops: &O, s: &Session, d: &Decision) -> Result<()> {
    let bin = list_all(|c| ops.recycle_page(s, c))
        .await
        .context("listing the recycle bin")?;
    if !bin.iter().any(|m| m.id == d.id) {
        bail!("{} is not in the recycle bin after the call; stopped", d.id);
    }
    let listing = list_all(|c| ops.list_page(s, c))
        .await
        .context("listing cloud media")?;
    if listing.iter().any(|m| m.id == d.id) {
        bail!("{} is still listed after the call; stopped", d.id);
    }
    if let Ok(Evidence::CloudSibling { kept }) = &d.verdict {
        let parts = ops
            .parts(s, kept)
            .await
            .with_context(|| format!("kept copy {kept} no longer resolves; stopped"))?;
        let k = CloudItem::from_parts(kept.clone(), "", &parts);
        let mut a = k.files.clone();
        let mut b = d.files.clone();
        a.sort();
        b.sort();
        if a != b {
            bail!("kept copy {kept} no longer matches; stopped");
        }
    }
    Ok(())
}

/// Run `restore`: move explicit ids back out of the recycle bin.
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
        ops.recover(s, id)
            .await
            .with_context(|| format!("restoring {id}"))?;
        audit(log, "restored", Some(&d), "")?;
        writeln!(out, "restored {id}")?;
    }
    Ok(())
}

/// Print the recycle bin.
pub async fn run_recycle_bin<O: CloudOps>(ops: &O, s: &Session, out: &mut dyn Write) -> Result<()> {
    let bin = list_all(|c| ops.recycle_page(s, c))
        .await
        .context("listing the recycle bin")?;
    for m in &bin {
        writeln!(out, "{}\t{}\t{}", m.id, m.size_original, m.name)?;
    }
    writeln!(out, "{} item(s) in the recycle bin", bin.len())?;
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
        MediaPage {
            items,
            total: None,
            next: None,
        }
    }

    impl CloudOps for Fake {
        async fn list_page(
            &self,
            _: &Session,
            _: PageCursor,
        ) -> instapi360_cloud::Result<MediaPage> {
            self.calls.borrow_mut().push("list".into());
            Ok(page(self.live.borrow().clone()))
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
                let mut live = self.live.borrow_mut();
                let i = live.iter().position(|m| &m.id == id).unwrap();
                self.bin.borrow_mut().push(live.remove(i));
            }
            Ok(())
        }
        async fn recover(&self, _: &Session, id: &MediaId) -> instapi360_cloud::Result<()> {
            self.calls.borrow_mut().push(format!("recover {id}"));
            Ok(())
        }
        async fn recycle_page(
            &self,
            _: &Session,
            _: PageCursor,
        ) -> instapi360_cloud::Result<MediaPage> {
            Ok(page(self.bin.borrow().clone()))
        }
    }

    fn args(ids: &[&str], yes: bool) -> DeleteArgs {
        DeleteArgs {
            ids: ids.iter().map(|s| s.to_string()).collect(),
            max: 5,
            manifest: None,
            yes_delete: yes,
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
        assert_eq!(events(&r), vec!["dry_run"]);
    }

    #[tokio::test]
    async fn real_run_recycles_verifies_and_audits() {
        let f = Fake::dupes();
        let r = run(&f, args(&["dupe"], true)).await;
        assert_eq!(*r.res.as_ref().unwrap(), vec![MediaId("dupe".into())]);
        assert_eq!(f.recycles(), vec!["recycle dupe"]);
        assert_eq!(
            events(&r),
            vec!["planned", "intent", "recycled", "verified"]
        );
        assert_eq!(r.audit[1]["media_id"], "dupe");
        assert!(r.audit[1]["files"][0]["md5"].is_string());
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
        assert_eq!(events(&r), vec!["planned", "intent", "failed"]);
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
        assert_eq!(events(&r), vec!["planned", "refused_on_recheck"]);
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
        assert!(r.audit[0]["evidence"].as_str().unwrap().contains("NAS"));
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
        assert!(s.contains("dupe") && s.contains("1 item(s)"));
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
