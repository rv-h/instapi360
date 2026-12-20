# Guarded cloud delete (`instapi360 delete`)

**What I need from you:** nothing to use the dry run. Before the first real
run, decide whether the request shape (below, "Limitations") is confirmed by a
captured Studio delete first, or whether a first real run on one proven
duplicate is enough, since it only moves the item to the recycle bin.

## In one paragraph

`instapi360 delete` moves cloud items that are proven duplicates to the
Insta360 **recycle bin**. It never empties the bin, so a delete can be undone
with `instapi360 restore` until Insta360 purges the bin (retention period
unknown). It is a dry run unless `--yes-delete` is
given, takes 1 to 5 explicit media ids (never `all` or a pattern), refuses the
whole run if any id lacks evidence that a copy survives, re-checks each id
right before its call, checks the result right after (and restores the item at
once if the kept copy is no longer intact), allows one run at a time per
machine, and writes every step to an append-only audit log.

## Commands

```sh
# Dry run (the default): prints what would happen, changes nothing.
instapi360 --region us delete <mediaId> [<mediaId> ...]

# Real run: moves the items to the recycle bin.
instapi360 --region us delete <mediaId> ... --yes-delete

# With NAS evidence instead of a cloud duplicate.
instapi360 --region us delete <mediaId> --manifest nas-manifest.json --yes-delete

# Undo, and look at the bin.
instapi360 --region us restore <mediaId> ...
instapi360 --region us recycle-bin
```

| Option | Meaning |
|---|---|
| `--yes-delete` | Do it. Without it the command is a dry run. |
| `--manifest PATH` | NAS import manifest (JSON, version 1 with MD5s or version 2 with SHA-256s) used as evidence. |
| `--max N` | Per-run cap, 1 to 5 (default 5). A value above 5 is refused. |
| `--override-id ID` + `--override-reason TEXT` | Owner override: recycle a named id of this run although the rules refuse it (never one that is not found). At most 2 per run; the reason must quote the owner's go with date and time (20+ characters). The refusal and the reason go to the audit log (`override` event); every other id stays under the normal rules, and the run still verifies the bin. Added 2026-12-19 for two items Helio ordered gone ("get rid of them", 8:47 PM ET). |
| `--audit-log PATH` | Audit log (JSON lines, appended). Default: `delete-audit.jsonl` in the config directory (`~/.config/instapi360/` on Linux, `~/Library/Application Support/com.instapi360.instapi360/` on macOS). |

Exit status is non-zero when anything is refused or fails; in that case the
output says which ids, if any, were already moved to the bin.

## The guarded flow

1. **Check the ids** (before any network call or token use). Refused: no ids,
   more than the cap, repeats, `all`/`any`/`every`/`*`, anything containing
   `*`, `?` or `%`, and anything that is not 1 to 128 characters of letters,
   digits, `-` and `_`.
2. **Gather fresh cloud data.** Take the run lock (`delete.lock` in the
   config directory; a second run on the same machine is refused). List every
   cloud item and the recycle bin; anything in the bin is never live, even if
   a lagging listing still shows it. A listing counts as complete when every
   page reports a total and the items reach it, or when no page reports a
   total and the listing is empty (a non-empty page without a total could be
   cut short by a server page cap). A bin response with no media list, or an
   entry without an id, is an error, never an empty bin. If the bin listing
   is incomplete, cloud-copy evidence is switched off for the run (a kept copy
   could be hiding in the bin): only NAS-manifest evidence can pass, and the
   run prints a note and audits `bin_incomplete`. Pick the targets and every item that
   shares a target's name or one of its file names, and resolve the files of
   each (name, size, file MD5). The resolved file names must equal the
   listing's file names for that item, otherwise the item can neither be
   deleted nor be the kept copy (a file dropped from one answer would
   otherwise go unnoticed); a listing that gives no file names refuses too. Signed download URLs are dropped; URLs are also
   redacted from every error message and audit line.
3. **Decide every id** (`delete_guard::plan`). An id is approved only with
   evidence (next section). One refusal refuses the whole run, so nothing is
   deleted.
4. **Dry run stops here** and prints `WOULD RECYCLE` or `REFUSED` per id with
   its files and evidence. The audit log gets a `dry_run` line per id.
5. **Real run, one id at a time:**
   1. gather fresh data again and re-decide the id (`delete_guard::recheck`);
      every id of the run, done or pending, is excluded from counting as the
      kept copy;
   2. write an `intent` line to the audit log (if the log cannot be written,
      stop before the call);
   3. call `PUT /cloud/service/media/edit/one?mediaId=<id>&action=to_recycle`
      (request parameters, no JSON body); success needs a 2xx
      status and an explicit `code: 0` (a body like `{}` is a failure);
   4. write `recycled` (or `failed` and stop);
   5. verify, kept copy first: it must be live, not in the bin, and resolve
      with the same files, otherwise the id is restored at once and the
      restore itself is checked (`kept_copy_lost`, then `restored` or
      `restore_failed` with the manual command) and the run stops; then the
      id must be in the recycle bin and gone from a listing whose reported
      total was reached (an incomplete listing stops the run). Write `verified` (or
      `verify_failed` and stop).

## Evidence rules

An id may be moved to the bin only if one of these holds.

**Cloud sibling (duplicates).** Another cloud item, not in this run, has
exactly the same set of files: the same file names, sizes and MD5s, with every
MD5 present and valid (32 hex digits) on both sides, every size above 0, at
least one file, no file listed twice, and the files agreeing with the listing.
Only the file hash fields (`md5`, `fileMd5`) count; `coverMd5` is the
thumbnail's hash and is ignored. Items in the recycle bin never count. That item is the copy that stays. Because every id in the
run is excluded from being the kept copy, a run can never remove the last copy
of a set of files: with two identical items, deleting both in one run is
refused (`LastCopy`); with three, deleting two keeps the third. When several
copies could stay, the lexically smallest id is named, so the choice is stable.

**NAS manifest.** The manifest lists the id with every file's name, size, MD5
and NAS path, each `verified: true`, and that set equals the cloud's files
exactly (no missing, extra or repeated files). The manifest is written by the
NAS import after it hashed the NAS files; this command does not read the NAS.

```json
{"version": 1, "items": [
  {"media_id": "abc123", "files": [
    {"file_name": "VID_20261005_180836_00_014.insv", "size": 123456,
     "md5": "0123456789abcdef0123456789abcdef",
     "nas_path": "/volume1/07_Camera_Imports/.../VID_20261005_180836_00_014.insv",
     "verified": true}]}]}
```

The cloud reports file MD5s in base64 (`x1A9MwvA8WiWA3wxqybLgQ==`); the
guard decodes them to hex, so both forms compare equal.

**NAS manifest version 2 (SHA-256, owner-approved 2026-12-17).** For items the
cloud reports no MD5 for (most older X5 items). Only for files downloaded from
that cloud item: each file gives `sha256_downloaded` (the bytes the cloud
served) and `sha256_nas` (the NAS copy), which must be valid and equal; the
item says `"source": "cloud_download"`. Every cloud file must be listed once,
with the cloud's exact name and size, and nothing extra; every file the
cloud gives an MD5 for must carry that same MD5 in the manifest. The cloud
listing itself must still be sound (files agree with the listing, every
size above 0, no repeated names). Weaker than version
1: the cloud never confirms the hash, so the link to the cloud item is the
name and exact size of each file. A cloud sibling without MD5s still never
counts.

```json
{"version": 2, "items": [
  {"media_id": "abc123", "source": "cloud_download", "files": [
    {"file_name": "VID_20261005_180836_00_014.insv", "size": 123456,
     "sha256_downloaded": "…64 hex…", "sha256_nas": "…64 hex…",
     "nas_path": "/volume1/07_Camera_Imports/.../VID_20261005_180836_00_014.insv",
     "verified": true}]}]}
```

A cloud sibling is checked first; the manifest is used only when no sibling
qualifies.

Refusal reasons printed per id: `not found in the cloud listing`; `the cloud
gave no files, a file without an MD5 or size, or files that disagree with its
listing`; `same-name item(s) … differ in size or
MD5, so they are not duplicates`; `every identical copy (…) is also in this
run; one must stay`; `NAS manifest does not prove a copy: …`; `no identical
copy stays in the cloud and no NAS manifest entry`.

## Where the endpoint comes from

Path and fields read from Studio; the method found by probing with a media
id that does not exist (no real item was touched).

- 2026-12-18 probes with `mediaId=1` (not found): POST, GET and PATCH answer
  "Request method ... not supported"; PUT with a JSON body answers "Required
  String parameter 'mediaId' is not present"; PUT with a query string or a
  form body reaches the handler (code `1002001`, media does not exist). The
  server validates `action` (`to_recycle` and `recover` pass). `edit/multi`
  takes PUT with a JSON body `{"mediaIds": [...], "action": ...}` (unused here).
  The first real run with POST failed safely (400, nothing changed).

- Insta360 Studio's binary (read with `strings` on the installed app, Stubby,
  2026-12-17) pairs `/cloud/service/media/edit/one` (field `mediaId`) and
  `/cloud/service/media/edit/multi` (field `mediaIds`) with an `action` field
  whose values `to_recycle`, `recover` and `delete` sit beside them, near a
  `delete_media_list_callback` handler.
- The recycle bin is `/cloud/service/media/view/list?pageNumber=&pageSize=&tag=recycle`
  (Studio's `&tag=recycle`, beside `ProcessRecycleBinMedia`, `reserveDays`,
  `recycle_time`). Confirmed live on 2026-12-18: after the first real
  recycle the item showed there with `total_count: 1` and `detail` gave
  `deleteStatus: "recycle"`, while `media/view/deleteList` stayed empty (so
  the first run's verify failed safely; nothing needed restoring).
- A public write-up of the same private API (vanpelt/sparky,
  `tools/reframe/CLOUD.md`) also lists `media/edit/{one,multi}` and
  `media/view/deleteList` among Studio's endpoints; `deleteList` is not the
  bin view.

This client sends only `to_recycle` (delete) and `recover` (restore). The
permanent `delete` action is not representable in the code (`EditAction` has
no such variant), so nothing here can empty the bin.

## Limitations

- **Unofficial API.** There is no public Insta360 cloud API. The endpoint and
  fields come from reading Studio's binary and can change without notice.
- **Request shape is inferred.** The path, the field names and the action
  values are read from the binary; that the body is JSON with exactly
  `mediaId` and `action` is inferred (medium confidence). If the server wants
  another shape, the call fails or does nothing; both are caught (an error
  envelope stops the run; a silent no-op fails the "in the recycle bin"
  check). Confirm it by capturing one Studio "delete" of a throwaway item and
  restoring it, or accept a first real run on one proven duplicate.
- **Subsets are not duplicates.** An item whose files are a subset of a
  bigger item (e.g. a re-upload missing one file) has no identical sibling, so
  it is refused on cloud evidence; it can only go with a NAS manifest after
  the bigger copy is verified on the NAS.
- **Recycle bin only.** Items stay in the bin for the server's retention
  period (`reserveDays`, value not known here) and are then purged by
  Insta360. Restore before that. The bin may still count against storage
  until it is purged.
- **No bulk, no filters.** At most 5 explicit ids per run; no `all`, name
  patterns, dates or sizes. Finding duplicates is the inventory's job.
- **Evidence is only as good as the cloud's MD5s.** Items whose files lack an
  MD5 cannot be deleted on sibling evidence, only with a version 2 manifest,
  which ties the NAS copy to the cloud item by name and exact size alone. Same name but a different size or
  MD5 is never treated as a duplicate (likely re-exports or other recordings).
- **The NAS manifest is trusted as written.** This command checks that it is
  complete and matches the cloud; it does not re-hash NAS files.
- **Not atomic across ids.** Ids are done one at a time and the run stops at
  the first failure; the output and the audit log say which were done.
- **Verification relies on listings.** Items in the bin are excluded even when
  a lagging listing shows them. The server does not always report a bin
  total, so a non-empty bin is usually unprovable as complete: once anything
  is in the bin, only NAS-manifest evidence works until the bin is emptied in
  the Insta360 app. A restore then checks the item is back in the live
  listing but can't prove it left the bin; its `restored` audit line says so. A
  listing that lags the other way (still showing a just-recycled item) also
  stops the run, after the item is in the bin.
- **One run per machine.** The lock does not stop runs on two machines at
  once, or a delete made in the app at the same moment; verification then
  restores the item if its kept copy went missing.
- **A crashed run leaves its lock.** Remove `delete.lock` by hand after
  checking no run is active.
- **Region and token.** Use the account's region (`--region us` for
  `service-va`). The session token is the one `import-token`/`login` stored.

## Audit log

One JSON object per line, appended and flushed before each next step:
`time_utc`, `event` (`run_start` with the ids, `yes_delete`, `max` and the
manifest's path and SHA-256; `gather_failed`, `dry_run`, `planned`, `override`,
`bin_incomplete`, `recheck_failed`, `refused_on_recheck`, `intent`, `recycled`, `failed`,
`kept_copy_lost`, `verified`, `verify_failed`, `restore_intent`, `restored`,
`restore_failed`), `media_id`, `name`, `files` (name, size, MD5), `evidence`,
`detail`. URLs are redacted and tokens are never written. If a log write
fails before a call, the call is not made; if it fails on an error path, a
warning goes to stderr.

## Code and tests

| Piece | File | Tests |
|---|---|---|
| Rules (pure, no I/O) | `crates/instapi360-cloud/src/delete_guard.rs` | 30 unit tests: ids, sibling and last-copy rules, size 0 and listing mismatch, manifest rules (version 1 and 2), MD5 in hex or base64, re-check |
| Endpoints | `crates/instapi360-cloud/src/client.rs` (`recycle_media`, `recover_media`, `list_recycle_bin`, `EditAction`, `redact_urls`) | 5 unit tests (`coverMd5` ignored, no signed query in a file name, URL redaction, strict bin parsing); 11 tests in `tests/recycle_http.rs` (plus 16 read and download tests in `tests/api_http.rs`): exact method, path, body and headers against a local fake server; error envelope, 401, non-JSON, explicit success needed, URLs redacted |
| Command flow | `crates/instapi360-cli/src/delete_cmd.rs` | 32 tests with an in-memory cloud: dry run calls nothing, real run audits and verifies, refusals call nothing, API failure, silent no-op, kept copy changing mid-run, kept copy in the bin behind a lagging listing, kept copy recycled concurrently (restored at once), incomplete bin turns off cloud-copy evidence, manifest run with an unprovable bin, dropped file, manifest evidence (version 1 and 2), audit write failures, restore checked, run lock |

## Using it from the ingest drain

The drain never deletes. After the duplicate check names the ids (only items
whose files match a sibling on name, size and MD5), run the dry run, show its
output, and run `--yes-delete` only after the owner's go.
