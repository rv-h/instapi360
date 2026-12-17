# Guarded cloud delete (`instapi360 delete`)

**What I need from you:** nothing to use the dry run. Before the first real
run, decide whether the request shape (below, "Limitations") is confirmed by a
captured Studio delete first, or whether a first real run on one proven
duplicate is enough, since it only moves the item to the recycle bin.

## In one paragraph

`instapi360 delete` moves cloud items that are proven duplicates to the
Insta360 **recycle bin**. It never empties the bin, so every delete can be
undone with `instapi360 restore`. It is a dry run unless `--yes-delete` is
given, takes 1 to 5 explicit media ids (never `all` or a pattern), refuses the
whole run if any id lacks evidence that a copy survives, re-checks each id
right before its call, checks the result right after, and writes every step to
an append-only audit log.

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
| `--manifest PATH` | NAS import manifest (JSON, version 1) used as evidence. |
| `--max N` | Per-run cap, 1 to 5 (default 5). A value above 5 is refused. |
| `--audit-log PATH` | Audit log (JSON lines, appended). Default: `delete-audit.jsonl` in the config directory (`~/.config/instapi360/` on Linux, `~/Library/Application Support/com.instapi360.instapi360/` on macOS). |

Exit status is non-zero when anything is refused or fails; in that case the
output says which ids, if any, were already moved to the bin.

## The guarded flow

1. **Check the ids** (before any network call or token use). Refused: no ids,
   more than the cap, repeats, `all`/`any`/`every`/`*`, anything containing
   `*`, `?` or `%`, and anything that is not 1 to 128 characters of letters,
   digits, `-` and `_`.
2. **Gather fresh cloud data.** List every cloud item, pick the targets and
   every item that shares a target's name or one of its file names, and
   resolve the files of each (name, size, MD5; the signed download URLs are
   dropped and never printed or logged).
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
   3. call `POST /cloud/service/media/edit/one` with
      `{"mediaId": "<id>", "action": "to_recycle"}`;
   4. write `recycled` (or `failed` and stop);
   5. verify: the id is in the recycle bin, is no longer listed, and the kept
      copy still resolves with the same files; write `verified` (or
      `verify_failed` and stop).

## Evidence rules

An id may be moved to the bin only if one of these holds.

**Cloud sibling (duplicates).** Another cloud item, not in this run, has
exactly the same set of files: the same file names, sizes and MD5s, with every
MD5 present and valid (32 hex digits) on both sides, at least one file, and no
file listed twice. That item is the copy that stays. Because every id in the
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

A cloud sibling is checked first; the manifest is used only when no sibling
qualifies.

Refusal reasons printed per id: `not found in the cloud listing`; `the cloud
gave no files or a file without an MD5`; `same-name item(s) … differ in size or
MD5, so they are not duplicates`; `every identical copy (…) is also in this
run; one must stay`; `NAS manifest does not prove a copy: …`; `no identical
copy stays in the cloud and no NAS manifest entry`.

## Where the endpoint comes from

Read, not probed. No delete-like call was made to find it.

- Insta360 Studio's binary (read with `strings` on the installed app, Stubby,
  2026-12-17) pairs `/cloud/service/media/edit/one` (field `mediaId`) and
  `/cloud/service/media/edit/multi` (field `mediaIds`) with an `action` field
  whose values `to_recycle`, `recover` and `delete` sit beside them, near a
  `delete_media_list_callback` handler, `POST` and `Content-Length`.
- `/cloud/service/media/view/deleteList?pageNumber=&pageSize=&tag=recycle`
  lists the recycle bin (beside `ProcessRecycleBinMedia`, `reserveDays`,
  `recycle_time`).
- A public write-up of the same private API (vanpelt/sparky,
  `tools/reframe/CLOUD.md`) also lists `media/edit/{one,multi}` and
  `media/view/deleteList` among Studio's endpoints.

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
- **Recycle bin only.** Items stay in the bin for the server's retention
  period (`reserveDays`, value not known here) and are then purged by
  Insta360. Restore before that. The bin may still count against storage
  until it is purged.
- **No bulk, no filters.** At most 5 explicit ids per run; no `all`, name
  patterns, dates or sizes. Finding duplicates is the inventory's job.
- **Evidence is only as good as the cloud's MD5s.** Items whose files lack an
  MD5 cannot be deleted on sibling evidence. Same name but a different size or
  MD5 is never treated as a duplicate (likely re-exports or other recordings).
- **The NAS manifest is trusted as written.** This command checks that it is
  complete and matches the cloud; it does not re-hash NAS files.
- **Not atomic across ids.** Ids are done one at a time and the run stops at
  the first failure; the output and the audit log say which were done.
- **Verification relies on listings** that can lag; a lagging listing makes
  the run stop (safe), not continue.
- **Region and token.** Use the account's region (`--region us` for
  `service-va`). The session token is the one `import-token`/`login` stored.

## Audit log

One JSON object per line, appended and flushed before each next step:
`time_utc`, `event` (`dry_run`, `planned`, `refused_on_recheck`, `intent`,
`recycled`, `failed`, `verified`, `verify_failed`, `restore_intent`,
`restored`), `media_id`, `name`, `files` (name, size, MD5), `evidence`,
`detail`. No URLs or tokens are written.

## Code and tests

| Piece | File | Tests |
|---|---|---|
| Rules (pure, no I/O) | `crates/instapi360-cloud/src/delete_guard.rs` | 25 unit tests: ids, sibling and last-copy rules, manifest rules, re-check |
| Endpoints | `crates/instapi360-cloud/src/client.rs` (`recycle_media`, `recover_media`, `list_recycle_bin`, `EditAction`) | `tests/recycle_http.rs`: exact method, path, body and headers against a local fake server; error envelope, 401, non-JSON |
| Command flow | `crates/instapi360-cli/src/delete_cmd.rs` | 14 tests with an in-memory cloud: dry run calls nothing, real run audits and verifies, refusals call nothing, API failure, silent no-op, kept copy changing mid-run, manifest evidence, audit write failure, restore |

## Using it from the ingest drain

The drain never deletes. After the duplicate check names the ids (only items
whose files match a sibling on name, size and MD5), run the dry run, show its
output, and run `--yes-delete` only after the owner's go.
