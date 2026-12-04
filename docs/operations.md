# Operations

Things that are not product behaviour: publishing the docs site, publishing lexicons, and what
goes into a release.

## The docs site

`docs/` is served directly by GitHub Pages at `https://dottie.lamb.systems`. Everything in this
directory is public.

- `client-metadata.json` is the AT Protocol OAuth client metadata. Its `client_id` is
  `https://dottie.lamb.systems/client-metadata.json`, which is this file's own URL, so GitHub must
  serve it byte for byte. No redirects, no markup, no processing. Changing the URL invalidates
  every existing authorisation; changing the contents does not.
- `CNAME` pins the custom domain. Remove it and the site moves to `<org>.github.io`, which breaks
  the `client_id`.
- `.nojekyll` stops Jekyll from touching the files.
- `adr/` holds the decision records. They are published, and they contain identifiers and
  measurements, never tokens, session material or plaintext. Adding one publishes it from `main`.

Deployment is a plain branch-source build from `docs/` on `main`. There is no workflow, no deploy
token and nothing fork-triggerable.

`client-metadata.json` is the authorization server's input, not a local setting: editing the scope list
grants nothing until `https://dottie.lamb.systems/client-metadata.json` serves the new bytes, so a
release that requests a scope ships after the file that names it. The registry collection was added
that way and is requested without being required.

## Lexicons

Schemas live in `lexicons/`. Before publication, schema authority comes from DNS alone: a
`_lexicon.dottie.lamb.systems` TXT record naming the publishing DID. The site does not serve it.

The v2 schemas are `systems.lamb.dottie.vaultSnapshotV2`, `systems.lamb.dottie.vaultHeadV2` and
`systems.lamb.dottie.vaultRegistryV2`. If a published schema changes, existing records do not
follow it: bump the schema version in the record and keep the old schema resolvable.

The one current exception is the `vaultHeadV2` key change from `literal:self` to `any`. It changes no
record body, `$type` or CID; it permits the original `self` head and a fingerprint-keyed additional head
in the same collection. It ships without a schema version bump, and older clients are unsupported once an
account uses a non-`self` head. The `vaultSnapshotV2` description changes for the same reason.

The registry collection is requested at sign-in but not required: `client-metadata.json` and the
sign-in request ask for it, and only the v2 publication profile is required. A grant without it is a
valid session that does not use registry data for discovery and does not attempt to write one, so it
never reports a filtered response as absence. The session's own grant decides whether the registry is used; a signed
revision read may come first, but an ungranted session does not use registry data for discovery and does
not write a registry. The client therefore does not depend on provider filtering. Do not move the
collection into the required set: doing so fails sign-in wherever the authorization server declines the
scope.

## Interrupted newcomer pulls

A newcomer pull uses `<state>/dottie/publication-pending/` for its private workspace. It is not an
installed binding and does not select a vault. A plan-only pull leaves it for the confirmation; a
refused or interrupted pull may leave it for recovery. Inspect the journal and accepted floor before
removing it. Installation uses a no-replace directory rename, so an existing installed binding is
never overwritten.

## Packaging

`packaging/` holds the files a distribution needs: the desktop entry, the systemd user unit for
the background sync service, and the preset data. Nothing there is generated; edit it directly.

## Lint

`make lint` runs golangci-lint with the repository configuration. The `exhaustive` linter lists its
program elements as `switch` and `map`; a value outside that set makes the whole run fail before any
analysis, which is why the configuration is checked with the gate itself rather than assumed. Lint
also needs a golangci-lint built with the same Go minor as the toolchain in use: a binary built with
an older minor cannot decode the installed standard library's export data and reports only
`typecheck` failures, which are an environment mismatch and not repository findings.

## A local store written by an older build

The position store is refused, not upgraded. `dottie` reports `rebuild_required` for a store whose
schema version it no longer writes, and leaves the directory exactly as it found it, including
`journal.db` and every apply backup: a backup may hold the only copy of a file's preimage for an
interrupted apply, so a rebuild is a fresh state directory that you create by moving the old one
aside yourself. Nothing in the tool suggests deleting the state directory, and a refusal never
resolves, rewrites or clears a journal row. Resolve pending or indeterminate rows with the build
that wrote them first; if that build is gone, keep the directory as evidence.

A database that is not a Dottie store at all is refused as `schema`, not as `rebuild_required`, so a
wrong directory is never mistaken for an outdated one.

The local state store is the opposite case: it migrates. `internal/state/migrations/` is a numbered,
sequential, transactional history, and an older store is upgraded in place on open. Two migrations
make the code deletions visible to an existing install, and one adds the vault alias. `0016_drop_v1_tables.sql` drops the
transition-attempt, vault-checkpoint, publication-observation, epoch, retention and
authenticated-position tables. `0017_drop_unused_state_tables.sql` drops `applied_base`,
`outbound_intent` and `conflicts`, which no production path read once the position store took over
the base and the attempt ledger. What survives is `schema_version`, `targets`, `apply_journal` and
`vault_selections`; `targets` stays only because `apply_journal` references it.
`0018_vault_selection_alias.sql` adds `alias` and `account_did` to `vault_selections` and makes an
alias unique within the account that recorded it, so a row written before 0018 keeps its fingerprint,
device and timestamp and simply carries no alias. An alias is stored only with the account it belongs
to: the state directory is per user, not per account, and an alias without its account would resolve a
vault recorded while signed in as somebody else.

Neither migration rewrites `apply_journal`. Its rows and the preimage files they point at are left
exactly as an older build wrote them, even though no current code reads them: a preimage may be the
only copy of a file's content, so the mapping is kept as evidence rather than dropped with the code
that used it. Only a *newer* store is refused, with `ErrUnsupportedSchema`.

Upgrading is one-way. Once a build at schema 18 has opened the store, an older binary refuses it, so
rolling back to a previous release needs a `state.db` from before the upgrade or a fresh state
directory. Keep a copy of the state directory — including `payloads/` — before the first run of a new
build if you may want to go back.

That has one visible consequence. `dottie status` no longer reads this journal, so its per-target
`items` and `state` columns describe only what the running build knows: every configured target
reports `unknown` with no item count, whatever rows the state directory still holds. The rows are not
hidden from you — they are still in `state.db` and can be read with any SQLite client — they are just
no longer reported by the tool. The journal that *is* still resolved on every apply lives in the
position store, and that is the one `pull` and `sync` check before they advance a floor.

## Frozen legacy store images

The rebuild refusal is tested against images written by the builds that produced those schemas, kept
under `internal/publicationstate/testdata/`:

| Image | Schema | Source |
| --- | --- | --- |
| `positions-v1/schema1-baseline.db` | 1 | the pre-attempt position store |
| `positions-v2/schema2-mixed.db` | 2 | pinned schema-2 fixture produced by the baseline commit `f5387d6`, restored from this repository's history (`cb4e881`); SHA-256 `e9560148…a0939` matches its manifest |
| `positions-v2/schema2-pending-genesis.db` | 2 | same provenance; SHA-256 `d2e446ca…5f108` |
| `positions-v3/schema3-empty.db` | 3 | written by the build at commit `479b2c5`, the tree that wrote schema 3 |
| `positions-v3/schema3-upgraded.db` | 3 | same build, produced by its own supported upgrade from the pinned schema-2 `mixed` image |
| `journals-v2/schema2-pending.db` | 2 | written by the build at commit `ca8451f`, the last tree whose apply journal had no `settings_journal` table; one live pending row with a stored preimage |

The v2 and v3 inventories are frozen constants rather than the current table definitions: the current
`attemptSchemaStatements` describe the schema-4 `retained_publications` and `attempt_payload_refs`, so
deriving a legacy inventory from them would identify nothing.

## Recovery is per file, not per run

The apply journal makes an individual file write or delete recoverable: a row records the intent and
the preimage before the change, and the next run classifies the row from what is on disk. It is not a
whole-run rollback, and it does not order or undo the files that a run already changed. A run that
stops after one file's postimage but before the run's remaining operations leaves the earlier files
applied; the journal settles that one row and the next run plans the rest against the settled state.

A pull resolves those rows before it accepts a floor, including on the acceptance-only path where no
file would be written and the configured targets are not the ones the row wrote. An indeterminate row
blocks the run and the floor does not advance. A pull with nothing configured to resolve the row
refuses and says the row is still recorded rather than reporting a clean state.

Journal backups are never pruned automatically. The event that authorised a prune — a retention floor
with an authenticated recovery-point binding — belonged to the v1 track and went with it, so the
pruning path was deleted rather than left calling into nothing. A backup holds the only copy of a
file's preimage, and Dottie does not delete it to reclaim space. Backups an older build wrote stay in
the state directory; remove them yourself only once nothing in there is evidence you still want.
