# Dottie

Dottie syncs directories between Linux machines through an AT Protocol account you already have.
Pick a directory, `push` publishes it to your own repository, and another machine pulls it back.
Nothing sits in the middle: your PDS holds the records and your account authorizes every write.

It is early software. It has only been run against a real PDS from two independent installs, and
almost nobody else has used it. The limits at the end of this file are all real.

## What it does today

- `push` publishes a snapshot of the directories you selected, once you pass back the confirmation
  token it printed. `push --non-interactive` skips that round trip and publishes the candidate the
  same run prepared.
- `pull` compares your accepted position against the provider's, shows you what it would do, and
  does it only after you pass back the token. `pull --non-interactive` writes that same review to
  standard error and then does all of it in the one run: adopt, apply and accept.
- `sync` runs both, pull then push, under one confirmation.
- `status` reports your targets and every vault this install knows, with its alias, storage mode and
  local layout, without leaving the machine.
- `position status` reads one local publication position, or every local binding, and changes nothing.

Files go up as plaintext. Dottie picks a form for each target on its own: an ordered file-set with
one blob per regular file, one packed tar for the target, or inline GNOME settings.

The file-set form only suits a files target that holds nothing but non-empty regular files with mode
`0600` or `0644`. That means a single selected file, or a directory whose every directory holds at
least one published file and carries no mode of its own. It also may not delete a file relative to
the accepted position. That holds whether the accepted position published the target as an entries
segment or as a packed blob, so a target that drops a file it had accepted goes back to packed.

Everything else falls back to packed for that one target: a directory with no files in it, an empty
selected file, a symlink, an unusual mode. A settings target never drags its siblings with it, and
there is no per-target switch to override any of this. Snapshots are content addressed and chained,
so a reader can tell a snapshot belongs to the publication it claims to.

## Install

Requires Go 1.25 or newer on Linux. GNOME settings need a build with the `gsettings` tag and the GIO
development files.

```
make build          # writes ./bin/dottie
make check          # formatting, vet, tests
make lint           # golangci-lint, currently clean
```

CGO is optional. Without `gsettings` you get the files provider and nothing more.

## Getting started

```
dottie account login --handle you.example.com
dottie account default --handle you.example.com   # or --did DID; selects it when no selector is given
dottie targets add --id niri ~/.config/niri
dottie targets add --preset neovim       # root and excludes come from the catalog
dottie targets add --id desktop --preset gnome
dottie account bootstrap --vault-name main --device-id laptop --alias main
dottie push
dottie push --confirm <token from the previous output>
# or, in one step:
dottie push --non-interactive
```

`--preset` reads a reviewed entry from the catalog Dottie ships, so the files roots, their excludes
and the GNOME category set come from data instead of flags. Within `dottie targets`, only `add`
creates a target, and a confirmed `pull` or an unpaused `pull --non-interactive` can also adopt one; `targets approve` changes the categories
of an existing settings target, with `--preset` or with `--category`, and refuses an id that is not
configured yet.

On the second machine, log in and run `pull`. It finds the vault from what you published, so there
is no fingerprint to copy across. A packed position names the targets it carries: files targets come
with a portable root, settings targets without one.

Pull proposes adopting the targets this machine does not configure yet, and it does that without
reading the proposed directories first. Confirming the proposal creates the targets; the run after
that plans and applies under its own token. A files target is adopted when its root exists, and also
when it is absent: the root is resolved against the nearest directory that does exist, which must be
inside HOME or the XDG configuration home, and apply creates the missing directories and files with
mode `0755`. A published path whose containing path lies outside both bases is skipped and reported
instead of guessed, so `pull` on a machine with an empty home provisions the whole published list;
`pull --non-interactive` does that in one run, printing each adopted target and each file before it
writes them.
A settings target is adopted only when you name it with
`--settings <id>=CATEGORY[,CATEGORY]` or `<id>=@PRESET`, which resolves against the local category
catalog into the category set, matrix version and key digest shown in the plan; the preset alias is
shorthand for the same local resolution, and the record still cannot choose categories. Anything else is reported
and skipped, and a target that already matches a configured one is left alone.

Repeat the same `--settings` value on the confirmation run, and on any later run that adopts the
target: the token binds the selection it resolved. If the resulting configuration would have to
apply a settings target and your build cannot
write settings, adoption is refused before a token is printed. If your local files differ from the
published ones and there is no history to compare, pull refuses and names the files. It will not
overwrite something you edited, and it will not merge.

`push`, `pull`, `sync` and `position status` use `--did` or `--handle` when given, then the DID
stored by `dottie account default` (`--did DID` or `--handle HANDLE`), then the only authorized
session. With several authorized accounts and no configured default, an account selector is
required. `dottie account default` shows the stored value and `dottie account default --clear`
removes it. `--vault` is there for installs that know several vaults, and takes either the 32-byte
fingerprint or a lowercase alias. `account bootstrap --alias` records one, and `pull` and `sync` resolve
it locally first and from the published registry second; `push` resolves local aliases only, and
`position status` resolves local aliases too. An explicit `--vault` always has to resolve: it never falls
back to the recorded binding, which is what an omitted `--vault` uses. An explicit `--device-id` is also a
selector; a miss refuses rather than falling back to the sole binding. Exit codes: `0` for a
committed publication or a no-op, `2` for a usage error, `3` for a refusal, `4` for a partial or
indeterminate outcome. A queued or indeterminate publication is never reported as success.

A machine with no local binding stages its first pull in a private `publication-pending` workspace.
The binding is installed only after its first floor is accepted, so a refused newcomer pull cannot
override the registry default on the next selector-free run. `push` requires an installed binding;
run `pull` once on a new machine before publishing from it.

## How it works

A publication is two records in your repository, plus an index record once the account has one.
`vaultSnapshotV2` is an immutable link in a chain: one payload segment per target, a pointer to its
predecessor, a publication id and a sequence. Each segment names its target and picks one form — an
ordered list of file entries with paths, modes, sizes and blob CIDs, one packed tar blob for a single
target, or inline GNOME settings. `vaultHeadV2` is the mutable pointer naming the current snapshot: at
`self` for the original vault and at its lowercase-hex fingerprint for an additional one.

`vaultRegistryV2` is a single record at `self` that indexes the vaults: each 32-byte fingerprint, the
location of its head record inside the repository as `collection/rkey`, and an optional alias. It also
carries an optional default marker for no-selector discovery. It is written by the first committed
publication that runs with the registry scope granted, and later publications append an entry for a vault
that is not listed. Existing entries are never rewritten, and the default is preserved across appends.
An account that never runs a publication after signing in with that scope has no registry record, and
then discovery is the single head at `self`, exactly as before.

`pull` reads the head, walks back through the chain, fetches and verifies every payload blob against
its CID and size, and reads the inline settings straight from the record.

`push` composes the targets named in your `config.toml` and copies the rest from the accepted record
unchanged, which is how a machine that configures a couple of targets still publishes a head holding
the others. Leaving an accepted target out is explicit: `--drop-target <id>` on `push` or `sync`
gets bound into the review and the confirmation, or into the `--non-interactive` invocation that
supplies both, and a stale or surplus drop refuses. `sync` works out the same carry and drop set
against the verified terminal record before printing a confirmation, checks both again after its
pull half, counts the local deletions a refused push would leave behind, and refuses rather than
reporting success when a drop cannot be processed. The reasoning is in
`docs/adr/018-carry-forward.md`.

Every segment names the target it came from: an id, plus a portable root of base, relative path and
kind for files segments. A record is only a proposal. A target is created on its own confirmation,
before any proposed directory is read, in review mode and with no excludes. For a files target that
goes through the same checks and canonicalization as `targets add`; for a settings target, through
the local category selection and its resolved digest. A published target whose id is already
configured is left alone.

`pull` plans and applies only the targets the position names. A configured target the position does
not name is reported as skipped and is not planned, captured or mutated, though the root safety
checks and any interrupted-apply recovery still visit the paths they recorded. A publication whose
single segment is an entries file-set is re-projected onto the sole local files target so you can
apply it at the root you chose. A multi-segment publication applies each segment to the local target
with the same id and root, and a configured target whose root differs from the published one refuses
the apply instead of being rebound. A single-file target publishes its file under the basename of
its configured path, `init.lua` for instance, and pull maps that one entry back. Several targets can
be adopted under one confirmation, each under its own rules.

The pull confirmation binds the local target id, the portable root and the configuration revisions,
so a local target or root change between review and confirmation refuses. A target root that does not
exist yet is created during apply: every missing component between the nearest existing directory and
the root is made with mode `0755`, and nothing is created above that directory. Parent directories
missing from an entries segment are created with mode `0755` during apply, a packed segment creates
the directories it names with their recorded modes, and a single-file target only creates its own
path under an existing or newly created directory.

Applying files is where the sharp edges are, so it is journaled. Before touching a file, Dottie
records the intent and a copy of the previous contents in a separate journal database, writes
atomically, then confirms by looking at the result. If the process dies mid-write, the next run
settles the journal against what is actually on disk: matching postimage means it applied, matching
preimage means it did not, anything else stays indeterminate and blocks further applies until you
resolve it. This is tested by killing the process at five real points, not by pulling the power.

Authenticity is repo-scoped. A record set is authentic for the account that holds it, because
writing there takes an authenticated session. Dottie adds no signature of its own over a published
position, so it cannot prove anything against a provider that rewrites or withholds history. The
upside is that losing your machine's keys does not lose the data: your account can read it back.

## Limits

- Plaintext. Every packed blob and every entry blob is uploaded before any record references it, so
  a rejected or ambiguous batch can leave unattached plaintext blobs at the provider. Dottie cannot
  delete them. It never prints candidate bytes for a publication that failed. Inline settings are
  record metadata rather than blobs. The custody object limit is shared across retained
  publications, not per publication, so a representable successor that changes a CID can still be
  refused, and once an attempt starts Dottie does not retry with another form.
- No offline verification. If you do not trust the provider to serve honest history, this is not
  the tool for that threat model.
- No recovery story of its own. A backup is `cp -r`. There is no recovery kit, export archive or
  offline anchor in this tree.
- Review-free push is opt-in and local. `push --non-interactive` prints the review of the candidate
  to standard error, names that candidate on standard output when the run finishes, and publishes
  it. It skips the pause, not the checks: a candidate that changed since its retained proposal was
  prepared still refuses, and `sync` always confirms. Each such invocation, including one
  from a script that adds the flag, authorizes plaintext publication of the reconciled candidate,
  carried segments included, without a per-candidate confirmation. A `no-op` result neither
  resolves nor rules out an earlier ambiguous attempt.
- Review-free pull is opt-in and local too. `pull --non-interactive` prints the review of the whole run
  to standard error before it changes anything — each target it adopts, each file it writes or would
  delete, each setting it sets — and then adopts, applies and accepts in that one invocation. It skips
  the pause, not the checks: the same verification, the same reconciliation refusals, the same journal
  recovery and the same floor fences run. It never deletes a local file, so a plan that would delete
  one is refused and needs a reviewed run. It cannot tell a file-set record that carries no root from a
  moved target, because such a record publishes no root to compare. What the flag spends is the
  authority to let the verified record choose new files targets: those roots still have to resolve
  inside HOME or the XDG configuration home, still cannot overlap Dottie's own directories or an
  existing target, and still have to equal the portable root the record publishes. `sync` rejects the
  flag, and a run that would delete, or that finds the published target at a different root, refuses.
- Conflict resolution is manual. `pull` names the conflicting files and stops.
- Prototype breaking change. A `config.toml` that still sets `targets.form` no longer loads: the key
  was removed, so the file fails on an unknown configuration key instead of ignoring it. The v2
  snapshot record changed shape in place (one payload segment per target, and the head no longer
  carries `blobCid`), so a chain or a local publication store written by an earlier build cannot be
  read. Publish a new chain from an empty repository state, or clear it, and rebuild the local
  store. Dottie refuses an older local store with `rebuild_required` rather than upgrading it, and
  touches nothing on the way out. An interrupted apply's journal and backups are the reason a
  rebuild is only safe once you have kept them.
- `account bootstrap` derives the vault identity from the vault name and a 32-byte seed it discards,
  so that identity is not reproducible: bootstrapping twice on one account derives two identities.
- Applying settings needs a build with the GNOME backend. `pull`, and the pull half of `sync`,
  applies a published settings target beside the files targets. The plan lists the approved keys it
  will set or reset, each intent is journaled, the written value is verified, and the floor advances
  only afterwards. Without the backend the whole pull refuses before a token is printed. A target in
  `backup-only` mode is never written: a published setting for one refuses the pull. A key the
  desktop locks is a refusal, never a match or a reset. Keys changed by a concurrent external
  writer can be overwritten, which `docs/adr/017-settings-apply.md` records as the limit.
- Carrying a target forward preserves it, not its owner. A peer that still configures a target you
  left out with `--drop-target` can publish it again. Nothing here promises distributed removal.
- A target's portable root is part of its identity. A machine that moves a configured target, or
  adopts one whose path resolves to a different portable root than the published one, is refused.
  Re-adopt the target at the published path.
- The registry is created by the first publication that holds its grant, and later publications append an
  entry for a vault that is not listed. An existing vault, head or alias is never rewritten. A machine
  that publishes before its session holds the registry scope gets no registry until it signs in again and
  commits another publication, and an alias change for a vault already listed stays local rather than
  rewriting that entry. A registry-resolved alias is refused for `pull --non-interactive` and for `sync`, because
  neither has a human reviewing which vault a stranger's record chose. Pass the fingerprint. `sync` on an
  additional-layout vault refuses before applying its pull half when the session lacks the registry grant.
  `position status` resolves local aliases and lists every local binding for the selected account.
- `account bootstrap` allows a new fingerprint when the account already publishes a different vault and
  the session holds the registry grant. It refuses a fingerprint that is already published, a legacy
  Dottie publication, or a repository whose heads it cannot classify. The reader and writer understand
  fingerprint-keyed heads and fingerprint-scoped snapshot keys in the existing collections. Fresh-machine
  no-selector discovery uses the registry default when this machine has no local binding; a per-vault
  storage mode is designed in `docs/adr/021-many-vaults-and-storage-modes.md` and is not implemented
  here.
- Concurrent publication from two machines at once is refused rather than merged.
- No power-loss evidence. Process death, yes. Sudden power loss, untested.

## Documentation

- `docs/security.md`: what the trust model guarantees and what it does not.
- `docs/adr/`: design decisions, with the reasoning and the alternatives that lost.
- `docs/operations.md`: publishing the docs site, lexicons and release packaging.

## License

Apache 2.0. See `LICENSE`.
