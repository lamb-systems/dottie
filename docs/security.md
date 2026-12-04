# Security model

Dottie's security model is an account-authorized plaintext publication model. The v1 envelope,
device-role, checkpoint, retention and archive track is gone: its code was deleted, not disabled, and
no command, table or keyring item on that path exists any more. Where this document still mentions it,
it is to say what is absent. Use the boundaries below to decide whether to publish configuration with
this tree.

## Current v2 access model

A v2 snapshot is an ordered list of plaintext payload segments, one per target, published in the
account's own AT Protocol repository. A files target is published either as an ordered plaintext
file-set (one plaintext blob per entry) or as one packed plaintext tar; a GNOME settings target is
carried inline in the snapshot record. Dottie does not add a client-side confidentiality layer over
any of it.

A fresh-machine `dottie pull` resolves the publication, fetches and decodes every packed blob and
entry blob, and reads the inline settings from the snapshot record, using the account session and
the published `vaultHeadV2` record. It applies the files targets the published position names; a
configured target that the position does not name is not planned, captured or mutated, although the
root safety checks and interrupted-apply recovery still observe the paths they recorded. `pull`
resolves an interrupted apply before it accepts a floor and refuses when the entry cannot be
classified; `sync` resolves it before its push half settles and refuses to publish while one is
unresolved. A standalone `push` finalizes a retained attempt through the position store and does not
consult the apply journal. The settings writer journals each intent per key, writes only keys the local category selection
already approves, verifies the written value, and never applies a value from a journal image.
`pull`, and the pull half of `sync`, reach it: a publication that names a settings target and a local
configuration that selects it are applied together with the files, and without the GNOME backend the
whole pull refuses before a token is printed. An observation that reports a locked key is a refusal
at plan time and an unclassifiable row at recovery time, never a match and never a reset. GSettings has no revision or compare-and-set, so a concurrent external writer can
undo a value; convergence can therefore restore an older value, and that is the limit of the
guarantee rather than a hidden one. `push` treats the accepted record, not the local configuration, as the authority
for targets this machine does not configure: their segments are copied byte for byte, the store's
material for them must reproduce the recorded CIDs and sizes or the publication refuses, and their
blobs are uploaded again rather than referenced by a manufactured receipt. `--drop-target` is the only
way to omit an accepted target, and the drop selection is bound into the review and the confirmation,
or into the `--non-interactive` invocation that supplies both.
`sync` computes the same carry from the verified terminal record before it shows a confirmation, binds
the carried and dropped ids into its token, and re-checks both after its pull half, so a moved carry or
drop set publishes nothing. A drop that cannot be processed refuses instead of reporting success.
Reading takes the account session and nothing else. The reader verifies
account identity, publication scopes, record membership in a signed commit, the head/snapshot
chain, each payload CID and size, and the payload format. Those checks establish repository-scoped authenticity and
integrity, not global freshness.

`dottie push` resolves the vault it acts on from local evidence: an explicit `--vault`, the recorded local vault
selection, or the stored publication binding recorded for the same account. `--vault` accepts a 32-byte
fingerprint or a lowercase alias. A local alias resolves inside the account that recorded it, so an alias
belonging to another account selects nothing. A published alias is a label chosen by whoever wrote the
registry, and it can only ever name a vault whose head is in that same repository; because the run prints
the fingerprint it resolved to, choosing by alias is inspectable rather than assumed. An unattended run —
`pull --non-interactive` or `sync` — refuses a vault that only a published alias selected, because nobody
reviewed that choice. It prepares a candidate under the same
account authority. Publishing takes no second credential. The review, repair and
accepted-floor checks around a publication remain mandatory, but they are local policy checks; the
publication authority is the authenticated account session. `push --non-interactive` removes only the
pause between review and submission: it prints the review and then publishes the reconciled candidate
it submits, which includes carried segments this machine does not configure. Each such invocation
authorizes plaintext publication of that candidate under the configuration it loaded, without a
per-candidate confirmation step.

`pull --non-interactive` is the reverse direction and a wider grant, so it is bounded the same way: a
flag on the invocation, never a stored setting. It writes the review of the whole run — the targets it
adopts, the files it writes or would delete, the settings it sets — to standard error, and only then
adopts, applies and accepts in that one run. The verification, the three-way reconciliation refusals,
the journal guard and the recovery of an interrupted apply are unchanged, and a plan that contains a
delete is refused rather than applied. What the flag does authorize is that the verified record selects
new files targets: each root must still resolve inside HOME or XDG_CONFIG_HOME, must not overlap
Dottie's own directories or an existing target, and must equal the portable root the record publishes. A
record cannot authorize that on its own, `sync` rejects the flag, and a file-set record that publishes
no root cannot be checked against the local target's root at all, so an unattended run of one is taken
at the local target's configured path.

An account a machine already pulls from can therefore add files targets under that machine's HOME or
XDG_CONFIG_HOME, and write their bytes there, when that machine runs the flag. It cannot widen an
existing target's root, change a settings approval, reach a path outside those bases, or authorize an
external symlink traversal.

Consequences:

- The account session is the only credential. There is no second key whose loss or theft changes
  what a machine can publish.
- The account session is the confidentiality and availability authority for the published copy.
  Losing account access, or losing provider-held data, is the data-loss boundary.
- Repository signatures establish account repository authority. They do not establish which Dottie
  device or authenticated session authored a record.

Every payload object is uploaded before the record batch, so a rejected or ambiguous batch can leave
unattached plaintext blobs that remain retrievable by CID at the provider. Dottie cannot delete them.
Dottie itself never surfaces candidate bytes for a publication that did not succeed: no command,
log, error, report or archive surfaces them, and the accepted position does not advance. The
residual is provider-side only.

A publication is now several payload objects, one per segment that carries data, so the residual is
one unattached plaintext blob per object that was already uploaded: one per entry for a file-set
segment, one per packed segment, and none for an inline settings segment. A mid-upload failure or a
rejected batch can therefore leave up to N unattached plaintext blobs at the provider, and Dottie
still cannot delete them. Inline settings are not blobs, but a rejected or ambiguous `applyWrites`
batch has already sent their values to the provider in the record body, so a settings segment can
disclose plaintext to the provider even when no blob exists and no record was committed. The blob
residual is bounded by the managed-object ceiling and the custody byte limit, it stays
provider-side, and it does not license exposing candidate bytes locally: a
submission that did not succeed surfaces no entry content and no setting value through any Dottie
command, log, error, report or archive, and the accepted position does not advance. A failure before
submission is abandoned automatically by the confirmation wrapper; once submission may have happened,
the attempt remains unresolved and blocking. Dottie never retries a different form after an attempt
starts. The 64-object custody limit is shared across retained publications, not newly granted per
publication, so a representable successor that changes a CID can still be refused before any
upload.

## Evidence behind a submission

The segment forms do not rest on the same evidence, and the difference is deliberate.

- A packed segment submits a blob reference that the attempt core already carries. The store records
  that the upload phase started and hands out the staged payload; it cannot observe the provider.
- A file-set segment requires the caller to name the entries it uploaded, exactly and in full: same
  count, same order, same path, same CID, same size as the authenticated entry list in the attempt
  core. The store refuses a partial, reordered, substituted or extended list, and it corroborates the
  list against local custody first, so a caller cannot satisfy the gate by naming entries it never
  staged. The refusal leaves the attempt in its upload-started, not-submitted state: unresolved and
  blocking, never terminal.
- A settings segment carries no blob at all: its values are authenticated by the snapshot record.

A file-set entry list is strictly more evidence than a packed blob reference, not a substitute for it.

## Public metadata visibility

V2 typed repository records are public plaintext metadata. The published head and snapshot records
disclose the vault and publication identifiers, sequence, parent and CIDs. The registry record
discloses the vault fingerprint, the repository-internal location of its head as `collection/rkey`,
the label the owner chose for it, and the default vault selected for machines with no local binding. It carries no account identifier of its own: the record lives in
the account's repository, and a location relative to that repository cannot name another account at
all, so cross-account redirection is not a case the reader refuses but a case the record cannot
express. An alias is published with the registry that carries it, is chosen by the owner, and is
arbitrary text the owner supplies, like a target id or a path; it is not a place for a secret. The
registry also makes the set of a vault's aliases enumerable, which is new even though each head was
already public. Each segment also
discloses its target id, its portable root of base, relative path and kind when it has one, and its
form. A file-set segment discloses every file path, mode, size and blob CID, although not the file
content in the record itself; the blobs are plaintext. A packed segment discloses one blob CID and
size. A settings segment discloses the schema id, settings path, key, state and value of every
setting inline in the snapshot record, so setting values are record metadata rather than blob
content, exactly as they were previously public inside a packed tar manifest. Do not publish
configuration or setting values you are unwilling to place in the account repository and provider
storage.

Dottie has no log facility. Routine status, read, push, pull, sync and position output omits file
contents, setting values, private keys, session material, relative entry locators and absolute
home/config/cache/data/temp roots. The account DID appears in the resolved-account line that a run
without `--did` or `--handle` prints, and in `dottie status` only when more than one account has a
recorded vault. Provider error text is reduced to a closed refusal-code allowlist and a fixed unknown
label before it can reach output.

Discovery reads the registry record when the session holds the `repo:` grant for
`systems.lamb.dottie.vaultRegistryV2`, and falls back to the single head at `self` when it does not.
That grant is requested at sign-in and deliberately not required, so a session without it keeps
publishing, pulling and syncing an original-layout vault. The client may read a signed repository
revision to classify the vault before it consults the grant, but a session without the grant does not
use the registry for discovery. It reports the registry as unavailable rather than absent and does not
treat whatever it received as evidence of absence. The same predicate gates the write, so a session
without the grant never sends a registry write and says so instead. An extra-layout `sync` refuses
before applying its pull half when the effective session lacks that grant. A registry record that is present but malformed, or whose entry
points at a head this build cannot verify, is refused rather than ignored, so corrupting one record
cannot silently downgrade discovery.

A client cannot observe hosted provider logs or server-side storage. An owner-authorized read-only
observation on a disposable identity found that `com.atproto.sync.listBlobs` required an
authenticated request, while `com.atproto.repo.listRecords` and `com.atproto.sync.getBlob` were
public. That observation is specific to that identity and is not a protocol guarantee.

## Authenticity and recovery boundary

Authenticity is repo-scoped through AT Protocol account authority. A Dottie record set is authentic
for an account because it lives in that account's repository, is signed by that account's repository
key, and was written by an authenticated session. Dottie adds no vault signature over a published
position and no offline anchor. A reader can verify membership and integrity at a provider-asserted
commit; it cannot prove the commit is current or that the provider withheld nothing.

There is no cross-machine recovery path that works without a live PDS and account access. There is no
recovery kit and no export archive in this tree, and no command mints, reads or stores one. Losing
account access or provider-held data can therefore lose the published position; losing Dottie device
keys alone does not.

Every segment names the target it was captured from: an id and, for files segments, a portable root
of base, relative path and kind. Settings segments name the target without a root. A record cannot
grant local path access on its own. Adoption happens only on a pull invocation that is confirmed or
that carries `--non-interactive`, and only after the same checks and
canonicalization `targets add` performs: a files root must resolve inside HOME or XDG_CONFIG_HOME,
must not overlap Dottie's own directories or an existing target, and the adopted target is stored
at its resolved path. A settings target is adopted only when the user names it on the pull command
with a category selection, which resolves from the local catalog into the category set, matrix
version and key digest the plan shows; the record cannot choose categories, approval or a matrix
version. Proposed
roots are resolved and validated before that decision but their contents are not captured: the
plan that reads a target is composed only after adoption is decided, and the confirmation, or the flag
that replaces it, covers
the resolved root or the derived settings policy. A `pull --non-interactive` run writes that plan,
adoption included, to standard error before it saves the adopted configuration or writes a file. A
preset named in the command is local catalog data:
it supplies the roots, excludes or category set that go through those same checks, and the record
still cannot choose categories. A settings target's categories change only through
`targets approve`, which bumps the approval revision the next plan binds; neither a record nor a
preset can do it implicitly, and no command widens a policy as a side effect of another one. Adopted targets use review mode and no excludes,
targets that cannot be resolved are skipped and reported rather than adopted, and the sync path
refuses adoption because its push half is already composed. An existing target is left alone: the
published portable root must equal the local one, so a record cannot redirect it, and a root that
differs refuses the apply instead of being rebound. A machine that moves a configured target is
refused by push and sync with both portable roots named, and adoption refuses a path that resolves to
a different portable root here, so a target cannot silently change its published path. A legacy file-set record without a target names
no root, so it cannot be adopted and pull requires a local files target for it. A single-file target publishes its file under the basename of its configured path,
and pull maps the sole file-set entry back to that file. A files root may be absent: it is resolved
against the nearest directory that exists, which must sit inside the declared base, and apply creates
the missing components with mode `0755` up to that directory, so a first pull can provision a home
that is empty. A record cannot choose the containing directory, and a path whose containing path is
outside both bases is skipped rather than created.
The pull confirmation binds the local target id, portable root and selection/approval revisions,
including any adopted target, so changing the local target, root or
configuration between review and confirmation refuses. A configuration that already holds a
settings target does not block a files publication: only the published targets are planned, and a
published settings target is refused before a token is printed. A single entries publication is
still re-projected onto the sole local files target, but the accepted predecessor is taken from the
same published identity, and a replaced identity refuses instead of authorising deletions. A
directory target root is created before apply when it is absent, and a single-file target creates its
own path. Missing parent directories named implicitly by a directory file-set entry are
created with mode `0755`; directory modes are not carried in the record.

Local state is plaintext on disk. The publication position database, the apply journal, journal
preimage backups and captured payloads are readable by anyone who can read the state directory. Local
filesystem access is equivalent to reading that material. The OAuth session lives in Secret Service,
which protects a key at rest, not a running process.

Publication state is kept in one directory per vault. The first vault uses
`<state>/dottie/publication-state`; a later vault uses
`<state>/dottie/publication-state/<64-hex fingerprint>`. Existing root stores are not moved. A
directory is selected only when it is a private `0700` directory owned by the current user, and a
root that holds unresolved state without a readable binding is refused rather than reassigned to a
different vault; keep it as evidence and move it aside yourself when it is no longer needed.

## Authorities

**Account authority** is the only v2 publication authority. It is the OAuth session: discovery, PKCE,
PAR, DPoP, `iss` and `sub` binding, strict scope enforcement, and one atomic Secret Service envelope.
It grants repository access and nothing else. `account login`, `status` and `logout` operate on that
authorization; they do not capture or sync target data.

**There is no device authority.** Reading and publishing take the account session and nothing else;
no Dottie key is minted, stored or consulted. Device certificates, root/publisher/restore-only roles,
epochs, revocation, checkpoints and their recovery anchors were part of the deleted v1 track and have
no counterpart here.

**There is no recovery authority.** Nothing offline can authorize a root replacement, sign a position
or restore data.

## Bootstrap custody and local identity

`account bootstrap --vault-name NAME --device-id ID [--alias ALIAS] [--did DID | --handle HANDLE]`
requires a signed-in account; an omitted selector falls back to the configured default account DID.
Before recording any local state it authenticates a repository revision and refuses, with exit 3, a
retired v1 `vault*` collection, a v2 head for the minted fingerprint, or unclassifiable v2 state such as
snapshot or registry records without a valid original head. Records from other applications do not block
bootstrap. Bootstrap writes no repository record: it mints a 32-byte local vault seed before the
preflight, derives the vault identity from the vault name and that seed, discards the seed, records the
local vault selection, and then records the local publication binding with the chosen layout. A binding
failure exits 4 and keeps the recorded selection. It creates no vault key or vault keyring item, but it
requires the stored account session. The first `push` is the only publication
of that vault, through the v2 plaintext profile; Dottie chooses packed or file-set automatically. The
reader and writer accept an additional vault only when a local binding or verified registry entry
selects it. A newcomer pull stages in a private `publication-pending` workspace outside the installed
publication state. The binding is installed only after the first floor is accepted, using a no-replace
rename; a pull refused before installation leaves no installed binding. A failure after the rename is
reported as installed with durability unconfirmed, not as absent. Pending stores are local plaintext
custody and are not scanned by selector resolution.

`--alias` records a label for `--vault`, stored with the account that recorded it so it cannot select a
vault recorded under another. It defaults to the vault name when that name is already a legal alias. An
alias is published in the registry when that vault's registry entry is created or appended, so it is
public from then on and must not carry a secret. Its uniqueness is per account, which is why the local
selection refuses an alias without one.

Bootstrap mints no secret for offline use, prints none and flushes none, and it stores nothing it
could later re-derive the identity from. A local selection failure exits 3 with
`bootstrap: not-recorded` and publishes nothing, because nothing was sent to the provider. The vault
identity is not reproducible: repeating bootstrap derives a second local identity, so the account
holds no Dottie publication until one is published, and multi-vault selection then requires `--vault`
and `--device-id`.

## Retired v1 material

The encrypted snapshot envelope, epoch content keys, device certificates and roles, revocation
authority, signed genesis, kit-signed checkpoints, offline anchors, retention floors, export archives
and the v1 record-key inventory are not in this tree. Their Go packages, record types and
live-provider harnesses were deleted; migrations `0016` and `0017` drop their tables, and
`LatestSchemaVersion` is 18. The numbered SQL history itself is kept, because an older store is
upgraded by replaying it. A repository holding those records is refused as `legacy_profile`.

Local Secret Service items those builds wrote for device keys are left behind untouched: nothing reads
them, and no command deletes them. Remove them by hand if that matters to you.

## Threats and residual risks

**A malicious provider** controls what it serves and keeps. It can withhold records, serve a stale but
correctly signed state, and retain blobs. Dottie has no independent freshness anchor, so it cannot
detect a coherent older revision. It can also retain blobs that no record references, including the
candidates disclosed above.

**An attacker with account credentials** controls remote storage and can read the plaintext
publication. Account credentials are the publication authority on the v2 path.

**An attacker with an offline, read-only copy of the filesystem** reaches the position database, the
configuration, captured payloads, the apply journal and its plaintext backups. It does not reach the
session token, which lives in Secret Service.

**A lost or stolen device** is a lost account session. Dottie mints and stores no second credential,
so there is nothing else to lose.

- Disclosed plaintext remains readable indefinitely by whoever holds it.
- A candidate uploaded before a rejected or ambiguous record batch remains retrievable by CID; the end
  of that window is unmeasured.
- Global freshness is not provided. The only remote claim is membership at a provider-asserted commit.
- Provider-side at-most-once effects, hidden provider logs and server-side retention are unobservable.

## Freshness-unverified inspection policy

Authenticated content and global freshness are distinct. If freshness cannot be verified against a
local position, an apply refuses in the publication-apply path; no risk flag or consent bypass grants
apply authority. A freshness-unverified inspection path may report a position, but it does not mutate
target data or create an apply journal. Invalid signatures, wrong keys and failed policy checks remain
unconditional refusals.

## First use

A device with no prior local state has no local accepted floor. A fresh `pull` may adopt the vault the
account publishes, but it applies nothing and accepts no floor before `--confirm`, or, when the
invocation carries `--non-interactive`, before it has written the whole proposed run to standard
error. That run establishes the first accepted position from the account-authorized publication; no
Dottie key
survives by design. Regaining authorization is not regaining data: Dottie cannot retrieve
bytes the provider or account no longer makes available.

## Stored secrets

| Secret | Where it lives | Lifetime | If stolen |
| --- | --- | --- | --- |
| OAuth session and refresh token | Secret Service, one atomic envelope | until logout or reauthorization | reads, writes and deletes the account repository, including the plaintext publication |
| Local state, journal backups and captured payloads | filesystem | until deleted | plaintext configuration and retained preimages |

Local logout deletes a session item without decoding it, so corrupt, unknown-version and pending items
can be removed offline. Remote logout means the authorization server accepted a revocation request,
not that every issued access token or other device session has been invalidated.
