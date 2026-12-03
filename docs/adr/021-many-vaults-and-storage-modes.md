# 021 — Many vaults per account, and a storage mode per vault

Status: accepted, 2026-12-02. Implemented for the public registry, aliases as selectors, per-vault local
state and account-scoped selection, and per-vault listing in `status` and `position status`. Not
implemented: additional public vaults, the per-vault storage mode, and registry defaults. Supersedes
ADR 010's decision that this scope does not implement Spaces, and replaces the single-published-vault
rule that `account bootstrap` and publication selection enforced. ADR 020's amendments are untouched.

## Context

One AT Protocol account can hold one published Dottie vault. Two mechanisms enforce it: `account
bootstrap` refuses an account that already holds a Dottie publication, and a vault's published head is a
single record at a fixed key in `systems.lamb.dottie.vaultHeadV2`, so a second head cannot be written
without the reader refusing the repository. Locally, `<state>/dottie/publication-state` held one binding,
one accepted floor and one apply journal.

That is one vault for every machine and every purpose the account has. Targets are already per-machine,
but a second machine is still offered the first machine's targets, all machines share one floor and one
attempt history, and a vault cannot be published somewhere other than the account's public repository.

Two things changed since ADR 010. per-vault publication state landed, so a machine can hold several
vaults locally even though it cannot publish them. And atproto spaces moved from alpha to a public beta
on 2026-12-01, with the reference PDS and a large fraction of the network supporting it.

## Decision

An account may publish several vaults. Each vault keeps its own identity, its own published chain, its
own local state directory, and **its own storage mode: `public` or `spaces`**.

### Discovery is a registry, and it is opt-in

`systems.lamb.dottie.vaultRegistryV2` is a single record at key `self` listing the vaults an account
publishes: for each, the vault fingerprint, the location of its head record, and optionally an alias.
Later it carries a default marker, and a storage mode for each vault when a second mode exists.

The head location is written **inside the repository** — `collection/rkey`, the same form a record URI uses
after its authority — rather than as an absolute at-uri. Two reasons, and neither is brevity. Published v2
records do not republish the account identifier: the head sits at `self` in a collection the reader already
knows is this account's, and a registry record that spelled out `at://did:…` would be the first published
record to name the account that owns it. And a relative location cannot name another account at all, so
cross-account redirection is not a case to refuse but a case that cannot be written down.

The registry is created once, by the first committed publication that runs with the registry grant, and
not rewritten afterwards by this build:

- **no registry record → the mono-vault path**, unchanged, whether the account never wrote one or the
  session lacks the grant;
- **a registry record → it is the single discovery surface**, and it lists the existing public vault too,
  as a repository-internal head location, rather than implying it.

Creating it eagerly rather than on the second vault is deliberate. A registry that appears only when a
second vault does would be written for the first time by the machine that needs it most, under the least
scrutiny, and the discovery path that consumes it would never have run in production before. Writing it
on the first publication costs one record, exercises the reader immediately, and is reversible: deleting
the record returns the account to the mono-vault path.

The registry is an index, never a prerequisite. Reading a vault starts from its head record and walks that
chain; the registry only says which heads exist. A deleted or corrupt registry therefore loses discovery,
never data, and the reader refuses a registry entry whose head is missing, undecodable, or belongs to a
different vault, reporting it rather than guessing.

A vault's **layout and storage mode are fixed at first publication** and never change afterwards. Moving
a vault between storage modes means publishing a new vault and re-adopting the targets, because the
alternative — re-creating a chain's records under new keys or in a new repository — is exactly the
in-place rewrite this decision refuses.

### Aliases

A vault's identity is a 32-byte fingerprint, which nobody should have to type. Every vault may carry an
**optional alias**: a short, human-chosen label, unique within the account, usable wherever `--vault` is
accepted.

- **The alias is chosen locally and then published.** `account bootstrap` records it in the local vault
  selection, and the publication that creates the registry writes it into that entry. A machine therefore
  knows its own aliases without a network round trip, and other machines learn them from the registry.
  Since this rollout creates the registry once and never rewrites it, an alias recorded after the record
  exists stays local. Publishing it would mean rewriting a published index, which item 3 owns.
- **A local alias wins over a published one.** A record can relabel a vault for machines that have not
  chosen a label; it cannot change what this machine's alias already means.
- **The fingerprint always wins over an alias.** A `--vault` value that parses as a 32-byte fingerprint is
  never treated as an alias, and aliases are capped short enough that a fingerprint can never be one.
- **Every resolution prints the fingerprint.** `--vault main` reports the vault it resolved to and where
  the alias came from, so a surprising mapping is visible without inspecting the repository.
- **Ambiguity refuses.** Two entries claiming one alias, or an alias that matches nothing, refuses rather
  than guessing. A local alias is unique per account, and a published registry that names one alias twice
  does not verify at all.

The alias is a label, never authority: it changes no key, grants no access, and cannot point outside the
account's own vaults, because a registry entry names a head inside this repository and its fingerprint must
match that head.

### Additional public vaults get their own collections

A second chain cannot live in `systems.lamb.dottie.vaultSnapshotV2`: the reader enumerates that collection
and requires every key in it to be a 16-digit sequence key, walks the collection as one chain, and refuses
the view when a record's vault differs. So additional public vaults publish into their own head and
snapshot collections, named within the same v2 family, with keys scoped by vault fingerprint. The record
shapes, the payload format and `schemaVersion: 2` stay as they are; only the collection and the key
convention differ.

The original collections keep their meaning: one chain, one vault, keys as they are today. No existing
record is renamed, re-keyed, re-signed or migrated, and no existing chain is moved.

### Spaces is a storage mode, not a second product

A vault whose mode is `spaces` publishes into a space it owns: the account as space authority, one space
key per vault, the personal-space policy so only the authority reads it. Nothing else about the vault
changes — the same record types, the same payloads, the same targets, the same review and confirmation
contract.

What a spaces vault is, and is not:

- **Access control, not confidentiality.** Space records are stored in the clear on the PDS and are
  readable by the PDS host and by any application the authority admits. The protocol has no end-to-end
  encryption, and Dottie adds none.
- **No transferable authorship proof.** Space records are authenticated by a MAC keyed from a KEM key the
  PDS holds, not by a signature over the account's signing key. A syncer can verify what it receives; it
  cannot prove it to a third party, and a malicious or compelled PDS can forge a record attributed to the
  account. On the public path it cannot.
- **No relay.** Space data syncs by per-writer pull after a notification, so nothing about a spaces vault
  appears on the firehose, and a fresh machine discovers it through `listSpaces` rather than by crawling
  the repository.
- **Space vaults are not listed in the public registry.** Naming one there would disclose the existence
  and fingerprint of data the vault exists to keep unlisted. They are discovered through space access.

A spaces vault never falls back to public storage. If the build cannot apply spaces, the account has not
enabled it, or the provider refuses, the run stops and says so; publishing the same targets publicly
instead would silently undo the only reason the vault has that mode. This keeps ADR 010's second
constraint intact.

ADR 010's first constraint — that end-to-end encryption remains required — is narrowed here rather than
satisfied: a spaces vault is access-controlled plaintext. That is strictly less exposure than the public
default and strictly more exposure than the encrypted track this tree deleted. Choosing `spaces` accepts
that, and choosing `public` continues to accept world-readable plaintext.

ADR 010's reopening criteria are met to the extent recorded there: a public beta with changes managed as
though production depends on them, provider support across the reference PDS and a large part of the
network, and a documented difference in addressing, commit authenticity, repository format and sync. No
security review is evidenced; this decision does not claim one.

### Bootstrap stops enforcing one vault, and names stop being identities

*Not implemented in this rollout; `account bootstrap` still refuses an account that already holds a
Dottie publication, registry record included.*

`account bootstrap` derives the vault identity, refuses only if that fingerprint is already published, and
records it.

The guarantee is therefore vault-identity uniqueness, not name uniqueness. Vault identities are not
reproducible by design: the seed that derives one is discarded. Two bootstraps with the same
`--vault-name` produce two different vaults, and always have — the old barrier hid that rather than
prevented it. Nothing in this decision makes a name authoritative; the fingerprint is.

### Selection

Resolution order, unchanged in shape and extended at one point:

1. an explicit `--vault`, given as a fingerprint or as an alias resolved locally and then from the
   registry;
2. the binding recorded on this machine;
3. the registry's default, **only when the machine holds no binding**;
4. otherwise refuse as ambiguous, naming `--vault` and the aliases this machine knows.

A recorded local binding is never overridden by a remote default. A remote record can say which vault a
stranger should look at first; it cannot change what this machine has already chosen.

Local selection is scoped to the account the command acts on. That applies to an explicit fingerprint,
an alias and the no-selector branch. A selection recorded before the account column existed matches only
when no account-scoped selection exists, and a selection for another account is not a fallback. A vault
fingerprint remains global; the local record that names it is not.

## Consequences

- A machine is no longer offered every published target. The unit of selection is a vault, and a vault
  can be per machine, per purpose, or per storage mode.
- Floors, journals and unresolved attempts become per-vault, so a blocked attempt in one vault no longer
  blocks a publication in another.
- Everything written on the public path keeps its current layout and its current guarantees. Accounts that
  never publish a second vault see no change at all beyond the bootstrap check.
- Records in the additional public-collection pairs are new to older builds, which ignore collections they
  do not know: an older binary keeps working against the original chain, and reports an account that
  publishes only additional vaults as absent rather than silently doing something else.
- A spaces vault inherits every limit of the spaces protocol, including the PDS's ability to read and to
  forge, and every limit of this tree's handling of it.
- `docs/security.md` must grow a paragraph per storage mode, and its "one published vault" sentence goes.
  `README.md` must stop presenting `--drop-target` as the way to keep machines apart.

## Alternatives

**Modify the current collections in place.** Change the head key and the snapshot key convention inside
`vaultHeadV2`/`vaultSnapshotV2` and let new builds accept both shapes. Rejected: it removes the need for
new collections but turns one collection into a permanent mixture of key conventions, gives up the
collection-level separation that keeps one vault's malformed record from refusing another's view, and
breaks older builds against the whole repository as soon as a second vault exists. It also changes the
meaning of a published collection with nothing in the data recording which convention applies.

**Rewrite the existing chains into one new convention.** One layout, one collection pair, no branching.
Rejected: every snapshot record is re-created under a new key and deleted, the head moves, every local
floor that names an old key stops matching, and an interrupted rewrite leaves a chain nobody can read.
The gain is not having a layout branch; the cost is surgery on published data.

**A registry as the only change, with additional chains sharing the existing collections.** Rejected for
the reasons above.

**Spaces as the only way to get a second vault.** Rejected: it makes the public mode single-vault forever
and couples an ordinary feature to a beta protocol.

**A stored configuration key naming the storage mode.** Rejected: the mode is a property of a published
vault, fixed when it is first published, not a default that can drift underneath an existing chain.

## Rollout

1. The registry record and its backfill, listing the single existing public vault, with the alias it was
   bootstrapped under.
2. Aliases as selectors: `--vault` accepts one, the local selection stores it, every command prints what it
   resolved to.
3. Additional public vaults: the extra collection pair, a layout-aware reader and writer, and a bootstrap
   that permits a second vault.
4. Storage mode: the `spaces` backend as a per-vault mode on the local binding, with spaces support
   implemented behind it and no silent fallback.
5. Registry defaults, display names and per-vault listing in `status` and `position status`.
