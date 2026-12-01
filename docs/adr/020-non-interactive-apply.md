# 020 — Run a whole pull, adoption included, by typed flag

Status: accepted. Amends ADR 019's consequence that `pull` always confirms, ADR 017's "Unattended
apply" paragraph, and ADR 016's adoption notes.

## Context

`pull` pauses three times on separate runs: an adoption proposal, an apply plan, and an acceptance
when no file changes. A fresh machine pays all three, one command at a time, and no script can pay any
of them. ADR 019 removed the equivalent pause for `push` and recorded, deliberately, that `pull` and
`sync` keep theirs because applying to local files and settings is a different decision with a
different blast radius.

That reasoning still holds for `push`'s inverse. What changed is the acceptance of its cost: the demo
we want is a fresh machine that changes shape in front of the operator — targets appearing, files
arriving, settings set — and a token re-entered between two of those steps is the one part of that
sequence that shows nothing.

## Decision

`dottie pull --non-interactive` performs the whole pull in the invocation that carries the flag: it
adopts the published targets, applies the files and settings, and accepts the floor, first use
included. It is a flag, not a setting. No configuration key, environment variable, preset field,
`targets mode` value or provider-supplied value can enable it, so every such run is authorized by the
invocation that performs it. Either form together with `--confirm` is a usage error, including the
explicit `--non-interactive=false`. `--non-interactive=false` alone is an ordinary reviewed run.

It skips the pauses, not the checks. Every verification of the published position, every adoption
check `targets add` performs, the three-way reconciliation and its conflict refusals, the `backup-only`
and missing-settings-backend refusals, the apply journal guard, the recovery of an interrupted apply,
and the exit-code contract all run exactly as before.

**The review is written before the first effect.** The complete review — each adopted target, each
file write, each setting, each skipped target — goes to standard error ahead of the configuration
write and the first file operation. A plan that names the run's effects is what the operator watches
stream past; it is not a report of what already happened, so the review lines use the present tense
and the past tense is reserved for the results on standard output.

**No delete, ever.** A plan containing any local delete is refused, after the plan has been printed.
The reasoning is authorization rather than unrecoverability: a write and a delete both keep a journal
preimage, but a delete's only check today is a person reading one line. A first pull cannot plan one
— with no base the reconciliation yields only unchanged, download, upload or conflict — so this costs
provisioning nothing.

**Adoption is the authority the flag spends.** The verified record chooses the new files targets,
which is exactly what AGENTS.md's "remote configuration cannot grant local path access" forbids a
record from doing by itself. It still cannot: the command carries the authorization. The record's
proposals are still bounded by the local containment policy — a root inside HOME or
XDG_CONFIG_HOME, no overlap with Dottie's own directories or an existing target, canonicalization,
and equality with the published portable root — and a settings target is adopted only when the
invocation names it with `--settings`, so the categories still come from the local catalog and the
command line. `sync` rejects the flag, because its push half composes a publication from the same
configuration, and one flag must not authorize a local apply and a remote publish.

**What replaces the cross-run token is a set of intra-run fences**, because a self-confirming run
cannot compare a token with an earlier one:

- the plan is composed against the *proposed* configuration and the preview is written before the
  adoption is committed, so `preparePullApply` returns an uncommitted proposal on this path;
- the adoption commit is a compare-and-set on the configuration token the plan was composed from, and
  the committed targets must equal the planned targets;
- the run takes the shared configuration lock, compares the token under it — the token the plan was
  composed from, or the token the adoption commit returned — and holds that lock through the apply and
  the acceptance, so a cooperating `targets` command cannot remove, retarget or re-mode a target
  mid-run. That fences Dottie against itself; an editor that rewrites `config.toml` outside the lock is
  not fenced, and because the lock is blocking a run whose configuration is already held waits for it
  rather than refusing;
- the accepted floor is re-inspected after the preview and before the first effect;
- the acceptance-only path replans after the preview and refuses if anything local moved.

None of these detects a provider head that moved during the run, and this ADR does not claim it does.

## Consequences

- Local-write authority is unchanged in kind and wider in reach: an account a machine pulls from can
  add files targets under that machine's HOME or XDG_CONFIG_HOME, and write their bytes, when that
  machine runs the flag. `docs/security.md` says so.
- First use is no longer interactive-only. ADR 019's claim in `docs/security.md` that a fresh pull
  "applies nothing and accepts no floor before `--confirm`" is amended to "before `--confirm`, or
  before the whole proposed run is written with `--non-interactive`".
- A refusal after the adoption commit can leave targets configured elsewhere unchanged. That is local,
  reversible with `targets remove`, and the message says so rather than claiming nothing was changed.
- `pull`'s exit code 3 has never meant "nothing was changed" in every path; an applied-but-not-accepted
  run returns it too. The new refusals state their own guarantee instead of inheriting that word.
- A skipped target is not necessarily provisionable by re-running: accepting the full observation
  makes that target's remote state the base, so a later missing local file reads as a local deletion
  and the follow-up needs a reviewed run.
- A file-set record that publishes no root carries nothing to compare against the local target, so an
  unattended run of one is taken at the configured path. That is disclosed, not guarded.

## Alternatives

**A configuration key, or `targets mode auto-apply` as the trigger.** Rejected for ADR 019's reasons: a
standing grant would have to survive configuration provenance, revocation and the question of which
future candidates it covers. `auto-apply` remains a stored mode no code path consumes.

**Adoption stays its own invocation, and only the apply is flag-authorized.** Rejected by the operator:
it cannot provision a fresh machine unattended, which is the whole point.

**First use stays interactive.** Rejected for the same reason; the flag authorizes the first floor as
it authorizes every later one.

**Allowing deletes.** Rejected: the only control on a delete is the person reading one line, and the
review is now written rather than read.

**Review, then redeem without a token.** Rejected: `pull` retains no review record, staging only
derives a proposal, so this would need new retained state keyed by floor revision and would re-fetch
every payload blob twice.

**Printing a token anyway.** Rejected for ADR 019's reason: the run consumes it.

**`/sync --non-interactive`.** Out of scope. One flag does not authorize both directions.
