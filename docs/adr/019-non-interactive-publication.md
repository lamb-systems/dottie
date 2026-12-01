# 019 — Publish without the token round trip, by typed flag

Status: accepted. Amended by ADR 020, which authorizes a `pull` to adopt, apply and accept in one
invocation when that invocation carries `--non-interactive`.

## Context

`push` prepares one retained proposal, prints its confirmation, and publishes nothing until that
confirmation is passed back with `--confirm`. The token proves that the reviewed candidate is the one
being submitted: it binds the accepted floor, the candidate record, the payload form and digest, the
review context and the drop set. Between two invocations it is also the only thing that detects a
changed candidate.

That round trip is the whole cost of an otherwise mechanical publish, and scripts cannot pay it.
Nothing else offers a way past it: `serve` is unimplemented and `auto-apply` is a stored mode no code
path consumes.

## Decision

`dottie push --non-interactive` publishes the candidate the same run prepared. It is a flag, not a
setting. No configuration key, environment variable, preset field or provider-supplied value can
enable it, so every such publication is authorized by the invocation that performs it.
`--non-interactive=false` alone is an ordinary review, and either form together with `--confirm` is a
usage error.

The order is explicit: select (the single unconsumed retained record for this binding, consumed records
ignored as on the review path), prepare, render the review to standard error, compare the retained
record's stored confirmation against the recomputed one and refuse if they differ, take the recomputed
confirmation as the run's confirmation, then submit. Consumption begins only after the review has been
written successfully, so an unwritable review publishes nothing.

What the run removes is the pause. What it keeps: the binding checks, the exact-revision fence, the
attempt lifecycle, attempted abandonment of a pre-submission failure, attempted retirement on a
definite rejection, the no-op short circuit, and the exit-code contract. The stale check `--confirm`
performs across two invocations cannot fire in one, because it compares a value with itself. That
guarantee is not replaced; the retained comparison above stands in its place, and it proves the bytes
match the stored proposal, not that a person reviewed them.

The confirmation is never printed. A token nothing can redeem is worse than no token: this run
consumes it. The reconciled candidate is named on standard output when the run finishes, so a log
that keeps only stdout still records what was published.

## Consequences

- Publication authority is unchanged: the authenticated account session. Nothing here grants a new
  identity, target, path or scope.
- The blast radius of a mistake is a publication, not a local write. `pull` and `sync` still confirm,
  and both reject the flag, so no local file or setting is applied without review.
- A definite rejection and an ambiguous submission stay distinct. A rejection retires the attempt and
  permits a fresh proposal on the next run; it does not guarantee publication, because a competing head
  can still require reconciliation. An ambiguous submission stays active and blocks a new submission,
  which is correct and is the one case where stopping is the answer.
- A no-op returns before the active-attempt check, so an unresolved attempt plus local files restored
  to the accepted floor reports `no-op` rather than the unresolved hint. This predates the decision,
  applies to the review path too, and means a `no-op` neither resolves nor rules out such an attempt.
- Process-death coverage for push is untested. The only kill harness covers apply; push tests inject
  returned errors. Until a push-specific harness exists, this window is disclosed rather than claimed.

## Deferred

A standing local default is not part of this decision. Before one could exist it would need the grant
bound to the configuration snapshot the review used, config provenance that symlinks and target-space
writes cannot influence, an explicit second decision before a `pull` adoption joins it, revocation that
the token can detect, a name that does not read as "the terminal is non-interactive", and a rule for
which future candidates such a grant covers. `defaults.non_interactive` is not a recognized key, and
unknown keys fail the whole configuration load rather than doing nothing.

## Alternatives

**A configuration key.** Rejected for now for the reasons above. The material difference between a flag
and a key is where the bypass is granted: the invocation must carry a flag, so a configuration file
cannot enable one.

**Printing the token anyway.** Rejected: the same run consumes it, so it can never be presented later.

**`--yes-publish`.** A better name for the permission, and a preference rather than a blocker; the help
text names what the flag authorizes.

**Auto-confirming after a pull or sync.** Rejected: those paths write local files and settings, which is
a different decision with a different threat model.
