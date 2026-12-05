# 022 — Use personal Spaces for sync between machines on one account

Status: accepted for a prototype, 2026-12-05. Not implemented. This amends the Spaces publication
contract in [ADR 021](021-many-vaults-and-storage-modes.md). Public vaults keep their existing contract.

## Decision

Use the Spaces beta for someone who wants to sync their own machines without publishing their dotfiles
in their public repository. The user trusts their PDS with the plaintext and trusts the other apps
they authorize not to share the space or rewrite the vault behind Dottie's back. If that trust is
misplaced, Dottie cannot keep the files private. Spaces is not encryption.

Dottie can ask whether the space is personal, but the beta’s
[`applyWrites` request](https://github.com/bluesky-social/atproto/blob/25646b66e8589f8b39b9e03bb2bd03143132a44d/lexicons/com/atproto/space/applyWrites.json)
cannot tell the PDS “commit only if it is **still** personal.” Another app can change
the policy after the check and before the write. Checking again can catch a change that is still in
effect; it cannot take back disclosed bytes or detect a change that was reversed. We accept that gap
for Spaces rather than wait for a new server API. We do not relax the checks the client *can* make.

## What a push means

Creating the space is a separate, explicit remote action. It creates a personal space under the
signed-in account; it does not upload a file. Record the intended locator locally before sending the
request. If the reply is lost, finding a personal space at that address does not prove we created it.
Keep the intent unresolved rather than adopting that space or creating another one on retry.

Before sending each blob and again before sending the records, check the account, grants, space and
personal policy against the reviewed destination. Refuse if a check fails or the destination has
changed. The upload itself uses the account's shared `com.atproto.repo.uploadBlob` endpoint. The
reference PDS won't serve a space-only blob through public sync merely because someone knows its CID.
The same bytes are public if a public record also references them. A rejected push can leave unattached
plaintext at the PDS that Dottie cannot delete. Settings sent inline reach the PDS even if the batch
fails. Dottie must not show candidate bytes from a failed or uncertain push.

For the first push, review a **proposal to create** the first snapshot and head, not a claim to have
verified an empty repo. Create both records in one `com.atproto.space.applyWrites` batch. Thereafter,
create the next numbered snapshot and update `head/self` in one batch. The first committed reference
to a new blob belongs to that snapshot. Uploading the bytes and committing the records are separate.

Suppose the laptop and desktop both start at snapshot 7. Both try to **create** snapshot 8. One wins;
the other's create fails, so its head update fails with it. The losing machine must pull and reconcile,
not retry at 9. This protects two Dottie writers following the same rule. It is not a check on the
whole repo revision or even on the old head: another app can replace the head without taking key 8.

A successful reply alone does not advance the local accepted position. Read back the authenticated
writer repo, verify the chain against the accepted position and match the exact retained publication.
After a lost reply, use that same evidence in a fresh process. If the outcome cannot be proved or the
policy no longer checks out, leave the attempt blocked. Do not report success or discard the evidence.

## What a pull can authorize

Verify the complete writer archive against its commit MAC and digest, then verify the Dottie chain
and each blob's CID and size before applying anything. A valid MAC proves neither which machine
wrote the records nor that the PDS served its latest revision. The usual path checks, settings
approvals, review, conflict handling and apply journal still apply.

**Permission to pull a directory is not permission to publish it to a different vault.** Publishing
eligibility must be an explicit local decision for that destination. If a Spaces pull would write
inside a target already selected for public push or sync, refuse before writing unless the user has
explicitly authorized that overlap. A different target name, a shared config, or `--non-interactive`
is not that authorization. Never put a Spaces vault in the public registry or fall back to a public
write when a Spaces operation fails.

## What to prove next

Start with two temporary homes, one personal space and one files target. Have both machines publish
from the same head and show that exactly one successor commits. Lose the winning reply and show that
readback identifies it without a second write. Change the policy between review and dispatch: check
that Dottie stops on a change it observes, and document the interval it cannot protect. Finally, try
a public push and sync after a Spaces pull and show that neither sends the private target without a
separate local grant. These are prototype tests, not claims about a deployed PDS; any live run needs
separate approval for a disposable account.
