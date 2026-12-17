package cli

import (
	"context"
	"crypto/sha256"
	"encoding/binary"
	"errors"
	"fmt"
	"strings"

	urfave "github.com/urfave/cli/v3"

	"github.com/lamb-systems/dottie/internal/config"
	"github.com/lamb-systems/dottie/internal/model"
	"github.com/lamb-systems/dottie/internal/publication"
	"github.com/lamb-systems/dottie/internal/publicationstate"
	"github.com/lamb-systems/dottie/internal/remote/atproto"
	"github.com/lamb-systems/dottie/internal/service"
)

func pullApplyRemoteFailure(label string, err error) error {
	if errors.Is(err, publication.ErrFileSetPayload) {
		return urfave.Exit(
			label+" refused: the provider position carries a file-set publication that this build cannot apply; nothing was changed",
			3,
		)
	}
	if errors.Is(err, errPullApplySnapshotMoved) || errors.Is(err, errPullApplySnapshotUnavailable) ||
		errors.Is(err, atproto.ErrAmbiguousTransport) ||
		errors.Is(err, atproto.ErrRevisionMoving) {
		return urfave.Exit(
			label+" is indeterminate: the provider position changed or was unavailable while the apply plan was composed; re-run dottie "+label,
			4,
		)
	}
	return urfave.Exit(
		label+" refused: the provider payload for the validated position cannot be read; nothing was changed",
		3,
	)
}

func pullApplyRefusal(command *urfave.Command, label string, err error) error {
	var refusal publicationStageRefusal
	if errors.As(err, &refusal) {
		if refusal.Reason() == "backup_only" {
			return urfave.Exit(
				label+" refused: the effective selection is backup-only; apply never writes or deletes local files for that selection; nothing was changed",
				3,
			)
		}
		writePublicationApplyConflicts(command, err)
		return urfave.Exit(
			label+" refused: the apply plan is unusable ("+escapeField(
				refusal.Stage()+"/"+refusal.Reason(),
			)+"); nothing was changed",
			3,
		)
	}
	return urfave.Exit(label+" refused: the apply plan is unusable; nothing was changed", 3)
}

func pullAcceptStagingFailure(label string, err error) error {
	var refusal publicationStageRefusal
	if errors.As(err, &refusal) {
		if refusal.Reason() == "revision_moved" {
			return urfave.Exit(
				label+" refused: the accepted floor changed after the apply plan was prepared; re-run dottie "+label,
				3,
			)
		}
		return urfave.Exit(
			label+" refused: the applied material cannot be staged for accept ("+escapeField(
				refusal.Stage()+"/"+refusal.Reason(),
			)+"); nothing was changed",
			3,
		)
	}
	return urfave.Exit(label+" refused: the applied material cannot be staged for accept; nothing was changed", 3)
}

func pullAcceptPositionStagingFailure(label string, adopted bool, err error) error {
	unchanged := "; nothing was changed"
	if adopted {
		unchanged = "; the adopted target was saved and nothing else was applied"
	}
	var refusal publicationStageRefusal
	if errors.As(err, &refusal) {
		if refusal.Reason() == "revision_moved" {
			return urfave.Exit(
				label+" refused: the accepted floor changed after the reconciliation was prepared; re-run dottie "+label,
				3,
			)
		}
		return urfave.Exit(
			label+" refused: the verified position cannot be staged for acceptance ("+escapeField(
				refusal.Stage()+"/"+refusal.Reason(),
			)+")"+unchanged,
			3,
		)
	}
	return urfave.Exit(
		label+" refused: the verified position cannot be staged for acceptance"+unchanged,
		3,
	)
}

func pullAcceptPositionFailure(command *urfave.Command, output string, err error) error {
	var refusal publicationStageRefusal
	detail := "accept"
	if errors.As(err, &refusal) {
		detail = refusal.Stage() + "/" + refusal.Reason()
	}
	output += "pull: not accepted (" + escapeField(detail) + ")\n"
	if writeErr := writeCommandOutput(command, output); writeErr != nil {
		return writeErr
	}
	unproven := errors.Is(err, context.Canceled) || errors.Is(err, context.DeadlineExceeded)
	var storeFailure *publicationstate.Error
	if errors.As(err, &storeFailure) && errors.Is(storeFailure.Class(), publicationstate.ErrStorage) {
		unproven = true
	}
	if unproven {
		return urfave.Exit(
			"pull did not complete: the accepted floor is not confirmed ("+escapeField(
				detail,
			)+"); re-run dottie pull",
			4,
		)
	}
	return urfave.Exit(
		"pull did not complete: the accepted floor is unchanged ("+escapeField(detail)+"); re-run dottie pull",
		3,
	)
}

func pullAcceptFailure(command *urfave.Command, label, output string, err error) error {
	var refusal publicationStageRefusal
	detail := "accept"
	if errors.As(err, &refusal) {
		detail = refusal.Stage() + "/" + refusal.Reason()
	}
	output += label + ": applied but not accepted (" + escapeField(detail) + ")\n"
	if writeErr := writeCommandOutput(command, output); writeErr != nil {
		return writeErr
	}
	unproven := errors.Is(err, context.Canceled) || errors.Is(err, context.DeadlineExceeded)
	var storeFailure *publicationstate.Error
	if errors.As(err, &storeFailure) && errors.Is(storeFailure.Class(), publicationstate.ErrStorage) {
		unproven = true
	}
	if unproven {
		return urfave.Exit(
			label+" did not complete: the apply finished but the accepted floor is not confirmed ("+escapeField(
				detail,
			)+"); re-run dottie "+label,
			4,
		)
	}
	return urfave.Exit(
		label+" did not complete: the apply finished but the accepted floor is unchanged ("+escapeField(
			detail,
		)+"); re-run dottie "+label,
		3,
	)
}

func pullApplyFailure(command *urfave.Command, label, output string, err error) error {
	if writeErr := writeCommandOutput(command, output); writeErr != nil {
		return writeErr
	}
	var refusal publicationStageRefusal
	var blocked *publicationstate.JournalBlockedError
	switch {
	case errors.As(err, &refusal) && refusal.Reason() == "backup_only":
		return urfave.Exit(
			label+" refused: the effective selection is backup-only; apply never writes or deletes local files for that selection; nothing was changed",
			3,
		)
	case errors.As(err, &refusal) && (refusal.Stage() == "apply-mutate" || refusal.Stage() == "apply-observation"):
		return urfave.Exit(
			label+" did not complete: the apply is indeterminate ("+escapeField(
				refusal.Stage()+"/"+refusal.Reason(),
			)+"); re-run dottie "+label+" to resolve the journal",
			4,
		)
	case errors.As(err, &refusal):
		writePublicationApplyConflicts(command, err)
		return urfave.Exit(
			label+" refused: the apply was refused ("+escapeField(
				refusal.Stage()+"/"+refusal.Reason(),
			)+"); nothing was changed",
			3,
		)
	case errors.As(err, &blocked):
		return urfave.Exit(
			label+" refused: an earlier apply journal entry still blocks this apply; nothing was changed",
			3,
		)
	}
	var storeFailure publicationStoreFailure
	if errors.As(err, &storeFailure) {
		return urfave.Exit(
			label+" refused: the apply journal cannot be used ("+escapeField(
				string(storeFailure.Reason()),
			)+"); nothing was changed",
			3,
		)
	}
	if errors.Is(err, service.ErrPublicationApply) {
		return urfave.Exit(label+" refused: the apply was refused; nothing was changed", 3)
	}
	return urfave.Exit(label+" did not complete: the apply result is indeterminate; re-run dottie "+label, 4)
}

func renderPullApplyPlan(plan service.PublicationApplyPlan) string {
	var output strings.Builder
	fmt.Fprintf(&output, "apply: changes=%d unchanged=%d\n", plan.Changes, len(plan.Entries)-plan.Changes)
	targets := publicationApplyPlanTargets(plan)
	for _, entry := range plan.Entries {
		prefix := ""
		if targets > 1 {
			prefix = escapeField(entry.TargetID) + " "
		}
		switch entry.Operation {
		case service.PublicationApplyWrite:
			fmt.Fprintf(&output, "apply: write %s%s size=%d\n", prefix, escapeField(entry.Path), entry.Size)
		case service.PublicationApplyMkdir:
			fmt.Fprintf(&output, "apply: mkdir %s%s\n", prefix, escapeField(entry.Path))
		case service.PublicationApplyDelete:
			fmt.Fprintf(&output, "apply: delete %s%s\n", prefix, escapeField(entry.Path))
		case service.PublicationApplyUnchanged:
		}
	}
	return output.String()
}

func publicationApplyPlanTargets(plan service.PublicationApplyPlan) int {
	seen := make(map[string]struct{}, len(plan.Entries))
	for _, entry := range plan.Entries {
		seen[entry.TargetID] = struct{}{}
	}
	return len(seen)
}

func renderPullAcceptPosition(plan service.PublicationApplyPlan, material pullApplyMaterial) string {
	return fmt.Sprintf(
		"pull: reconciled changes=0 unchanged=%d; the published position sequence=%d can be adopted without writing files\n",
		len(plan.Entries)-plan.Changes,
		material.Sequence,
	)
}

func renderPullApplyReport(report service.PublicationApplyReport) string {
	return fmt.Sprintf(
		"pull: applied changes=%d unchanged=%d bytes=%d\n",
		report.Applied,
		report.Unchanged,
		report.BytesWritten,
	)
}

type pullApplyTargetBinding struct {
	TargetID          string
	Root              model.FileRoot
	Configuration     config.Token
	SelectionRevision uint64
	ApprovalRevision  uint64
}

func writePullApplyTargetBinding(digest hashWriter, target pullApplyTargetBinding) {
	writeField := func(value string) {
		var length [4]byte
		binary.BigEndian.PutUint32(length[:], uint32(len(value)))
		_, _ = digest.Write(length[:])
		_, _ = digest.Write([]byte(value))
	}
	_, _ = digest.Write([]byte{2})
	_, _ = digest.Write(target.Configuration[:])
	var scratch [8]byte
	binary.BigEndian.PutUint64(scratch[:], target.SelectionRevision)
	_, _ = digest.Write(scratch[:])
	binary.BigEndian.PutUint64(scratch[:], target.ApprovalRevision)
	_, _ = digest.Write(scratch[:])
	if target.TargetID == "" {
		_, _ = digest.Write([]byte{0})
		return
	}
	_, _ = digest.Write([]byte{1})
	writeField(target.TargetID)
	writeField(string(target.Root.Base))
	writeField(target.Root.Path)
	writeField(string(target.Root.Kind))
}

type hashWriter interface {
	Write([]byte) (int, error)
}

func pullApplyConfirmationToken(
	binding publicationstate.Binding,
	plan [32]byte,
	stateToken [32]byte,
	observationDigest [32]byte,
	target pullApplyTargetBinding,
) [32]byte {
	digest := sha256.New()
	var length [4]byte
	writeField := func(value string) {
		binary.BigEndian.PutUint32(length[:], uint32(len(value)))
		_, _ = digest.Write(length[:])
		_, _ = digest.Write([]byte(value))
	}
	writeField("dottie/pull-apply/v2")
	writeField(binding.AccountDID)
	writeField(string(binding.Backend))
	writeField(binding.Repository)
	_, _ = digest.Write(binding.Vault[:])
	if binding.KeyLayout != publication.KeyLayoutOriginal {
		writeField(string(binding.KeyLayout))
	}
	_, _ = digest.Write(plan[:])
	_, _ = digest.Write(stateToken[:])
	_, _ = digest.Write(observationDigest[:])
	writePullApplyTargetBinding(digest, target)
	var token [32]byte
	copy(token[:], digest.Sum(nil))
	return token
}

func pullAcceptPositionConfirmationToken(
	binding publicationstate.Binding,
	floorRevision uint64,
	present bool,
	recordCID []byte,
	sequence uint64,
	observationDigest [32]byte,
	target pullApplyTargetBinding,
) [32]byte {
	digest := sha256.New()
	var length [4]byte
	writeField := func(value string) {
		binary.BigEndian.PutUint32(length[:], uint32(len(value)))
		_, _ = digest.Write(length[:])
		_, _ = digest.Write([]byte(value))
	}
	var scratch [8]byte
	writeField("dottie/pull-accept-position/v1")
	writeField(binding.AccountDID)
	writeField(string(binding.Backend))
	writeField(binding.Repository)
	_, _ = digest.Write(binding.Vault[:])
	if binding.KeyLayout != publication.KeyLayoutOriginal {
		writeField(string(binding.KeyLayout))
	}
	binary.BigEndian.PutUint64(scratch[:], floorRevision)
	_, _ = digest.Write(scratch[:])
	if present {
		_, _ = digest.Write([]byte{1})
	} else {
		_, _ = digest.Write([]byte{0})
	}
	binary.BigEndian.PutUint32(length[:], uint32(len(recordCID)))
	_, _ = digest.Write(length[:])
	_, _ = digest.Write(recordCID)
	binary.BigEndian.PutUint64(scratch[:], sequence)
	_, _ = digest.Write(scratch[:])
	_, _ = digest.Write(observationDigest[:])
	writePullApplyTargetBinding(digest, target)
	var token [32]byte
	copy(token[:], digest.Sum(nil))
	return token
}

func pullAdoptionConfirmationToken(
	binding publicationstate.Binding,
	floorRevision uint64,
	present bool,
	recordCID []byte,
	sequence uint64,
	adoption *pullApplyTargetAdoption,
) [32]byte {
	digest := sha256.New()
	var length [4]byte
	writeField := func(value string) {
		binary.BigEndian.PutUint32(length[:], uint32(len(value)))
		_, _ = digest.Write(length[:])
		_, _ = digest.Write([]byte(value))
	}
	var scratch [8]byte
	writeField("dottie/pull-adopt/v1")
	writeField(binding.AccountDID)
	writeField(string(binding.Backend))
	writeField(binding.Repository)
	_, _ = digest.Write(binding.Vault[:])
	if binding.KeyLayout != publication.KeyLayoutOriginal {
		writeField(string(binding.KeyLayout))
	}
	binary.BigEndian.PutUint64(scratch[:], floorRevision)
	_, _ = digest.Write(scratch[:])
	if present {
		_, _ = digest.Write([]byte{1})
	} else {
		_, _ = digest.Write([]byte{0})
	}
	binary.BigEndian.PutUint32(length[:], uint32(len(recordCID)))
	_, _ = digest.Write(length[:])
	_, _ = digest.Write(recordCID)
	binary.BigEndian.PutUint64(scratch[:], sequence)
	_, _ = digest.Write(scratch[:])
	_, _ = digest.Write(adoption.ConfigToken[:])
	for _, target := range adoption.Targets {
		writeField(target.ID)
		writeField(string(target.Source))
		writeField(string(target.Mode))
		if target.Root != nil {
			_, _ = digest.Write([]byte{1})
			writeField(string(target.Root.Base))
			writeField(target.Root.Path)
			writeField(string(target.Root.Kind))
		} else {
			_, _ = digest.Write([]byte{0})
		}
		if target.GNOMEPolicy != nil {
			_, _ = digest.Write([]byte{1})
			writeField(string(target.GNOMEPolicy.Approval))
			writeField(strings.Join(target.GNOMEPolicy.Categories, ","))
			binary.BigEndian.PutUint64(scratch[:], uint64(target.GNOMEPolicy.MatrixVersion))
			_, _ = digest.Write(scratch[:])
			writeField(target.GNOMEPolicy.KeyDigest)
		} else {
			_, _ = digest.Write([]byte{0})
		}
	}
	var token [32]byte
	copy(token[:], digest.Sum(nil))
	return token
}
