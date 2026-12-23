package service

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/binary"
	"encoding/hex"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"reflect"
	"slices"
	"sort"
	"strings"
	"syscall"

	"github.com/lamb-systems/dottie/internal/config"
	"github.com/lamb-systems/dottie/internal/model"
	"github.com/lamb-systems/dottie/internal/publication"
	"github.com/lamb-systems/dottie/internal/publicationstate"
	"github.com/lamb-systems/dottie/internal/source/files"
	"github.com/lamb-systems/dottie/internal/source/gnome/matrix"
	"github.com/lamb-systems/dottie/internal/syncengine"
)

var ErrPublicationApply = errors.New("publication apply refused")

var errPublicationApplyAnchor = errors.New("apply anchor identity changed")

const (
	publicationApplyWriteOperation               = "apply"
	publicationApplyDeleteOperation              = "delete"
	publicationApplyDefaultFileMode  os.FileMode = 0o600
	publicationApplySharedFileMode   os.FileMode = 0o644
	publicationApplyMaxObservedBytes int64       = 8 << 20

	publicationApplyConflictBothModified     = "both-modified"
	publicationApplyConflictDeletedVsChanged = "deleted-vs-changed"
)

func publicationApplySupportedMode(mode uint32) (os.FileMode, bool) {
	fileMode := os.FileMode(mode)
	switch fileMode {
	case publicationApplyDefaultFileMode, publicationApplySharedFileMode:
		return fileMode, true
	default:
		return 0, false
	}
}

type publicationApplyHookStage string

const (
	publicationApplyHookJournaled publicationApplyHookStage = "journaled"
	publicationApplyHookMutated   publicationApplyHookStage = "mutated"
	publicationApplyHookCompleted publicationApplyHookStage = "completed"
)

var publicationApplyStageHook func(publicationApplyHookStage)

func publicationApplyStageReached(stage publicationApplyHookStage) {
	if publicationApplyStageHook != nil {
		publicationApplyStageHook(stage)
	}
}

const (
	publicationApplyStageInput       publicationReconciliationStage = "apply"
	publicationApplyStageResolve     publicationReconciliationStage = "apply-resolve"
	publicationApplyStagePlan        publicationReconciliationStage = "apply-plan"
	publicationApplyStageObserve     publicationReconciliationStage = "apply-observe"
	publicationApplyStageMutate      publicationReconciliationStage = "apply-mutate"
	publicationApplyStageObservation publicationReconciliationStage = "apply-observation"

	publicationApplyReasonRequestInvalid    publicationReconciliationReason = "request_invalid"
	publicationApplyReasonSnapshotInvalid   publicationReconciliationReason = "snapshot_invalid"
	publicationApplyReasonCanceled          publicationReconciliationReason = "canceled"
	publicationApplyReasonJournal           publicationReconciliationReason = "journal_unavailable"
	publicationApplyReasonLease             publicationReconciliationReason = "apply_lease_held"
	publicationApplyReasonUnobserved        publicationReconciliationReason = "journal_unobserved"
	publicationApplyReasonIndeterminate     publicationReconciliationReason = "journal_indeterminate"
	publicationApplyReasonTargetUnsupported publicationReconciliationReason = "target_unsupported"
	publicationApplyReasonUntracked         publicationReconciliationReason = "untracked_projection"
	publicationApplyReasonCaptureIncomplete publicationReconciliationReason = "capture_incomplete"
	publicationApplyReasonBounds            publicationReconciliationReason = "bounds_exceeded"
	publicationApplyReasonPlanUnresolved    publicationReconciliationReason = "plan_unresolved"
	publicationApplyReasonPlanBinding       publicationReconciliationReason = "plan_binding"
	publicationApplyReasonPlanReconcile     publicationReconciliationReason = "plan_reconcile"
	publicationApplyReasonPlanPreview       publicationReconciliationReason = "plan_preview"
	publicationApplyReasonPlanIncomplete    publicationReconciliationReason = "plan_preview_incomplete"
	publicationApplyReasonPlanConflict      publicationReconciliationReason = "plan_conflict"
	publicationApplyReasonConfirmation      publicationReconciliationReason = "confirmation_mismatch"
	publicationApplyReasonRoot              publicationReconciliationReason = "root_mismatch"
	publicationApplyReasonContainment       publicationReconciliationReason = "containment_refused"
	publicationApplyReasonParent            publicationReconciliationReason = "missing_parent"
	publicationApplyReasonUnreadable        publicationReconciliationReason = "destination_unreadable"
	publicationApplyReasonPreimage          publicationReconciliationReason = "preimage_changed"
	publicationApplyReasonOversized         publicationReconciliationReason = "oversized"
	publicationApplyReasonModeUnsupported   publicationReconciliationReason = "mode_unsupported"
	publicationApplyReasonBackupOnly        publicationReconciliationReason = "backup_only"
	publicationApplyReasonMutation          publicationReconciliationReason = "mutation_failed"
)

type publicationApplyError struct {
	stage        publicationReconciliationStage
	reason       publicationReconciliationReason
	detail       string
	entry        int64
	cancellation error
	conflicts    []PublicationApplyConflict
}

func (e *publicationApplyError) Error() string {
	message := "publication apply: " + string(e.stage) + "/" + string(e.reason)
	if e.detail != "" {
		message += ": " + e.detail
	}
	if e.entry != 0 {
		return fmt.Sprintf("%s: journal entry %d", message, e.entry)
	}
	return message
}

func (e *publicationApplyError) Is(target error) bool {
	return target == ErrPublicationApply || (target != nil && target == e.cancellation)
}

func (e *publicationApplyError) Stage() string  { return string(e.stage) }
func (e *publicationApplyError) Reason() string { return string(e.reason) }

func (e *publicationApplyError) Conflicts() []PublicationApplyConflict { return e.conflicts }

type PublicationApplyPhase string
type PublicationApplyOperation string

const (
	PublicationApplyJournaled PublicationApplyPhase = "journaled"
	PublicationApplyMutated   PublicationApplyPhase = "mutated"
)

const (
	PublicationApplyWrite     PublicationApplyOperation = "write"
	PublicationApplyDelete    PublicationApplyOperation = "delete"
	PublicationApplyMkdir     PublicationApplyOperation = "mkdir"
	PublicationApplyUnchanged PublicationApplyOperation = "unchanged"
)

type PublicationApplyRequest struct {
	Journal         *publicationstate.Journal
	Settings        syncengine.SettingsBackend
	Vault           [32]byte
	FloorRevision   uint64
	Configuration   config.Config
	BaseSnapshot    model.Snapshot
	RemoteSnapshot  model.Snapshot
	Roots           map[string]string
	Local           *PublicationLocalContext
	FileSystem      files.ApplyFileSystem
	Barrier         func(PublicationApplyPhase, publicationstate.JournalEntry) error
	ExpectedPlan    [32]byte
	ApplyRemoteOnly bool
	FileSetTargets  []string
}

type PublicationApplyPlan struct {
	Entries []PublicationApplyPlanEntry
	Changes int
	Digest  [32]byte
}

type PublicationApplyPlanEntry struct {
	TargetID  string
	Path      string
	Operation PublicationApplyOperation
	Size      uint64
}

type PublicationApplyConflict struct {
	TargetID string
	Path     string
	Shape    string
}

type PublicationApplyEntry struct {
	TargetID  string
	Path      string
	Operation PublicationApplyOperation
	Journal   int64
	State     publicationstate.JournalState
	Digest    [32]byte
	Size      uint64
	Mode      uint32
	Backup    *[32]byte
}

type PublicationApplyReport struct {
	Entries      []PublicationApplyEntry
	Applied      int
	Unchanged    int
	BytesWritten uint64
	Stopped      *PublicationApplyEntry
}

type publicationApplyCapturedPreimage struct {
	present bool
	digest  [32]byte
	mode    uint32
}

type publicationApplyOperation struct {
	targetID         string
	root             string
	key              string
	path             string
	kind             PublicationApplyOperation
	journalOperation string
	content          []byte
	mode             os.FileMode
	post             publicationstate.ObservedFile
	captured         publicationApplyCapturedPreimage
	anchor           publicationstate.JournalAnchor
	destinationDir   string
	destinationPath  string
	fileSet          bool
	lenientParents   bool
}

type publicationApplyBoundFileSystem struct {
	files.ApplyFileSystem

	anchor publicationstate.JournalAnchor
}

func (bound publicationApplyBoundFileSystem) OpenRoot(path string) (files.ApplyRoot, error) {
	if path != bound.anchor.Path {
		return nil, errPublicationApplyAnchor
	}
	root, err := bound.ApplyFileSystem.OpenRoot(path)
	if err != nil {
		return nil, err
	}
	info, err := root.Lstat(".")
	if err != nil || !info.IsDir() {
		_ = root.Close()
		if err != nil {
			return nil, err
		}
		return nil, errPublicationApplyAnchor
	}
	stat, ok := info.Sys().(*syscall.Stat_t)
	if !ok || int64(stat.Dev) != bound.anchor.Device || int64(stat.Ino) != bound.anchor.Inode {
		_ = root.Close()
		return nil, errPublicationApplyAnchor
	}
	return root, nil
}

func ApplyPublication(ctx context.Context, request PublicationApplyRequest) (PublicationApplyReport, error) {
	report := PublicationApplyReport{Entries: make([]PublicationApplyEntry, 0)}
	if err := validatePublicationApplyRequest(ctx, request); err != nil {
		return report, err
	}
	fileSystem := request.FileSystem
	if fileSystem == nil {
		fileSystem = files.DefaultApplyFileSystem()
	}
	lease, err := request.Journal.AcquireApplyLease(ctx)
	if err != nil {
		reason := publicationApplyReasonJournal
		if errors.Is(err, publicationstate.ErrLocked) {
			reason = publicationApplyReasonLease
		}
		return report, publicationApplyFailure(ctx, publicationApplyStageInput, reason, err)
	}
	defer func() { _ = lease.Close() }()

	resolutions, err := resolvePublicationApplyJournal(ctx, request.Journal, fileSystem)
	if err != nil {
		return report, publicationApplyFailure(ctx, publicationApplyStageResolve, publicationApplyReasonJournal, err)
	}
	for _, resolution := range resolutions {
		switch resolution.Outcome {
		case publicationstate.JournalOutcomeUnobserved:
			return report, &publicationApplyError{
				stage:  publicationApplyStageResolve,
				reason: publicationApplyReasonUnobserved,
				entry:  resolution.Entry,
			}
		case publicationstate.JournalOutcomeIndeterminate:
			return report, &publicationApplyError{
				stage:  publicationApplyStageResolve,
				reason: publicationApplyReasonIndeterminate,
				entry:  resolution.Entry,
			}
		case publicationstate.JournalOutcomeApplied,
			publicationstate.JournalOutcomeFailed,
			publicationstate.JournalOutcomeRolledBack,
			publicationstate.JournalOutcomeRollbackPending:
			continue
		}
	}
	settingsResolutions, err := resolvePublicationSettingsJournal(ctx, request.Journal, request.Settings)
	if err != nil {
		return report, publicationApplyFailure(ctx, publicationApplyStageResolve, publicationApplyReasonJournal, err)
	}
	for _, resolution := range settingsResolutions {
		switch resolution.Outcome {
		case publicationstate.JournalOutcomeUnobserved:
			return report, &publicationApplyError{
				stage:  publicationApplyStageResolve,
				reason: publicationApplyReasonUnobserved,
				entry:  resolution.Entry,
			}
		case publicationstate.JournalOutcomeIndeterminate:
			return report, &publicationApplyError{
				stage:  publicationApplyStageResolve,
				reason: publicationApplyReasonIndeterminate,
				entry:  resolution.Entry,
			}
		case publicationstate.JournalOutcomeApplied,
			publicationstate.JournalOutcomeFailed,
			publicationstate.JournalOutcomeRolledBack,
			publicationstate.JournalOutcomeRollbackPending:
			continue
		}
	}
	if err := request.Journal.CheckAdmission(ctx, request.FloorRevision); err != nil {
		return report, err
	}

	operations, err := planPublicationApply(ctx, request, fileSystem)
	if err != nil {
		return report, err
	}
	if request.ExpectedPlan != ([32]byte{}) && publicationApplyPlanDigest(operations) != request.ExpectedPlan {
		return report, publicationApplyFailure(ctx, publicationApplyStagePlan, publicationApplyReasonConfirmation, nil)
	}
	for _, operation := range operations {
		if err := ctx.Err(); err != nil {
			return report, publicationApplyFailure(ctx, publicationApplyStageInput, publicationApplyReasonCanceled, err)
		}
		entry, applyErr := applyPublicationOperation(ctx, request, fileSystem, operation)
		if applyErr != nil {
			stopped := entry
			report.Stopped = &stopped
			return report, applyErr
		}
		report.Entries = append(report.Entries, entry)
		if entry.Operation == PublicationApplyUnchanged {
			report.Unchanged++
			continue
		}
		report.Applied++
		report.BytesWritten += entry.Size
	}
	return report, nil
}

func PlanPublicationApply(ctx context.Context, request PublicationApplyRequest) (PublicationApplyPlan, error) {
	plan := PublicationApplyPlan{Entries: make([]PublicationApplyPlanEntry, 0)}
	if err := validatePublicationApplyPlanRequest(ctx, request); err != nil {
		return plan, err
	}
	fileSystem := request.FileSystem
	if fileSystem == nil {
		fileSystem = files.DefaultApplyFileSystem()
	}
	operations, err := planPublicationApply(ctx, request, fileSystem)
	if err != nil {
		return plan, err
	}
	plan.Digest = publicationApplyPlanDigest(operations)
	for _, operation := range operations {
		plan.Entries = append(plan.Entries, PublicationApplyPlanEntry{
			TargetID: operation.targetID, Path: operation.path, Operation: operation.kind, Size: operation.post.Size,
		})
		if operation.kind != PublicationApplyUnchanged {
			plan.Changes++
		}
	}
	return plan, nil
}

func publicationApplyPlanDigest(operations []publicationApplyOperation) [32]byte {
	digest := sha256.New()
	var scratch [8]byte
	writeField := func(value string) {
		binary.BigEndian.PutUint64(scratch[:], uint64(len(value)))
		_, _ = digest.Write(scratch[:])
		_, _ = digest.Write([]byte(value))
	}
	for _, operation := range operations {
		writeField(operation.targetID)
		writeField(operation.path)
		writeField(string(operation.kind))
		_, _ = digest.Write(operation.post.Digest[:])
		binary.BigEndian.PutUint64(scratch[:], operation.post.Size)
		_, _ = digest.Write(scratch[:])
		var postMode [4]byte
		binary.BigEndian.PutUint32(postMode[:], operation.post.Mode)
		_, _ = digest.Write(postMode[:])
		if operation.captured.present {
			_, _ = digest.Write([]byte{1})
			_, _ = digest.Write(operation.captured.digest[:])
			var mode [4]byte
			binary.BigEndian.PutUint32(mode[:], operation.captured.mode)
			_, _ = digest.Write(mode[:])
		} else {
			_, _ = digest.Write([]byte{0})
		}
	}
	var result [32]byte
	copy(result[:], digest.Sum(nil))
	return result
}

func validatePublicationApplyRequest(ctx context.Context, request PublicationApplyRequest) error {
	if request.Journal == nil {
		return publicationApplyFailure(ctx, publicationApplyStageInput, publicationApplyReasonRequestInvalid, nil)
	}
	return validatePublicationApplyPlanRequest(ctx, request)
}

func validatePublicationApplyPlanRequest(ctx context.Context, request PublicationApplyRequest) error {
	if ctx == nil || request.Local == nil || len(request.Configuration.Targets) == 0 || request.Roots == nil {
		return publicationApplyFailure(ctx, publicationApplyStageInput, publicationApplyReasonRequestInvalid, nil)
	}
	if request.Vault == ([32]byte{}) {
		return publicationApplyFailure(ctx, publicationApplyStageInput, publicationApplyReasonRequestInvalid, nil)
	}
	if request.Configuration.Version != config.Version || request.Configuration.Validate() != nil {
		return publicationApplyFailure(ctx, publicationApplyStageInput, publicationApplyReasonRequestInvalid, nil)
	}
	if request.BaseSnapshot.Validate() != nil || request.RemoteSnapshot.Validate() != nil {
		return publicationApplyFailure(ctx, publicationApplyStageInput, publicationApplyReasonSnapshotInvalid, nil)
	}
	if len(request.Configuration.Targets) > publicationSelectionMaxTargets {
		return publicationApplyFailure(ctx, publicationApplyStageInput, publicationApplyReasonBounds, nil)
	}
	fileSet := make(map[string]struct{}, len(request.FileSetTargets))
	for _, targetID := range request.FileSetTargets {
		if targetID == "" {
			return publicationApplyFailure(ctx, publicationApplyStageInput, publicationApplyReasonRequestInvalid, nil)
		}
		if _, duplicate := fileSet[targetID]; duplicate {
			return publicationApplyFailure(ctx, publicationApplyStageInput, publicationApplyReasonRequestInvalid, nil)
		}
		fileSet[targetID] = struct{}{}
	}
	if err := ctx.Err(); err != nil {
		return publicationApplyFailure(ctx, publicationApplyStageInput, publicationApplyReasonCanceled, err)
	}
	return nil
}

func (request PublicationApplyRequest) fileSetTarget(targetID string) bool {
	return slices.Contains(request.FileSetTargets, targetID)
}

func publicationApplyPublishedTarget(snapshot model.Snapshot, targetID string) (model.Target, bool) {
	for _, target := range snapshot.Targets {
		if target.ID == targetID {
			return target, true
		}
	}
	return model.Target{}, false
}

func publicationSnapshotPortableEntries(snapshot model.Snapshot, portable model.Target) ([]model.Entry, bool) {
	for _, target := range snapshot.Targets {
		if !reflect.DeepEqual(target, portable) {
			continue
		}
		entries := make([]model.Entry, 0)
		for _, entry := range snapshot.Entries {
			if entry.TargetID == portable.ID {
				entries = append(entries, entry)
			}
		}
		return entries, true
	}
	return nil, false
}

func planPublicationApply(
	ctx context.Context,
	request PublicationApplyRequest,
	fileSystem files.ApplyFileSystem,
) ([]publicationApplyOperation, error) {
	targets := append([]config.Target(nil), request.Configuration.Targets...)
	sort.Slice(targets, func(left, right int) bool { return targets[left].ID < targets[right].ID })
	operations := make([]publicationApplyOperation, 0)
	for _, target := range targets {
		if err := ctx.Err(); err != nil {
			return nil, publicationApplyFailure(ctx, publicationApplyStagePlan, publicationApplyReasonCanceled, err)
		}
		published, ok := publicationApplyPublishedTarget(request.RemoteSnapshot, target.ID)
		if !ok {
			continue
		}
		portable, err := target.Model()
		if err != nil {
			return nil, publicationApplyFailure(
				ctx,
				publicationApplyStagePlan,
				publicationApplyReasonTargetUnsupported,
				nil,
			)
		}
		if !reflect.DeepEqual(portable, published) {
			return nil, publicationApplyFailure(ctx, publicationApplyStagePlan, publicationApplyReasonRoot, nil)
		}
		if target.Source != model.SourceFiles {
			continue
		}
		if target.Root == nil {
			return nil, publicationApplyFailure(
				ctx,
				publicationApplyStagePlan,
				publicationApplyReasonTargetUnsupported,
				nil,
			)
		}
		selection, err := selectPublicationTarget(ctx, request.Local, request.Configuration, target.ID, published)
		if err != nil {
			return nil, err
		}
		root, ok := request.Roots[target.ID]
		if !ok || !filepath.IsAbs(root) || filepath.Clean(root) != root || root != selection.resolvedPath {
			return nil, publicationApplyFailure(ctx, publicationApplyStagePlan, publicationApplyReasonRoot, nil)
		}
		anchor, ok := publicationstate.NewJournalAnchor(selection.anchorPath, selection.anchorInfo)
		if !ok {
			return nil, publicationApplyFailure(ctx, publicationApplyStagePlan, publicationApplyReasonRoot, nil)
		}
		remote, err := projectPublicationSnapshot(selection, request.RemoteSnapshot)
		if err != nil {
			return nil, err
		}
		if len(remote.untracked) != 0 {
			return nil, publicationApplyFailure(ctx, publicationApplyStagePlan, publicationApplyReasonUntracked, nil)
		}
		baseEntries, defined := publicationSnapshotPortableEntries(request.BaseSnapshot, published)
		baseView := syncengine.BaseView{Status: syncengine.BaseMissing}
		if defined {
			baseView = syncengine.BaseView{Status: syncengine.BaseKnown, Entries: baseEntries}
		}
		captured, err := capturePublicationTarget(ctx, selection)
		if err != nil {
			return nil, err
		}
		if !captured.complete {
			return nil, publicationApplyFailure(
				ctx,
				publicationApplyStagePlan,
				publicationApplyReasonCaptureIncomplete,
				nil,
			)
		}
		localEntries, unknown := publicationBaseLocalEntries(captured)
		if len(unknown) != 0 {
			return nil, publicationApplyFailure(
				ctx,
				publicationApplyStagePlan,
				publicationApplyReasonCaptureIncomplete,
				nil,
			)
		}
		localView := syncengine.LocalView{Entries: localEntries, Coverage: []string{target.ID}}
		if !publicationBaseWithinBounds(baseEntries, localView, remote.entries, nil) {
			return nil, publicationApplyFailure(ctx, publicationApplyStagePlan, publicationApplyReasonBounds, nil)
		}
		binding, err := syncengine.NewTargetBinding(selection.portable)
		if err != nil {
			return nil, publicationApplyFailure(ctx, publicationApplyStagePlan, publicationApplyReasonPlanBinding, err)
		}
		plan, err := syncengine.Reconcile(
			baseView,
			localView,
			remote.entries,
			syncengine.Options{Bindings: []syncengine.TargetBinding{binding}},
		)
		if err != nil {
			return nil, publicationApplyFailure(
				ctx,
				publicationApplyStagePlan,
				publicationApplyReasonPlanReconcile,
				err,
			)
		}
		conflicts := make([]PublicationApplyConflict, 0)
		for _, decision := range plan.Decisions {
			if decision.Action != syncengine.ActionConflict {
				continue
			}
			conflicts = append(conflicts, PublicationApplyConflict{
				TargetID: decision.Key.TargetID,
				Path:     decision.Key.FilePath,
				Shape:    publicationApplyConflictShape(decision),
			})
		}
		if len(conflicts) != 0 {
			return nil, publicationApplyConflictFailure(ctx, conflicts)
		}
		preview, err := syncengine.BuildPreview(plan, []model.Target{selection.portable}, captured.observations)
		if err != nil {
			return nil, publicationApplyFailure(ctx, publicationApplyStagePlan, publicationApplyReasonPlanPreview, err)
		}
		if !preview.Complete || len(preview.Targets) != 1 {
			return nil, publicationApplyFailure(
				ctx,
				publicationApplyStagePlan,
				publicationApplyReasonPlanIncomplete,
				nil,
			)
		}
		content := make(map[model.EntryKey]model.Entry, len(remote.entries))
		for _, entry := range remote.entries {
			content[entry.Identity()] = entry
		}
		directories := make(map[model.EntryKey]struct{})
		if request.fileSetTarget(target.ID) {
			for _, entries := range [][]model.Entry{baseEntries, localEntries, remote.entries} {
				for _, entry := range entries {
					if entry.File != nil && entry.File.State == model.FilePresent &&
						entry.File.Kind == model.FileDirectory {
						directories[entry.Identity()] = struct{}{}
					}
				}
			}
		}
		for _, previewEntry := range preview.Targets[0].Entries {
			operation, err := publicationApplyOperationFor(
				ctx,
				request,
				fileSystem,
				selection,
				root,
				anchor,
				previewEntry,
				content,
				directories,
			)
			if err != nil {
				return nil, err
			}
			operations = append(operations, operation)
		}
	}
	sort.SliceStable(operations, func(left, right int) bool {
		if operations[left].targetID != operations[right].targetID {
			return operations[left].targetID < operations[right].targetID
		}
		return operations[left].path < operations[right].path
	})
	return operations, nil
}

func publicationApplyOperationFor(
	ctx context.Context,
	request PublicationApplyRequest,
	fileSystem files.ApplyFileSystem,
	selection publicationSelection,
	root string,
	anchor publicationstate.JournalAnchor,
	previewEntry syncengine.PreviewEntry,
	content map[model.EntryKey]model.Entry,
	directories map[model.EntryKey]struct{},
) (publicationApplyOperation, error) {
	path := previewEntry.Key.FilePath
	operation := publicationApplyOperation{
		targetID: previewEntry.Key.TargetID, root: root, path: path, anchor: anchor,
		fileSet: request.fileSetTarget(previewEntry.Key.TargetID),
	}
	operation.lenientParents = operation.fileSet || publicationApplyDeclaresDirectory(content)
	declared, declaredPresent := content[previewEntry.Key]
	declaredDirectory := declaredPresent && declared.File != nil && declared.File.Kind == model.FileDirectory
	_, synthesizedDirectory := directories[previewEntry.Key]
	if declaredDirectory || operation.fileSet && synthesizedDirectory {
		if selection.portable.Root.Kind != model.SelectionDirectory || path == "." {
			return publicationApplyOperation{}, publicationApplyFailure(
				ctx,
				publicationApplyStagePlan,
				publicationApplyReasonPlanUnresolved,
				nil,
			)
		}
		operation.key = path
		switch previewEntry.DecisionAction {
		case syncengine.ActionDownload:
			if selection.mode == config.BackupOnly {
				return publicationApplyOperation{}, publicationApplyFailure(
					ctx,
					publicationApplyStagePlan,
					publicationApplyReasonBackupOnly,
					nil,
				)
			}
			mode := fileSetProjectionDirectoryMode
			if declaredDirectory {
				mode = declared.File.Mode
			}
			operation.kind = PublicationApplyMkdir
			operation.mode = os.FileMode(mode)
			operation.post = publicationstate.ObservedFile{Present: true, Mode: mode}
		case syncengine.ActionUnchanged, syncengine.ActionUpload,
			syncengine.ActionDeleteRemote, syncengine.ActionDeleteLocal:
			operation.kind = PublicationApplyUnchanged
			return operation, nil
		default:
			return publicationApplyOperation{}, publicationApplyFailure(
				ctx,
				publicationApplyStagePlan,
				publicationApplyReasonPlanUnresolved,
				nil,
			)
		}
		destinationDir, destinationPath, err := publicationApplyDestination(selection, path)
		if err != nil || !publicationPathWithin(anchor.Path, destinationDir) {
			return publicationApplyOperation{}, publicationApplyFailure(
				ctx,
				publicationApplyStagePlan,
				publicationApplyReasonContainment,
				err,
			)
		}
		operation.destinationDir = destinationDir
		operation.destinationPath = destinationPath
		return operation, nil
	}
	switch previewEntry.DecisionAction {
	case syncengine.ActionUnchanged:
		operation.kind = PublicationApplyUnchanged
		operation.key = path
		return operation, nil
	case syncengine.ActionDownload:
		if selection.mode == config.BackupOnly {
			return publicationApplyOperation{}, publicationApplyFailure(
				ctx,
				publicationApplyStagePlan,
				publicationApplyReasonBackupOnly,
				nil,
			)
		}
		entry, ok := content[previewEntry.Key]
		if !ok || entry.File == nil || entry.File.State != model.FilePresent || entry.File.Kind != model.FileRegular {
			return publicationApplyOperation{}, publicationApplyFailure(
				ctx,
				publicationApplyStagePlan,
				publicationApplyReasonTargetUnsupported,
				nil,
			)
		}
		declared, supported := publicationApplySupportedMode(entry.File.Mode)
		if !supported {
			return publicationApplyOperation{}, publicationApplyUnsupportedMode(ctx, entry.File.Mode)
		}
		operation.kind = PublicationApplyWrite
		operation.journalOperation = publicationApplyWriteOperation
		operation.content = append([]byte(nil), entry.File.Content...)
		operation.mode = declared
		operation.post = publicationstate.ObservedJournalFile(operation.content)
		operation.post.Mode = uint32(declared.Perm())
	case syncengine.ActionDeleteLocal:
		if selection.mode == config.BackupOnly {
			return publicationApplyOperation{}, publicationApplyFailure(
				ctx,
				publicationApplyStagePlan,
				publicationApplyReasonBackupOnly,
				nil,
			)
		}
		operation.kind = PublicationApplyDelete
		operation.journalOperation = publicationApplyDeleteOperation
		operation.post = publicationstate.ObservedFile{}
	case syncengine.ActionUpload, syncengine.ActionDeleteRemote:
		if !request.ApplyRemoteOnly {
			return publicationApplyOperation{}, publicationApplyFailure(
				ctx,
				publicationApplyStagePlan,
				publicationApplyReasonPlanUnresolved,
				nil,
			)
		}
		operation.kind = PublicationApplyUnchanged
		operation.key = path
		return operation, nil
	default:
		return publicationApplyOperation{}, publicationApplyFailure(
			ctx,
			publicationApplyStagePlan,
			publicationApplyReasonPlanUnresolved,
			nil,
		)
	}
	captured, err := publicationApplyCaptured(previewEntry)
	if err != nil {
		return publicationApplyOperation{}, publicationApplyFailure(
			ctx,
			publicationApplyStagePlan,
			publicationApplyReasonPlanUnresolved,
			err,
		)
	}
	operation.captured = captured
	if operation.kind == PublicationApplyDelete && !captured.present {
		return publicationApplyOperation{}, publicationApplyFailure(
			ctx,
			publicationApplyStagePlan,
			publicationApplyReasonPreimage,
			nil,
		)
	}
	if operation.kind == PublicationApplyWrite && captured.present && captured.digest == operation.post.Digest {
		if _, supported := publicationApplySupportedMode(captured.mode); !supported {
			return publicationApplyOperation{}, publicationApplyUnsupportedMode(ctx, captured.mode)
		}
	}
	destinationDir, destinationPath, err := publicationApplyDestination(selection, path)
	if err != nil {
		return publicationApplyOperation{}, publicationApplyFailure(
			ctx,
			publicationApplyStagePlan,
			publicationApplyReasonContainment,
			err,
		)
	}
	if !publicationPathWithin(anchor.Path, destinationDir) {
		return publicationApplyOperation{}, publicationApplyFailure(
			ctx,
			publicationApplyStagePlan,
			publicationApplyReasonContainment,
			nil,
		)
	}
	if err := validatePublicationApplyDestination(destinationDir, destinationPath); err != nil {
		return publicationApplyOperation{}, publicationApplyFailure(
			ctx,
			publicationApplyStagePlan,
			publicationApplyReasonContainment,
			err,
		)
	}
	operation.destinationDir = destinationDir
	operation.destinationPath = destinationPath
	operation.key = path
	if selection.portable.Root.Kind == model.SelectionFile {
		operation.key = "."
	}
	allowMissingParents := operation.lenientParents || operation.destinationDir != anchor.Path
	if err := publicationApplyExistingParents(fileSystem, root, operation.key, allowMissingParents); err != nil {
		return publicationApplyOperation{}, publicationApplyFailure(
			ctx,
			publicationApplyStagePlan,
			publicationApplyReasonParent,
			err,
		)
	}
	return operation, nil
}

func publicationApplyCaptured(entry syncengine.PreviewEntry) (publicationApplyCapturedPreimage, error) {
	if entry.Preimage == nil {
		return publicationApplyCapturedPreimage{}, nil
	}
	digest, err := hex.DecodeString(entry.Preimage.Digest)
	if err != nil || len(digest) != sha256.Size {
		return publicationApplyCapturedPreimage{}, errors.New("captured preimage digest is invalid")
	}
	captured := publicationApplyCapturedPreimage{present: true, mode: entry.Preimage.Mode}
	copy(captured.digest[:], digest)
	return captured, nil
}

func publicationApplyDestination(selection publicationSelection, path string) (string, string, error) {
	root := selection.resolvedPath
	switch selection.portable.Root.Kind {
	case model.SelectionFile:
		if path != "." {
			return "", "", errors.New("single-file apply target only supports the root entry")
		}
		return filepath.Dir(root), filepath.Base(root), nil
	case model.SelectionDirectory:
		if path == "." {
			return "", "", errors.New("the selected directory itself is not an apply entry")
		}
		return root, path, nil
	default:
		return "", "", errors.New("apply target kind is unsupported")
	}
}

func validatePublicationApplyDestination(directory, path string) error {
	if !filepath.IsAbs(directory) || filepath.Clean(directory) != directory {
		return errors.New("apply destination directory is not absolute and clean")
	}
	if path == "" || path == "." || path == ".." || filepath.IsAbs(path) || filepath.Clean(path) != path ||
		strings.HasPrefix(path, ".."+string(filepath.Separator)) {
		return errors.New("apply destination path is not a relative file name")
	}
	return nil
}

func publicationApplyDeclaresDirectory(content map[model.EntryKey]model.Entry) bool {
	for _, entry := range content {
		if entry.File != nil && entry.File.Kind == model.FileDirectory {
			return true
		}
	}
	return false
}

func publicationApplyParentsAbsent(fileSystem files.ApplyFileSystem, root, key string) bool {
	if key == "." {
		return false
	}
	parts := strings.Split(key, "/")
	for index := 1; index < len(parts); index++ {
		info, err := fileSystem.Lstat(filepath.Join(root, strings.Join(parts[:index], "/")))
		if err != nil || !info.IsDir() || info.Mode()&os.ModeSymlink != 0 {
			return true
		}
	}
	return false
}

func publicationApplyExistingParents(
	fileSystem files.ApplyFileSystem,
	root, key string,
	allowMissing bool,
) error {
	if key == "." {
		parent, err := fileSystem.Lstat(filepath.Dir(root))
		if allowMissing && errors.Is(err, os.ErrNotExist) {
			return nil
		}
		if err != nil || !parent.IsDir() || parent.Mode()&os.ModeSymlink != 0 {
			return errors.New("apply destination parent is not a real directory")
		}
		return nil
	}
	parts := strings.Split(key, "/")
	for index := 1; index < len(parts); index++ {
		parent, err := fileSystem.Lstat(filepath.Join(root, strings.Join(parts[:index], "/")))
		if allowMissing && errors.Is(err, os.ErrNotExist) {
			continue
		}
		if err != nil || !parent.IsDir() || parent.Mode()&os.ModeSymlink != 0 {
			return errors.New("apply destination parent is not a real directory")
		}
	}
	return nil
}

func applyPublicationOperation(
	ctx context.Context,
	request PublicationApplyRequest,
	fileSystem files.ApplyFileSystem,
	operation publicationApplyOperation,
) (PublicationApplyEntry, error) {
	entry := PublicationApplyEntry{
		TargetID:  operation.targetID,
		Path:      operation.path,
		Operation: operation.kind,
		Digest:    operation.post.Digest,
		Size:      operation.post.Size,
		Mode:      uint32(operation.mode.Perm()),
	}
	if operation.kind == PublicationApplyUnchanged {
		return entry, nil
	}
	provisioned := operation.destinationDir != operation.anchor.Path
	if provisioned {
		if request.Local == nil || !request.Local.provisioning {
			return entry, publicationApplyFailure(
				ctx,
				publicationApplyStageMutate,
				publicationApplyReasonContainment,
				nil,
			)
		}
		created, createErr := publicationApplyCreateDestination(fileSystem, operation)
		if createErr != nil {
			return entry, publicationApplyFailure(
				ctx,
				publicationApplyStageMutate,
				publicationApplyMutationReason(createErr),
				createErr,
			)
		}
		operation.anchor = created
	}
	bound := publicationApplyBoundFileSystem{ApplyFileSystem: fileSystem, anchor: operation.anchor}
	if operation.kind == PublicationApplyMkdir {
		return applyPublicationMkdir(ctx, bound, operation, entry)
	}
	var observed files.ApplyObservation
	var err error
	destinationAbsent := provisioned &&
		publicationApplyParentsAbsent(fileSystem, operation.root, operation.key)
	if !destinationAbsent {
		observed, err = files.ObserveFileBounded(
			bound,
			operation.root,
			operation.key,
			publicationApplyMaxObservedBytes,
		)
		if err != nil {
			return entry, publicationApplyFailure(
				ctx,
				publicationApplyStageObserve,
				publicationApplyObservationReason(err),
				err,
			)
		}
	}
	if publicationApplySettled(operation, observed) {
		entry.Operation = PublicationApplyUnchanged
		return entry, nil
	}
	if !publicationApplyCapturedMatches(operation.captured, observed) {
		return entry, publicationApplyFailure(ctx, publicationApplyStageObserve, publicationApplyReasonPreimage, nil)
	}
	preimage := publicationstate.ObservedFile{
		Present: true,
		Digest:  operation.captured.digest,
		Size:    uint64(len(observed.Data)),
		Mode:    operation.captured.mode,
	}
	intent := publicationstate.JournalIntent{
		Vault:             request.Vault,
		Operation:         operation.journalOperation,
		DestinationDir:    operation.destinationDir,
		DestinationPath:   operation.destinationPath,
		Anchor:            operation.anchor,
		Postimage:         operation.post,
		SeenFloorRevision: request.FloorRevision,
	}
	if operation.captured.present {
		intent.Preimage = &preimage
		intent.PreimageBytes = observed.Data
	}
	written, err := request.Journal.BeginJournal(ctx, intent)
	if err != nil {
		return entry, err
	}
	entry.Journal = written.Entry
	entry.State = written.State
	entry.Backup = written.BackupDigest
	publicationApplyStageReached(publicationApplyHookJournaled)
	if request.Barrier != nil {
		if err := request.Barrier(PublicationApplyJournaled, written); err != nil {
			return entry, err
		}
	}
	if err := publicationApplyContainment(
		operation.anchor,
		written.DestinationDir,
		written.DestinationPath,
	); err != nil {
		return publicationApplyIndeterminate(
			ctx,
			request.Journal,
			written,
			entry,
			publicationApplyFailure(ctx, publicationApplyStageMutate, publicationApplyReasonContainment, err),
		)
	}
	expected := files.ExpectedPreimage{
		Exists: operation.captured.present,
		Digest: hex.EncodeToString(operation.captured.digest[:]),
		Mode:   operation.captured.mode,
		Size:   preimage.Size,
	}
	if operation.kind == PublicationApplyDelete {
		err = files.DeleteFile(bound, operation.root, operation.key, expected)
	} else {
		if operation.lenientParents || provisioned {
			if parentErr := publicationApplyEnsureParents(bound, operation.root, operation.key); parentErr != nil {
				return publicationApplyIndeterminate(
					ctx,
					request.Journal,
					written,
					entry,
					publicationApplyFailure(
						ctx,
						publicationApplyStageMutate,
						publicationApplyMutationReason(parentErr),
						parentErr,
					),
				)
			}
		}
		err = files.ReplaceFile(bound, operation.root, operation.key, operation.content, operation.mode, expected)
	}
	if err != nil {
		return publicationApplyIndeterminate(
			ctx,
			request.Journal,
			written,
			entry,
			publicationApplyFailure(ctx, publicationApplyStageMutate, publicationApplyMutationReason(err), err),
		)
	}
	publicationApplyStageReached(publicationApplyHookMutated)
	if request.Barrier != nil {
		if err := request.Barrier(PublicationApplyMutated, written); err != nil {
			return entry, err
		}
	}
	completed, err := files.ObserveFileBounded(bound, operation.root, operation.key, publicationApplyMaxObservedBytes)
	if err != nil {
		return publicationApplyIndeterminate(
			ctx,
			request.Journal,
			written,
			entry,
			publicationApplyFailure(ctx, publicationApplyStageObservation, publicationApplyObservationReason(err), err),
		)
	}
	if err := request.Journal.CompleteJournal(ctx, written, publicationApplyObserved(completed)); err != nil {
		return publicationApplyIndeterminate(ctx, request.Journal, written, entry, err)
	}
	publicationApplyStageReached(publicationApplyHookCompleted)
	entry.State = publicationstate.JournalStateApplied
	return entry, nil
}

func publicationApplyIndeterminate(
	ctx context.Context,
	journal *publicationstate.Journal,
	written publicationstate.JournalEntry,
	entry PublicationApplyEntry,
	cause error,
) (PublicationApplyEntry, error) {
	if err := journal.MarkIndeterminate(ctx, written); err != nil {
		return entry, errors.Join(cause, err)
	}
	entry.State = publicationstate.JournalStateIndeterminate
	return entry, cause
}

func publicationApplyContainment(anchor publicationstate.JournalAnchor, directory, path string) error {
	if err := validatePublicationApplyDestination(directory, path); err != nil {
		return err
	}
	if directory != anchor.Path {
		return errors.New("journal destination is not the recorded apply anchor")
	}
	if !publicationPathWithin(anchor.Path, filepath.Join(directory, path)) {
		return errors.New("journal destination escapes the apply root")
	}
	return nil
}

func publicationApplySettled(operation publicationApplyOperation, observed files.ApplyObservation) bool {
	switch operation.kind {
	case PublicationApplyDelete:
		return !observed.Exists
	case PublicationApplyWrite:
		if !observed.Exists {
			return false
		}
		return sha256.Sum256(observed.Data) == operation.post.Digest &&
			uint64(len(observed.Data)) == operation.post.Size &&
			observed.Mode == uint32(operation.mode.Perm())
	default:
		return true
	}
}

func publicationApplyCapturedMatches(captured publicationApplyCapturedPreimage, observed files.ApplyObservation) bool {
	if !captured.present {
		return !observed.Exists
	}
	if !observed.Exists {
		return false
	}
	return observed.Digest == hex.EncodeToString(captured.digest[:]) && observed.Mode == captured.mode
}

func publicationApplyObservationReason(err error) publicationReconciliationReason {
	if _, ok := errors.AsType[*files.ObservationLimitError](err); ok {
		return publicationApplyReasonOversized
	}
	if errors.Is(err, errPublicationApplyAnchor) {
		return publicationApplyReasonContainment
	}
	return publicationApplyReasonUnreadable
}

func publicationApplyMutationReason(err error) publicationReconciliationReason {
	if errors.Is(err, errPublicationApplyAnchor) {
		return publicationApplyReasonContainment
	}
	return publicationApplyReasonMutation
}

func publicationApplyObserved(observation files.ApplyObservation) publicationstate.ObservedFile {
	if !observation.Exists {
		return publicationstate.ObservedFile{}
	}
	return publicationstate.ObservedFile{
		Present: true,
		Digest:  sha256.Sum256(observation.Data),
		Size:    uint64(len(observation.Data)),
		Mode:    observation.Mode,
	}
}

func observePublicationApplyEntry(
	fileSystem files.ApplyFileSystem,
	entry publicationstate.JournalEntry,
) (publicationstate.ObservedFile, error) {
	if entry.DestinationDir != entry.Anchor.Path {
		return publicationstate.ObservedFile{}, errors.New("journal destination is not the recorded anchor")
	}
	bound := publicationApplyBoundFileSystem{ApplyFileSystem: fileSystem, anchor: entry.Anchor}
	observed, err := files.ObserveFileBounded(
		bound,
		entry.Anchor.Path,
		entry.DestinationPath,
		publicationApplyMaxObservedBytes,
	)
	if err != nil {
		return publicationstate.ObservedFile{}, err
	}
	return publicationApplyObserved(observed), nil
}

func publicationApplyUnsupportedMode(ctx context.Context, mode uint32) error {
	return publicationApplyFailure(
		ctx,
		publicationApplyStagePlan,
		publicationApplyReasonModeUnsupported,
		nil,
		func(failure *publicationApplyError) {
			failure.detail = fmt.Sprintf("mode %04o", mode)
		},
	)
}

func publicationApplyConflictFailure(ctx context.Context, conflicts []PublicationApplyConflict) error {
	return publicationApplyFailure(
		ctx,
		publicationApplyStagePlan,
		publicationApplyReasonPlanConflict,
		nil,
		func(failure *publicationApplyError) {
			failure.conflicts = publicationApplySortedConflicts(conflicts)
		},
	)
}

func publicationApplySortedConflicts(conflicts []PublicationApplyConflict) []PublicationApplyConflict {
	sorted := append([]PublicationApplyConflict(nil), conflicts...)
	sort.Slice(sorted, func(left, right int) bool {
		if sorted[left].TargetID != sorted[right].TargetID {
			return sorted[left].TargetID < sorted[right].TargetID
		}
		if sorted[left].Path != sorted[right].Path {
			return sorted[left].Path < sorted[right].Path
		}
		return sorted[left].Shape < sorted[right].Shape
	})
	return sorted
}

func publicationApplyConflictShape(decision syncengine.Decision) string {
	if decision.Reason != syncengine.ReasonDivergence {
		return string(decision.Reason)
	}
	switch {
	case decision.States.Local == syncengine.ValuePresent && decision.States.Remote == syncengine.ValuePresent:
		return publicationApplyConflictBothModified
	case decision.States.Local == syncengine.ValuePresent && publicationApplyConflictDeleted(decision.States.Remote):
		return publicationApplyConflictDeletedVsChanged
	case publicationApplyConflictDeleted(decision.States.Local) && decision.States.Remote == syncengine.ValuePresent:
		return publicationApplyConflictDeletedVsChanged
	default:
		return string(decision.Reason)
	}
}

func publicationApplyConflictDeleted(state syncengine.ValueState) bool {
	return state == syncengine.ValueKnownAbsent || state == syncengine.ValueTombstone
}

func publicationApplyFailure(
	ctx context.Context,
	stage publicationReconciliationStage,
	reason publicationReconciliationReason,
	cause error,
	decorate ...func(*publicationApplyError),
) error {
	cancellation := error(nil)
	if ctx != nil {
		if err := ctx.Err(); errors.Is(err, context.Canceled) || errors.Is(err, context.DeadlineExceeded) {
			cancellation = err
		}
	}
	if cancellation == nil {
		if errors.Is(cause, context.Canceled) {
			cancellation = context.Canceled
		} else if errors.Is(cause, context.DeadlineExceeded) {
			cancellation = context.DeadlineExceeded
		}
	}
	if cancellation != nil {
		reason = publicationApplyReasonCanceled
	}
	failure := &publicationApplyError{stage: stage, reason: reason, cancellation: cancellation}
	if cancellation == nil {
		for _, apply := range decorate {
			apply(failure)
		}
	}
	return failure
}

func applyPublicationMkdir(
	ctx context.Context,
	fileSystem files.ApplyFileSystem,
	operation publicationApplyOperation,
	entry PublicationApplyEntry,
) (PublicationApplyEntry, error) {
	if err := publicationApplyEnsureParents(fileSystem, operation.root, operation.key); err != nil {
		return entry, publicationApplyFailure(ctx, publicationApplyStageMutate, publicationApplyReasonMutation, err)
	}
	root, err := fileSystem.OpenRoot(operation.root)
	if err != nil {
		return entry, publicationApplyFailure(ctx, publicationApplyStageObserve, publicationApplyReasonUnreadable, err)
	}
	defer func() { _ = root.Close() }()
	info, err := root.Lstat(operation.key)
	if err == nil {
		if info.IsDir() && info.Mode()&os.ModeSymlink == 0 {
			entry.Operation = PublicationApplyUnchanged
			return entry, nil
		}
		return entry, publicationApplyFailure(ctx, publicationApplyStageMutate, publicationApplyReasonContainment, nil)
	}
	if !errors.Is(err, os.ErrNotExist) {
		return entry, publicationApplyFailure(ctx, publicationApplyStageObserve, publicationApplyReasonUnreadable, err)
	}
	mode := operation.mode
	if mode == 0 {
		mode = os.FileMode(fileSetProjectionDirectoryMode)
	}
	if err := root.Mkdir(operation.key, mode); err != nil {
		return entry, publicationApplyFailure(ctx, publicationApplyStageMutate, publicationApplyReasonMutation, err)
	}
	entry.Operation = PublicationApplyMkdir
	entry.Mode = uint32(mode)
	entry.State = publicationstate.JournalStateApplied
	return entry, nil
}

func publicationApplyCreateDestination(
	fileSystem files.ApplyFileSystem,
	operation publicationApplyOperation,
) (publicationstate.JournalAnchor, error) {
	relative, err := filepath.Rel(operation.anchor.Path, operation.destinationDir)
	if err != nil || filepath.IsAbs(relative) || relative == "." ||
		strings.HasPrefix(relative, ".."+string(filepath.Separator)) || relative == ".." {
		return publicationstate.JournalAnchor{}, errors.New("apply destination is outside its anchor")
	}
	anchored, err := fileSystem.OpenRoot(operation.anchor.Path)
	if err != nil {
		return publicationstate.JournalAnchor{}, err
	}
	parent := ""
	for part := range strings.SplitSeq(relative, string(filepath.Separator)) {
		if parent == "" {
			parent = part
		} else {
			parent += "/" + part
		}
		info, err := anchored.Lstat(parent)
		if err == nil {
			if !info.IsDir() || info.Mode()&os.ModeSymlink != 0 {
				_ = anchored.Close()
				return publicationstate.JournalAnchor{}, errors.New("apply destination parent is not a real directory")
			}
			continue
		}
		if !errors.Is(err, os.ErrNotExist) {
			_ = anchored.Close()
			return publicationstate.JournalAnchor{}, err
		}
		if err := anchored.Mkdir(parent, os.FileMode(fileSetProjectionDirectoryMode)); err != nil {
			_ = anchored.Close()
			return publicationstate.JournalAnchor{}, err
		}
	}
	_ = anchored.Close()
	info, err := fileSystem.Lstat(operation.destinationDir)
	if err != nil || !info.IsDir() || info.Mode()&os.ModeSymlink != 0 {
		return publicationstate.JournalAnchor{}, errors.New("apply destination is not a real directory")
	}
	created, ok := publicationstate.NewJournalAnchor(operation.destinationDir, info)
	if !ok {
		return publicationstate.JournalAnchor{}, errors.New("apply destination anchor is unavailable")
	}
	return created, nil
}

func publicationApplyEnsureParents(fileSystem files.ApplyFileSystem, root, key string) error {
	parts := strings.Split(key, "/")
	if len(parts) < 2 {
		return nil
	}
	anchored, err := fileSystem.OpenRoot(root)
	if err != nil {
		return err
	}
	defer func() { _ = anchored.Close() }()
	parent := ""
	for _, part := range parts[:len(parts)-1] {
		if parent == "" {
			parent = part
		} else {
			parent += "/" + part
		}
		info, err := anchored.Lstat(parent)
		if err == nil {
			if !info.IsDir() || info.Mode()&os.ModeSymlink != 0 {
				return errors.New("apply destination parent is not a real directory")
			}
			continue
		}
		if !errors.Is(err, os.ErrNotExist) {
			return err
		}
		if err := anchored.Mkdir(parent, os.FileMode(fileSetProjectionDirectoryMode)); err != nil {
			return err
		}
	}
	return nil
}

type PublicationApplyJournalStatus struct {
	Live      int
	Unsettled int
	Blocked   bool
}

func ResolvePublicationApplyJournal(
	ctx context.Context,
	journal *publicationstate.Journal,
	floorRevision uint64,
	settings syncengine.SettingsBackend,
) (PublicationApplyJournalStatus, error) {
	resolutions, err := resolvePublicationApplyJournal(ctx, journal, files.DefaultApplyFileSystem())
	if err != nil {
		return PublicationApplyJournalStatus{}, err
	}
	settingsResolutions, err := resolvePublicationSettingsJournal(ctx, journal, settings)
	if err != nil {
		return PublicationApplyJournalStatus{}, err
	}
	status := PublicationApplyJournalStatus{Live: len(resolutions) + len(settingsResolutions)}
	for _, resolution := range resolutions {
		switch resolution.Outcome {
		case publicationstate.JournalOutcomeUnobserved,
			publicationstate.JournalOutcomeIndeterminate,
			publicationstate.JournalOutcomeRollbackPending:
			status.Unsettled++
		case publicationstate.JournalOutcomeApplied,
			publicationstate.JournalOutcomeFailed,
			publicationstate.JournalOutcomeRolledBack:
		}
	}
	for _, resolution := range settingsResolutions {
		switch resolution.Outcome {
		case publicationstate.JournalOutcomeUnobserved, publicationstate.JournalOutcomeIndeterminate:
			status.Unsettled++
		case publicationstate.JournalOutcomeApplied,
			publicationstate.JournalOutcomeFailed,
			publicationstate.JournalOutcomeRolledBack,
			publicationstate.JournalOutcomeRollbackPending:
		}
	}
	admission := journal.CheckAdmission(ctx, floorRevision)
	var blocked *publicationstate.JournalBlockedError
	switch {
	case errors.As(admission, &blocked):
		status.Blocked = true
	case admission != nil:
		return PublicationApplyJournalStatus{}, admission
	}
	return status, nil
}

func resolvePublicationApplyJournal(
	ctx context.Context,
	journal *publicationstate.Journal,
	fileSystem files.ApplyFileSystem,
) ([]publicationstate.JournalResolution, error) {
	if journal == nil {
		return nil, publicationApplyFailure(
			ctx,
			publicationApplyStageResolve,
			publicationApplyReasonRequestInvalid,
			nil,
		)
	}
	return journal.ResolveInterrupted(
		ctx,
		func(entry publicationstate.JournalEntry) (publicationstate.ObservedFile, error) {
			return observePublicationApplyEntry(fileSystem, entry)
		},
	)
}

var errPublicationSettingsUnobservable = errors.New("settings backend observation is not writable")

func resolvePublicationSettingsJournal(
	ctx context.Context,
	journal *publicationstate.Journal,
	backend syncengine.SettingsBackend,
) ([]publicationstate.SettingsJournalResolution, error) {
	if journal == nil {
		return nil, nil
	}
	if backend == nil {
		live, err := journal.LiveSettingsEntries(ctx)
		if err != nil {
			return nil, err
		}
		resolutions := make([]publicationstate.SettingsJournalResolution, 0, len(live))
		for _, entry := range live {
			resolutions = append(
				resolutions,
				publicationstate.SettingsJournalResolution{
					Entry: entry.Entry, Outcome: publicationstate.JournalOutcomeUnobserved,
				},
			)
		}
		return resolutions, nil
	}
	return journal.ResolveInterruptedSettings(ctx, func(
		anchor publicationstate.SettingsJournalAnchor,
	) (publicationstate.SettingsValue, error) {
		observed, err := backend.Observe(ctx, model.EntryKey{
			TargetID: anchor.TargetID, Source: model.SourceGNOME,
			SchemaID: anchor.SchemaID, SettingsPath: anchor.Path, SettingKey: anchor.Key,
		})
		if err != nil {
			return publicationstate.SettingsValue{}, err
		}
		if !observed.Writable {
			return publicationstate.SettingsValue{}, errPublicationSettingsUnobservable
		}
		return publicationstate.SettingsValue{
			Present: observed.Present, Type: observed.Type, Text: observed.Text,
		}, nil
	})
}

var ErrPublicationSettings = errors.New("publication settings apply refused")

type PublicationSettingsRequest struct {
	Vault         [32]byte
	FloorRevision uint64
	Configuration config.Config
	Record        []byte
	RecordCID     []byte
	Backend       syncengine.SettingsBackend
	Journal       *publicationstate.Journal
	ExpectedPlan  [32]byte
	Barrier       func(publicationstate.SettingsJournalEntry) error
}

type PublicationSettingsOperation struct {
	TargetID string
	SchemaID string
	Path     string
	Key      string
	Reset    bool
	Value    syncengine.SettingValue
}

type PublicationSettingsPlan struct {
	Operations []PublicationSettingsOperation
	Changes    int
	Digest     [32]byte
}

type PublicationSettingsEntry struct {
	TargetID string
	SchemaID string
	Path     string
	Key      string
	Reset    bool
	State    publicationstate.JournalState
}

type PublicationSettingsReport struct {
	Applied   int
	Unchanged int
	Entries   []PublicationSettingsEntry
}

func PlanPublicationSettings(
	ctx context.Context,
	request PublicationSettingsRequest,
) (PublicationSettingsPlan, error) {
	plan := PublicationSettingsPlan{Operations: make([]PublicationSettingsOperation, 0)}
	physicalKeys := make(map[string]PublicationSettingsOperation)
	if request.Backend == nil || request.Vault == ([32]byte{}) {
		return plan, ErrPublicationSettings
	}
	record, err := publication.DecodeSnapshot(request.Record)
	if err != nil || record.Vault != request.Vault {
		return plan, ErrPublicationSettings
	}
	if len(request.RecordCID) != 0 {
		cid, cidErr := publication.RecordCID(request.Record)
		if cidErr != nil || !bytes.Equal(cid, request.RecordCID) {
			return plan, ErrPublicationSettings
		}
	}
	for _, segment := range record.Segments {
		if segment.Form != publication.SegmentFormSettings {
			continue
		}
		configured, ok := publicationSettingsTarget(request.Configuration, segment.Target.ID)
		if !ok {
			continue
		}
		if configured.ModeOrDefault(request.Configuration.Defaults) == config.BackupOnly {
			return plan, ErrPublicationSettings
		}
		if err := ctx.Err(); err != nil {
			return plan, err
		}
		approved, err := publicationApprovedSettingKeys(configured)
		if err != nil {
			return plan, ErrPublicationSettings
		}
		for _, setting := range segment.Settings {
			identity := setting.SchemaID + "\x00" + setting.Key
			approvedPath, permitted := approved[identity]
			if !permitted {
				return plan, ErrPublicationSettings
			}
			if approvedPath != "" && approvedPath != setting.Path {
				return plan, ErrPublicationSettings
			}
			operation, err := publicationSettingsOperation(ctx, request.Backend, segment.Target.ID, setting)
			if err != nil {
				return plan, ErrPublicationSettings
			}
			physical := operation.SchemaID + "\x00" + operation.Path + "\x00" + operation.Key
			if existing, seen := physicalKeys[physical]; seen {
				if existing.Reset != operation.Reset || !publicationSettingMatches(existing.Value, operation.Value) {
					return plan, ErrPublicationSettings
				}
				continue
			}
			physicalKeys[physical] = operation
			observed, observeErr := request.Backend.Observe(ctx, publicationSettingEntryKey(operation))
			if observeErr != nil || !observed.Writable {
				return plan, ErrPublicationSettings
			}
			switch {
			case operation.Reset && observed.Present:
				plan.Changes++
			case !operation.Reset && !publicationSettingMatches(observed, operation.Value):
				plan.Changes++
			}
			plan.Operations = append(plan.Operations, operation)
		}
	}
	plan.Digest = publicationSettingsPlanDigest(plan.Operations)
	return plan, nil
}

func ApplyPublicationSettings(
	ctx context.Context,
	request PublicationSettingsRequest,
) (PublicationSettingsReport, error) {
	report := PublicationSettingsReport{Entries: make([]PublicationSettingsEntry, 0)}
	if request.Backend == nil || request.Journal == nil || request.Vault == ([32]byte{}) {
		return report, ErrPublicationSettings
	}
	plan, err := PlanPublicationSettings(ctx, request)
	if err != nil {
		return report, err
	}
	if request.ExpectedPlan != ([32]byte{}) && plan.Digest != request.ExpectedPlan {
		return report, ErrPublicationSettings
	}
	lease, err := request.Journal.AcquireApplyLease(ctx)
	if err != nil {
		return report, err
	}
	defer func() { _ = lease.Close() }()
	if err := request.Journal.CheckSettingsAdmission(ctx, request.FloorRevision); err != nil {
		return report, err
	}
	for _, operation := range plan.Operations {
		if err := ctx.Err(); err != nil {
			return report, err
		}
		key := publicationSettingEntryKey(operation)
		observed, observeErr := request.Backend.Observe(ctx, key)
		if observeErr != nil || !observed.Writable {
			return report, ErrPublicationSettings
		}
		entry := PublicationSettingsEntry{
			TargetID: operation.TargetID, SchemaID: operation.SchemaID, Path: operation.Path,
			Key: operation.Key, Reset: operation.Reset,
		}
		if operation.Reset && !observed.Present {
			entry.State = publicationstate.JournalStateApplied
			report.Unchanged++
			report.Entries = append(report.Entries, entry)
			continue
		}
		if !operation.Reset && publicationSettingMatches(observed, operation.Value) {
			entry.State = publicationstate.JournalStateApplied
			report.Unchanged++
			report.Entries = append(report.Entries, entry)
			continue
		}
		journalEntry, journalErr := request.Journal.BeginSettingsJournal(
			ctx,
			publicationstate.SettingsJournalIntent{
				Vault: request.Vault,
				Anchor: publicationstate.SettingsJournalAnchor{
					TargetID: operation.TargetID, SchemaID: operation.SchemaID,
					Path: operation.Path, Key: operation.Key,
				},
				Prior:             publicationSettingsJournalValue(observed),
				Written:           publicationSettingsJournalValue(operation.Value),
				SeenFloorRevision: request.FloorRevision,
			},
		)
		if journalErr != nil {
			return report, journalErr
		}
		if request.Barrier != nil {
			if err := request.Barrier(journalEntry); err != nil {
				return report, err
			}
		}
		settled, settledErr := request.Backend.Observe(ctx, key)
		switch {
		case settledErr != nil || !settled.Writable:
			_ = request.Journal.FailSettingsJournal(ctx, journalEntry)
			return report, ErrPublicationSettings
		case !operation.Reset && publicationSettingMatches(settled, operation.Value):
			if err := request.Journal.CompleteSettingsJournal(
				ctx, journalEntry, publicationSettingsJournalValue(settled),
			); err != nil {
				return report, err
			}
			entry.State = publicationstate.JournalStateApplied
			report.Applied++
			report.Entries = append(report.Entries, entry)
			continue
		case !publicationSettingMatches(settled, observed):
			_ = request.Journal.FailSettingsJournal(ctx, journalEntry)
			return report, ErrPublicationSettings
		}
		if err := publicationSettingsMutate(ctx, request.Backend, key, operation); err != nil {
			settlePublicationSettingsFailure(ctx, request, journalEntry, key, operation, observed)
			return report, ErrPublicationSettings
		}
		written, verifyErr := request.Backend.Observe(ctx, key)
		if verifyErr != nil || !publicationSettingMatches(written, operation.Value) {
			_ = request.Journal.MarkSettingsIndeterminate(ctx, journalEntry)
			return report, ErrPublicationSettings
		}
		if err := request.Journal.CompleteSettingsJournal(
			ctx, journalEntry, publicationSettingsJournalValue(written),
		); err != nil {
			return report, err
		}
		entry.State = publicationstate.JournalStateApplied
		report.Applied++
		report.Entries = append(report.Entries, entry)
	}
	return report, nil
}

func publicationSettingsMutate(
	ctx context.Context,
	backend syncengine.SettingsBackend,
	key model.EntryKey,
	operation PublicationSettingsOperation,
) error {
	if operation.Reset {
		return backend.Reset(ctx, key)
	}
	return backend.Set(ctx, key, operation.Value.Type, operation.Value.Text)
}

func publicationSettingsJournalValue(value syncengine.SettingValue) publicationstate.SettingsValue {
	return publicationstate.SettingsValue{Present: value.Present, Type: value.Type, Text: value.Text}
}

func publicationSettingMatches(observed, written syncengine.SettingValue) bool {
	if observed.Present != written.Present {
		return false
	}
	if !observed.Present {
		return true
	}
	return observed.Type == written.Type && observed.Text == written.Text
}

func publicationSettingIdentity(operation PublicationSettingsOperation) string {
	return operation.TargetID + "\x00" + operation.SchemaID + "\x00" + operation.Path + "\x00" + operation.Key
}

func publicationSettingEntryKey(operation PublicationSettingsOperation) model.EntryKey {
	return model.EntryKey{
		TargetID: operation.TargetID, Source: model.SourceGNOME,
		SchemaID: operation.SchemaID, SettingsPath: operation.Path, SettingKey: operation.Key,
	}
}

func publicationSettingsTarget(configuration config.Config, targetID string) (config.Target, bool) {
	for _, target := range configuration.Targets {
		if target.ID == targetID && target.Source == model.SourceGNOME && target.GNOMEPolicy != nil {
			return target, true
		}
	}
	return config.Target{}, false
}

func publicationApprovedSettingKeys(target config.Target) (map[string]string, error) {
	policy := target.GNOMEPolicy
	if policy == nil || policy.Approval != config.GNOMEApprovalApproved ||
		policy.MatrixVersion != matrix.Version {
		return nil, ErrPublicationSettings
	}
	keys, err := matrix.SelectCategories(policy.Categories)
	if err != nil || len(keys) == 0 {
		return nil, ErrPublicationSettings
	}
	digest, err := matrix.KeySetDigest(keys)
	if err != nil || hex.EncodeToString(digest[:]) != policy.KeyDigest {
		return nil, ErrPublicationSettings
	}
	approved := make(map[string]string, len(keys))
	for _, key := range keys {
		approved[key.SchemaID+"\x00"+key.Key] = key.Path
	}
	return approved, nil
}

func publicationSettingsOperation(
	ctx context.Context,
	backend syncengine.SettingsBackend,
	targetID string,
	setting publication.SnapshotSetting,
) (PublicationSettingsOperation, error) {
	operation := PublicationSettingsOperation{
		TargetID: targetID, SchemaID: setting.SchemaID, Path: setting.Path, Key: setting.Key,
	}
	if setting.State == model.SettingReset {
		if setting.Value != nil {
			return PublicationSettingsOperation{}, ErrPublicationSettings
		}
		operation.Reset = true
		return operation, nil
	}
	if setting.State != model.SettingPresent || setting.Value == nil {
		return PublicationSettingsOperation{}, ErrPublicationSettings
	}
	canonical, err := backend.Canonicalize(
		ctx, publicationSettingEntryKey(operation), setting.Value.Type, setting.Value.Text,
	)
	if err != nil || !canonical.Present || canonical.Type == "" {
		return PublicationSettingsOperation{}, ErrPublicationSettings
	}
	operation.Value = canonical
	return operation, nil
}

func publicationSettingsPlanDigest(operations []PublicationSettingsOperation) [32]byte {
	digest := sha256.New()
	var scratch [8]byte
	writeField := func(value string) {
		binary.BigEndian.PutUint64(scratch[:], uint64(len(value)))
		_, _ = digest.Write(scratch[:])
		_, _ = digest.Write([]byte(value))
	}
	ordered := append([]PublicationSettingsOperation(nil), operations...)
	sort.Slice(ordered, func(left, right int) bool {
		return publicationSettingIdentity(ordered[left]) < publicationSettingIdentity(ordered[right])
	})
	for _, operation := range ordered {
		writeField(operation.TargetID)
		writeField(operation.SchemaID)
		writeField(operation.Path)
		writeField(operation.Key)
		if operation.Reset {
			writeField("reset")
			continue
		}
		writeField("present")
		writeField(operation.Value.Type)
		writeField(operation.Value.Text)
	}
	var result [32]byte
	copy(result[:], digest.Sum(nil))
	return result
}

func PublicationSettingsTargets(
	recordRaw []byte,
	configuration config.Config,
) ([]model.Target, error) {
	if len(recordRaw) == 0 {
		return nil, nil
	}
	record, err := publication.DecodeSnapshot(recordRaw)
	if err != nil {
		return nil, ErrPublicationSettings
	}
	targets := make([]model.Target, 0)
	for _, segment := range record.Segments {
		if segment.Form != publication.SegmentFormSettings {
			continue
		}
		if _, ok := publicationSettingsTarget(configuration, segment.Target.ID); !ok {
			continue
		}
		targets = append(targets, segment.Target)
	}
	return targets, nil
}

func settlePublicationSettingsFailure(
	ctx context.Context,
	request PublicationSettingsRequest,
	entry publicationstate.SettingsJournalEntry,
	key model.EntryKey,
	operation PublicationSettingsOperation,
	prior syncengine.SettingValue,
) {
	observed, err := request.Backend.Observe(ctx, key)
	if err != nil || !observed.Writable {
		_ = request.Journal.MarkSettingsIndeterminate(ctx, entry)
		return
	}
	switch {
	case publicationSettingMatches(observed, operation.Value):
		_ = request.Journal.CompleteSettingsJournal(
			ctx, entry, publicationSettingsJournalValue(observed),
		)
	case publicationSettingMatches(observed, prior):
		_ = request.Journal.FailSettingsJournal(ctx, entry)
	default:
		_ = request.Journal.MarkSettingsIndeterminate(ctx, entry)
	}
}
