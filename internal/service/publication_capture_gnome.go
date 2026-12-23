package service

import (
	"bytes"
	"context"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"reflect"
	"sort"
	"sync"
	"time"

	"github.com/lamb-systems/dottie/internal/config"
	"github.com/lamb-systems/dottie/internal/model"
	"github.com/lamb-systems/dottie/internal/platform"
	"github.com/lamb-systems/dottie/internal/publication"
	"github.com/lamb-systems/dottie/internal/publicationstate"
	"github.com/lamb-systems/dottie/internal/remote/atproto"
	"github.com/lamb-systems/dottie/internal/source/files"
	"github.com/lamb-systems/dottie/internal/source/gnome/matrix"
	"github.com/lamb-systems/dottie/internal/state"
	"github.com/lamb-systems/dottie/internal/syncengine"
)

const publicationCaptureGNOMESettingsChanged publicationReconciliationReason = "settings_changed"

func capturePublicationGNOME(ctx context.Context, selection publicationSelection) (publicationCapture, error) {
	if ctx == nil || !validPublicationGNOMESelection(selection) {
		return publicationCapture{}, publicationCaptureFailure(ctx, publicationCaptureReasonInput, nil)
	}
	if err := ctx.Err(); err != nil {
		return publicationCapture{}, publicationCaptureFailure(ctx, publicationCaptureReasonCanceled, err)
	}

	selectedRefs, ok := publicationGNOMESelectedRefs(selection)
	if !ok {
		return publicationCapture{}, publicationCaptureFailure(ctx, publicationCaptureReasonInput, nil)
	}
	expectedRefs := append([]SettingRef(nil), selectedRefs...)
	matched, cancellation := publicationGNOMERefsMatch(ctx, selection, expectedRefs)
	if !matched {
		return publicationCapture{}, publicationCaptureFailure(
			ctx,
			publicationCaptureGNOMESettingsChanged,
			cancellation,
		)
	}
	if err := ctx.Err(); err != nil {
		return publicationCapture{}, publicationCaptureFailure(ctx, publicationCaptureReasonCanceled, err)
	}

	callbackRefs := append([]SettingRef(nil), expectedRefs...)
	captured, err := selection.context.settings.Capture(ctx, selection.target.ID, callbackRefs)
	if err != nil {
		return publicationCapture{}, publicationCaptureFailure(ctx, publicationCaptureReasonProvider, err)
	}
	if err := ctx.Err(); err != nil {
		return publicationCapture{}, publicationCaptureFailure(ctx, publicationCaptureReasonCanceled, err)
	}
	matched, cancellation = publicationGNOMERefsMatch(ctx, selection, expectedRefs)
	if !matched {
		return publicationCapture{}, publicationCaptureFailure(
			ctx,
			publicationCaptureGNOMESettingsChanged,
			cancellation,
		)
	}
	if err := ctx.Err(); err != nil {
		return publicationCapture{}, publicationCaptureFailure(ctx, publicationCaptureReasonCanceled, err)
	}

	adapted, reason := adaptPublicationGNOMECapture(selection, expectedRefs, captured)
	if reason != "" {
		return publicationCapture{}, publicationCaptureFailure(ctx, reason, nil)
	}
	if err := ctx.Err(); err != nil {
		return publicationCapture{}, publicationCaptureFailure(ctx, publicationCaptureReasonCanceled, err)
	}
	return adapted, nil
}

func validPublicationGNOMESelection(selection publicationSelection) bool {
	if selection.context == nil || selection.context.affinity == nil || selection.context.affinity.identity == 0 ||
		nilPublicationDependency(selection.context.settings) ||
		!validPublicationContextPaths(selection.context.paths) {
		return false
	}
	if selection.target.Source != model.SourceGNOME || selection.target.Root != nil ||
		selection.target.GNOMEPolicy == nil ||
		len(selection.target.GNOMEPolicy.Categories) > matrix.MaxKeys {
		return false
	}
	portable, err := selection.target.Model()
	if err != nil || !reflect.DeepEqual(portable, selection.portable) || portable.Validate() != nil ||
		portable.Source != model.SourceGNOME ||
		portable.Root != nil {
		return false
	}
	_, ok := publicationGNOMESelectedRefs(selection)
	return ok
}

func publicationGNOMESelectedRefs(selection publicationSelection) ([]SettingRef, bool) {
	if selection.target.GNOMEPolicy == nil || len(selection.target.GNOMEPolicy.Categories) > matrix.MaxKeys ||
		len(selection.settingRefs) == 0 ||
		len(selection.settingRefs) > matrix.MaxKeys {
		return nil, false
	}
	budget := publicationStringBudget{}
	if !budget.add(selection.target.ID) || !budget.add(string(selection.target.GNOMEPolicy.Approval)) ||
		!budget.add(selection.target.GNOMEPolicy.KeyDigest) {
		return nil, false
	}
	for _, category := range selection.target.GNOMEPolicy.Categories {
		if !budget.add(category) {
			return nil, false
		}
	}
	for _, ref := range selection.settingRefs {
		if !budget.add(ref.SchemaID) || !budget.add(ref.Path) || !budget.add(ref.Key) {
			return nil, false
		}
	}
	refs, err := validatePublicationSettingRefs(selection.target.ID, selection.settingRefs)
	if err != nil || len(refs) == 0 || !sameSettingRefs(refs, selection.settingRefs) {
		return nil, false
	}
	return refs, true
}

type publicationGNOMEResolvePort struct {
	SettingsPort

	cancellation error
}

func (port *publicationGNOMEResolvePort) Resolve(ctx context.Context, targetID, schemaID, path string) (string, error) {
	resolved, err := port.SettingsPort.Resolve(ctx, targetID, schemaID, path)
	if errors.Is(err, context.Canceled) {
		port.cancellation = context.Canceled
	} else if errors.Is(err, context.DeadlineExceeded) {
		port.cancellation = context.DeadlineExceeded
	}
	return resolved, err
}

func publicationGNOMERefsMatch(
	ctx context.Context,
	selection publicationSelection,
	expected []SettingRef,
) (bool, error) {
	if !publicationGNOMEComparisonReady(ctx, selection) {
		// A dead context or an unusable selection is a non-match state, not an error; the caller classifies it.
		return false, nil
	}
	port := &publicationGNOMEResolvePort{SettingsPort: selection.context.settings}
	resolved, err := approvedSettings(ctx, port, selection.target)
	if err != nil || ctx.Err() != nil || len(resolved) == 0 || len(resolved) > matrix.MaxKeys {
		return false, port.cancellation
	}
	validated, err := validatePublicationSettingRefs(selection.target.ID, resolved)
	return err == nil && len(validated) == len(expected) && sameSettingRefs(validated, expected), nil
}

func publicationGNOMEComparisonReady(ctx context.Context, selection publicationSelection) bool {
	return ctx != nil && ctx.Err() == nil && validPublicationGNOMESelectionWithoutRefs(selection)
}

func validPublicationGNOMESelectionWithoutRefs(selection publicationSelection) bool {
	if selection.context == nil || selection.context.affinity == nil || selection.context.affinity.identity == 0 ||
		nilPublicationDependency(selection.context.settings) ||
		selection.target.Source != model.SourceGNOME ||
		selection.target.Root != nil ||
		selection.target.GNOMEPolicy == nil {
		return false
	}
	portable, err := selection.target.Model()
	return err == nil && reflect.DeepEqual(portable, selection.portable) && portable.Validate() == nil &&
		portable.Source == model.SourceGNOME &&
		portable.Root == nil
}

func sameSettingRefs(left, right []SettingRef) bool {
	if len(left) != len(right) {
		return false
	}
	for index := range left {
		if left[index] != right[index] {
			return false
		}
	}
	return true
}

func adaptPublicationGNOMECapture(
	selection publicationSelection,
	refs []SettingRef,
	captured SettingsCapture,
) (publicationCapture, publicationReconciliationReason) {
	if len(captured.Entries) > len(refs) || len(captured.Unknown) > len(refs)-len(captured.Entries) {
		return publicationCapture{}, publicationCaptureReasonBounds
	}
	valueLimit := model.MaxVariantTypeBytes + model.MaxVariantTextBytes
	aggregateLimit := len(refs) * valueLimit
	var aggregateBytes int
	for _, entry := range captured.Entries {
		if entry.Setting == nil || entry.Setting.Value == nil {
			continue
		}
		typeBytes := len(entry.Setting.Value.Type)
		textBytes := len(entry.Setting.Value.Text)
		if typeBytes > model.MaxVariantTypeBytes || textBytes > model.MaxVariantTextBytes ||
			typeBytes > aggregateLimit-aggregateBytes ||
			textBytes > aggregateLimit-aggregateBytes-typeBytes {
			return publicationCapture{}, publicationCaptureReasonBounds
		}
		aggregateBytes += typeBytes + textBytes
	}

	selected := make(map[model.EntryKey]struct{}, len(refs))
	for _, ref := range refs {
		key := model.EntryKey{
			TargetID:     selection.target.ID,
			Source:       model.SourceGNOME,
			SchemaID:     ref.SchemaID,
			SettingsPath: ref.Path,
			SettingKey:   ref.Key,
		}
		selected[key] = struct{}{}
	}
	seen := make(map[model.EntryKey]struct{}, len(captured.Entries)+len(captured.Unknown))
	for _, entry := range captured.Entries {
		if entry.TargetID != selection.target.ID || entry.File != nil || entry.Setting == nil ||
			entry.Validate() != nil {
			return publicationCapture{}, publicationCaptureReasonProvider
		}
		key := entry.Identity()
		if key.Source != model.SourceGNOME || key.Validate() != nil {
			return publicationCapture{}, publicationCaptureReasonProvider
		}
		setting := entry.Setting
		if (matrix.KeyRef{SchemaID: setting.SchemaID, Path: setting.Path, Key: setting.Key}).Validate() != nil {
			return publicationCapture{}, publicationCaptureReasonProvider
		}
		if _, ok := selected[key]; !ok {
			return publicationCapture{}, publicationCaptureReasonProvider
		}
		if _, duplicate := seen[key]; duplicate {
			return publicationCapture{}, publicationCaptureReasonProvider
		}
		seen[key] = struct{}{}
	}
	for _, key := range captured.Unknown {
		if key.TargetID != selection.target.ID || key.Source != model.SourceGNOME || key.Validate() != nil ||
			(matrix.KeyRef{SchemaID: key.SchemaID, Path: key.SettingsPath, Key: key.SettingKey}).Validate() != nil {
			return publicationCapture{}, publicationCaptureReasonProvider
		}
		if _, ok := selected[key]; !ok {
			return publicationCapture{}, publicationCaptureReasonProvider
		}
		if _, duplicate := seen[key]; duplicate {
			return publicationCapture{}, publicationCaptureReasonProvider
		}
		seen[key] = struct{}{}
	}

	entries := make(map[model.EntryKey]int, len(captured.Entries))
	for index, entry := range captured.Entries {
		entries[entry.Identity()] = index
	}
	observations := make([]model.Observation, 0, len(refs))
	complete := true
	for _, ref := range refs {
		key := model.EntryKey{
			TargetID:     selection.target.ID,
			Source:       model.SourceGNOME,
			SchemaID:     ref.SchemaID,
			SettingsPath: ref.Path,
			SettingKey:   ref.Key,
		}
		if index, ok := entries[key]; ok {
			observations = append(
				observations,
				model.Observation{
					State:    model.ObservationPresent,
					Identity: key,
					Entry:    clonePublicationGNOMEEntry(captured.Entries[index]),
				},
			)
			continue
		}
		observations = append(observations, model.Observation{State: model.ObservationUnknown, Identity: key})
		complete = false
	}
	return publicationCapture{observations: observations, complete: complete}, publicationReconciliationReason("")
}

func clonePublicationGNOMEEntry(entry model.Entry) *model.Entry {
	out := entry
	if entry.Setting != nil {
		setting := *entry.Setting
		if entry.Setting.Value != nil {
			value := *entry.Setting.Value
			setting.Value = &value
		}
		out.Setting = &setting
	}
	return &out
}

var ErrPublicationAccept = errors.New("publication accept refused")

var errPublicationAcceptRevision = errors.New("the accepted floor revision moved")

type publicationAcceptStage string
type publicationAcceptReason string

type publicationAcceptError struct {
	stage        publicationAcceptStage
	reason       publicationAcceptReason
	cancellation error
	cause        error
}

func (e *publicationAcceptError) Error() string {
	return "publication accept: " + string(e.stage) + "/" + string(e.reason)
}

func (e *publicationAcceptError) Is(target error) bool {
	return target == ErrPublicationAccept || (target != nil && target == e.cancellation)
}

func (e *publicationAcceptError) Unwrap() error { return e.cause }

func (e *publicationAcceptError) Stage() string  { return string(e.stage) }
func (e *publicationAcceptError) Reason() string { return string(e.reason) }

const (
	publicationAcceptStageInput    publicationAcceptStage = "accept-input"
	publicationAcceptStagePosition publicationAcceptStage = "accept-position"
	publicationAcceptStagePrepare  publicationAcceptStage = "accept-prepare"
	publicationAcceptStageMaterial publicationAcceptStage = "accept-material"

	publicationAcceptReasonRequestInvalid publicationAcceptReason = "request_invalid"
	publicationAcceptReasonCanceled       publicationAcceptReason = "canceled"
	publicationAcceptReasonUnavailable    publicationAcceptReason = "unavailable"
	publicationAcceptReasonPositionAbsent publicationAcceptReason = "position_absent"
	publicationAcceptReasonRevision       publicationAcceptReason = "revision_moved"
	publicationAcceptReasonMode           publicationAcceptReason = "mode_refused"
	publicationAcceptReasonPrepare        publicationAcceptReason = "proposal_refused"
	publicationAcceptReasonMaterial       publicationAcceptReason = "material_refused"
)

type PublicationAcceptStageRequest struct {
	Directory     string
	Binding       publicationstate.Binding
	FloorRevision uint64
	Observation   publicationstate.Observation
	Payload       []byte
	Payloads      [][]byte
	Entries       []publication.PayloadEntry
}

type PublicationAcceptProposal struct {
	Mode              publicationstate.Mode
	StateToken        [32]byte
	Confirmation      [32]byte
	ObservationDigest [32]byte
}

type PublicationAcceptRequest struct {
	Directory     string
	Binding       publicationstate.Binding
	Mode          publicationstate.Mode
	FloorRevision uint64
	StateToken    [32]byte
	Confirmation  [32]byte
	Observation   publicationstate.Observation
	Payload       []byte
	Payloads      [][]byte
	Entries       []publication.PayloadEntry
}

func StagePublicationAccept(
	ctx context.Context,
	request PublicationAcceptStageRequest,
) (PublicationAcceptProposal, error) {
	if ctx == nil || request.Directory == "" ||
		(len(request.Payload) == 0 && len(request.Payloads) == 0 && len(request.Entries) == 0) {
		return PublicationAcceptProposal{}, publicationAcceptFailure(
			ctx,
			publicationAcceptStageInput,
			publicationAcceptReasonRequestInvalid,
			nil,
		)
	}
	if err := ctx.Err(); err != nil {
		return PublicationAcceptProposal{}, publicationAcceptFailure(
			ctx,
			publicationAcceptStageInput,
			publicationAcceptReasonCanceled,
			err,
		)
	}
	if _, err := publicationstate.Inspect(ctx, request.Directory, request.Binding); err != nil {
		return PublicationAcceptProposal{}, publicationAcceptFailure(
			ctx,
			publicationAcceptStagePosition,
			publicationAcceptPositionReason(err),
			err,
		)
	}
	store, err := publicationstate.Open(request.Directory, request.Binding)
	if err != nil {
		return PublicationAcceptProposal{}, publicationAcceptFailure(
			ctx,
			publicationAcceptStagePosition,
			publicationAcceptReasonUnavailable,
			err,
		)
	}
	defer func() { _ = store.Close() }()
	mode, err := publicationAcceptMode(ctx, store, request.FloorRevision)
	if err != nil {
		return PublicationAcceptProposal{}, err
	}
	proposal, err := store.PrepareMaterial(ctx, mode, request.Observation, publicationstate.MaterialInput{
		Payload:  request.Payload,
		Payloads: request.Payloads,
		Entries:  request.Entries,
	})
	if err != nil {
		return PublicationAcceptProposal{}, publicationAcceptFailure(
			ctx,
			publicationAcceptStagePrepare,
			publicationAcceptReasonPrepare,
			err,
		)
	}
	return PublicationAcceptProposal{
		Mode: proposal.Mode, StateToken: proposal.StateToken,
		Confirmation: proposal.Confirmation, ObservationDigest: proposal.ObservationDigest,
	}, nil
}

func AcceptPublication(ctx context.Context, request PublicationAcceptRequest) (publicationstate.Floor, error) {
	if ctx == nil || request.Directory == "" ||
		(len(request.Payload) == 0 && len(request.Payloads) == 0 && len(request.Entries) == 0) {
		return publicationstate.Floor{}, publicationAcceptFailure(
			ctx,
			publicationAcceptStageInput,
			publicationAcceptReasonRequestInvalid,
			nil,
		)
	}
	if publicationAcceptModeRefused(request.Mode) {
		return publicationstate.Floor{}, publicationAcceptFailure(
			ctx,
			publicationAcceptStageInput,
			publicationAcceptReasonMode,
			nil,
		)
	}
	if err := ctx.Err(); err != nil {
		return publicationstate.Floor{}, publicationAcceptFailure(
			ctx,
			publicationAcceptStageInput,
			publicationAcceptReasonCanceled,
			err,
		)
	}
	store, err := publicationstate.Open(request.Directory, request.Binding)
	if err != nil {
		return publicationstate.Floor{}, publicationAcceptFailure(
			ctx,
			publicationAcceptStagePosition,
			publicationAcceptReasonUnavailable,
			err,
		)
	}
	defer func() { _ = store.Close() }()
	observed, err := publicationAcceptMode(ctx, store, request.FloorRevision)
	if err != nil {
		return publicationstate.Floor{}, err
	}
	if observed != request.Mode {
		return publicationstate.Floor{}, publicationAcceptFailure(
			ctx,
			publicationAcceptStagePosition,
			publicationAcceptReasonMode,
			nil,
		)
	}
	accepted, err := store.AcceptMaterialInput(
		ctx,
		request.Mode,
		request.StateToken,
		request.Observation,
		publicationstate.MaterialInput{
			Payload: request.Payload, Payloads: request.Payloads, Entries: request.Entries,
		},
		request.Confirmation,
	)
	if err != nil {
		return publicationstate.Floor{}, publicationAcceptFailure(
			ctx,
			publicationAcceptStageMaterial,
			publicationAcceptReasonMaterial,
			err,
		)
	}
	return accepted, nil
}

func publicationAcceptMode(
	ctx context.Context,
	store *publicationstate.Store,
	floorRevision uint64,
) (publicationstate.Mode, error) {
	floor, present, err := store.Load(ctx)
	if err != nil {
		return "", publicationAcceptFailure(
			ctx,
			publicationAcceptStagePosition,
			publicationAcceptReasonUnavailable,
			err,
		)
	}
	if !present {
		if floorRevision != 0 {
			return "", publicationAcceptFailure(
				ctx,
				publicationAcceptStagePosition,
				publicationAcceptReasonRevision,
				errPublicationAcceptRevision,
			)
		}
		return publicationstate.ModeFirstUse, nil
	}
	if floor.Revision != floorRevision {
		return "", publicationAcceptFailure(
			ctx,
			publicationAcceptStagePosition,
			publicationAcceptReasonRevision,
			errPublicationAcceptRevision,
		)
	}
	return publicationstate.ModeAdvance, nil
}

func publicationAcceptPositionReason(err error) publicationAcceptReason {
	var stateError *publicationstate.Error
	if errors.As(err, &stateError) && stateError.Reason() == publicationstate.ReasonPositionAbsent {
		return publicationAcceptReasonPositionAbsent
	}
	return publicationAcceptReasonUnavailable
}

func publicationAcceptModeRefused(mode publicationstate.Mode) bool {
	return mode != publicationstate.ModeFirstUse && mode != publicationstate.ModeAdvance
}

func publicationAcceptFailure(
	ctx context.Context,
	stage publicationAcceptStage,
	reason publicationAcceptReason,
	cause error,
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
		reason = publicationAcceptReasonCanceled
	}
	return &publicationAcceptError{stage: stage, reason: reason, cancellation: cancellation, cause: cause}
}

type Coordinator struct {
	deps Dependencies
	mu   sync.Mutex
}

func NewCoordinator(deps Dependencies) (*Coordinator, error) {
	if deps.State == nil {
		return nil, errors.New("coordinator state port is required")
	}
	if deps.Clock == nil {
		deps.Clock = time.Now
	}
	return &Coordinator{deps: deps}, nil
}

func (coordinator *Coordinator) Status(ctx context.Context) (Status, error) {
	if err := coordinator.lock(ctx); err != nil {
		return Status{}, err
	}
	defer coordinator.mu.Unlock()
	if coordinator.deps.Config == nil {
		return Status{}, errors.New("coordinator config port is required")
	}
	configuration, err := coordinator.deps.Config.Load(ctx)
	if err != nil {
		return Status{}, err
	}
	selections, err := coordinator.deps.State.VaultSelections(ctx)
	if err != nil {
		return Status{}, err
	}
	latest := make(map[string]TargetStatus, len(configuration.Targets))
	for _, target := range configuration.Targets {
		latest[target.ID] = TargetStatus{
			ID:     target.ID,
			Source: string(target.Source),
			Mode:   target.ModeOrDefault(configuration.Defaults),
			State:  StatusUnknown,
		}
	}
	directories := coordinator.publicationStateBindings()
	layout := make(map[[32]byte]publicationstate.BindingDirectory, len(directories))
	for _, directory := range directories {
		layout[directory.Binding.Vault] = directory
	}
	result := Status{
		Vaults:  make([]VaultSelection, 0, len(selections)),
		Targets: make([]TargetStatus, 0, len(configuration.Targets)),
	}
	for _, selection := range selections {
		resolved := VaultSelection{
			Vault: selection.Vault, DeviceID: selection.DeviceID, Alias: selection.Alias,
			AccountDID: selection.AccountDID,
		}
		if directory, ok := layout[selection.Vault]; ok {
			resolved.Backend = string(directory.Binding.Backend)
			resolved.Layout = publicationVaultLayout(directory.Directory, coordinator.deps.Paths.PublicationStateDir())
		}
		result.Vaults = append(result.Vaults, resolved)
	}
	if len(directories) == 1 {
		result.AdoptedVault = directories[0].Binding.Vault
		result.AdoptedBackend = string(directories[0].Binding.Backend)
		result.AdoptedLayout = publicationVaultLayout(
			directories[0].Directory,
			coordinator.deps.Paths.PublicationStateDir(),
		)
	}
	for _, target := range configuration.Targets {
		result.Targets = append(result.Targets, latest[target.ID])
	}
	sort.Slice(result.Targets, func(i, j int) bool { return result.Targets[i].ID < result.Targets[j].ID })
	return result, nil
}

func (coordinator *Coordinator) publicationStateBindings() []publicationstate.BindingDirectory {
	if coordinator.deps.Paths.StateHome == "" {
		return nil
	}
	directories, err := publicationstate.ReadBindingDirectories(coordinator.deps.Paths.PublicationStateDir())
	if err != nil {
		return nil
	}
	return directories
}

func publicationVaultLayout(directory, root string) string {
	if directory == root {
		return "root"
	}
	return "vault"
}

func (coordinator *Coordinator) selectVault(ctx context.Context, requested VaultSelection) (VaultSelection, error) {
	selections, err := coordinator.deps.State.VaultSelections(ctx)
	if err != nil {
		return VaultSelection{}, err
	}
	if requested.Vault != ([32]byte{}) {
		matches := make([]state.VaultSelection, 0, 1)
		for _, selection := range selections {
			if selection.Vault == requested.Vault &&
				(requested.DeviceID == "" || requested.DeviceID == selection.DeviceID) {
				matches = append(matches, selection)
			}
		}
		return selectScopedVault(matches, requested.AccountDID)
	}
	if requested.Alias != "" {
		if requested.AccountDID == "" {
			return VaultSelection{}, ErrNoVaultSelection
		}
		matches := make([]state.VaultSelection, 0, 1)
		for _, selection := range selections {
			if selection.Alias == requested.Alias && selection.AccountDID == requested.AccountDID &&
				(requested.DeviceID == "" || requested.DeviceID == selection.DeviceID) {
				matches = append(matches, selection)
			}
		}
		return selectScopedVault(matches, "")
	}
	matches := make([]state.VaultSelection, 0, len(selections))
	for _, selection := range selections {
		if requested.DeviceID != "" && selection.DeviceID != requested.DeviceID {
			continue
		}
		if requested.AccountDID != "" && selection.AccountDID != "" &&
			selection.AccountDID != requested.AccountDID {
			continue
		}
		matches = append(matches, selection)
	}
	return selectScopedVault(matches, requested.AccountDID)
}

func selectScopedVault(matches []state.VaultSelection, accountDID string) (VaultSelection, error) {
	if accountDID != "" {
		scoped := make([]state.VaultSelection, 0, 1)
		legacy := make([]state.VaultSelection, 0, 1)
		for _, selection := range matches {
			switch selection.AccountDID {
			case accountDID:
				scoped = append(scoped, selection)
			case "":
				legacy = append(legacy, selection)
			}
		}
		if len(scoped) != 0 {
			return selectSingleVault(scoped)
		}
		return selectSingleVault(legacy)
	}
	return selectSingleVault(matches)
}

func selectSingleVault(matches []state.VaultSelection) (VaultSelection, error) {
	switch len(matches) {
	case 0:
		return VaultSelection{}, ErrNoVaultSelection
	case 1:
		return resolvedSelection(matches[0]), nil
	default:
		return VaultSelection{}, ErrAmbiguousVaultSelection
	}
}

func resolvedSelection(selection state.VaultSelection) VaultSelection {
	return VaultSelection{
		Vault:      selection.Vault,
		DeviceID:   selection.DeviceID,
		Alias:      selection.Alias,
		AccountDID: selection.AccountDID,
	}
}

func (coordinator *Coordinator) VaultSelections(
	ctx context.Context,
) ([]state.VaultSelection, error) {
	if err := coordinator.lock(ctx); err != nil {
		return nil, err
	}
	defer coordinator.mu.Unlock()
	return coordinator.deps.State.VaultSelections(ctx)
}

func (coordinator *Coordinator) ResolveSelection(
	ctx context.Context,
	requested VaultSelection,
) (VaultSelection, error) {
	if err := coordinator.lock(ctx); err != nil {
		return VaultSelection{}, err
	}
	defer coordinator.mu.Unlock()
	return coordinator.selectVault(ctx, requested)
}

func (coordinator *Coordinator) lock(ctx context.Context) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	coordinator.mu.Lock()
	if err := ctx.Err(); err != nil {
		coordinator.mu.Unlock()
		return err
	}
	return nil
}

func approvedSettings(ctx context.Context, settings SettingsPort, target config.Target) ([]SettingRef, error) {
	policy := target.GNOMEPolicy
	if policy == nil || policy.Approval != config.GNOMEApprovalApproved {
		return nil, fmt.Errorf("%w: target %q has pending category approval", ErrGNOMEReapproval, target.ID)
	}
	if policy.MatrixVersion != matrix.Version {
		return nil, fmt.Errorf("%w: target %q matrix version changed", ErrGNOMEReapproval, target.ID)
	}
	keys, err := matrix.SelectCategories(policy.Categories)
	if err != nil {
		return nil, fmt.Errorf("%w: target %q categories are invalid", ErrGNOMEReapproval, target.ID)
	}
	digest, err := matrix.KeySetDigest(keys)
	if err != nil || hex.EncodeToString(digest[:]) != policy.KeyDigest {
		return nil, fmt.Errorf(
			"%w: target %q key digest does not match stored categories",
			ErrGNOMEReapproval,
			target.ID,
		)
	}
	refs := make([]SettingRef, 0, len(keys))
	for _, key := range keys {
		path, err := settings.Resolve(ctx, target.ID, key.SchemaID, key.Path)
		if err != nil || path == "" {
			return nil, fmt.Errorf("%w: target %q schema path could not be resolved", ErrGNOMEReapproval, target.ID)
		}
		refs = append(refs, SettingRef{SchemaID: key.SchemaID, Path: path, Key: key.Key})
	}
	return refs, nil
}

func targetFromConfig(target config.Target) (model.Target, error) {
	return target.Model()
}

var ErrPublicationCarry = errors.New("publication carry refused")

type PublicationCarry struct {
	Segments []publication.SnapshotSegment
	Payloads map[string][]byte
	Entries  map[string][]publication.PayloadEntry
}

func (carry PublicationCarry) Empty() bool {
	return len(carry.Segments) == 0
}

func (carry PublicationCarry) TargetIDs() []string {
	ids := make([]string, 0, len(carry.Segments))
	for _, segment := range carry.Segments {
		ids = append(ids, segment.Target.ID)
	}
	sort.Strings(ids)
	return ids
}

func publicationCarryOf(
	accepted publication.SnapshotRecord,
	material publicationstate.AcceptedMaterial,
	configuration config.Config,
	drop []string,
) (PublicationCarry, error) {
	carry := PublicationCarry{
		Payloads: make(map[string][]byte, len(accepted.Segments)),
		Entries:  make(map[string][]publication.PayloadEntry, len(accepted.Segments)),
	}
	configured := make(map[string]struct{}, len(configuration.Targets))
	for _, target := range configuration.Targets {
		configured[target.ID] = struct{}{}
	}
	dropped := make(map[string]struct{}, len(drop))
	for _, id := range drop {
		dropped[id] = struct{}{}
	}
	summaries := make(map[string]publicationstate.SegmentSummary, len(material.Segments))
	accepteds := make(map[string]publicationstate.AcceptedMaterialSegment, len(material.Segments))
	for _, segment := range material.Segments {
		summaries[segment.Summary.TargetID] = segment.Summary
		accepteds[segment.Summary.TargetID] = segment
	}
	for _, segment := range accepted.Segments {
		id := segment.Target.ID
		if _, ok := configured[id]; ok {
			continue
		}
		if _, ok := dropped[id]; ok {
			continue
		}
		summary, ok := summaries[id]
		if !ok || !publicationSegmentMatchesSummary(segment, summary) {
			return PublicationCarry{}, ErrPublicationCarry
		}
		carried := accepteds[id]
		switch segment.Form {
		case publication.SegmentFormPacked:
			if len(carried.Blob) == 0 || uint64(len(carried.Blob)) != segment.Blob.Size {
				return PublicationCarry{}, ErrPublicationCarry
			}
			cid, err := publication.RawPayloadCID(carried.Blob)
			if err != nil || !bytes.Equal(cid, segment.Blob.CID) {
				return PublicationCarry{}, ErrPublicationCarry
			}
			carry.Payloads[id] = bytes.Clone(carried.Blob)
		case publication.SegmentFormEntries:
			if len(carried.Entries) != len(segment.Entries) {
				return PublicationCarry{}, ErrPublicationCarry
			}
			entries := make([]publication.PayloadEntry, 0, len(carried.Entries))
			for index, entry := range carried.Entries {
				reference := summary.Entries[index]
				if entry.Path != reference.Path || uint64(len(entry.Content)) != reference.Size {
					return PublicationCarry{}, ErrPublicationCarry
				}
				cid, err := publication.RawPayloadCID(entry.Content)
				if err != nil || !bytes.Equal(cid, reference.CID) {
					return PublicationCarry{}, ErrPublicationCarry
				}
				entries = append(entries, publication.PayloadEntry{
					Path: entry.Path, Mode: entry.Mode,
					Size: uint64(len(entry.Content)), Content: bytes.Clone(entry.Content),
				})
			}
			carry.Entries[id] = entries
		case publication.SegmentFormSettings:
			if len(carried.Blob) != 0 || len(carried.Entries) != 0 {
				return PublicationCarry{}, ErrPublicationCarry
			}
		default:
			return PublicationCarry{}, ErrPublicationCarry
		}
		carry.Segments = append(carry.Segments, segment)
	}
	sort.Slice(carry.Segments, func(left, right int) bool {
		return carry.Segments[left].Target.ID < carry.Segments[right].Target.ID
	})
	return carry, nil
}

func publicationDropRefusal(
	drop []string,
	accepted publication.SnapshotRecord,
	configuration config.Config,
) error {
	if len(drop) == 0 {
		return nil
	}
	published := make(map[string]struct{}, len(accepted.Segments))
	for _, segment := range accepted.Segments {
		published[segment.Target.ID] = struct{}{}
	}
	previous := ""
	for _, id := range drop {
		if id == "" {
			return ErrPublicationCarry
		}
		if previous != "" && previous >= id {
			return ErrPublicationCarry
		}
		previous = id
		if _, ok := published[id]; !ok {
			return ErrPublicationCarry
		}
	}
	dropped := make(map[string]struct{}, len(drop))
	for _, id := range drop {
		dropped[id] = struct{}{}
	}
	union := 0
	for _, segment := range accepted.Segments {
		if _, ok := dropped[segment.Target.ID]; !ok {
			union++
		}
	}
	for _, target := range configuration.Targets {
		if _, ok := dropped[target.ID]; ok {
			continue
		}
		if _, ok := published[target.ID]; ok {
			continue
		}
		union++
	}
	if union == 0 {
		return ErrPublicationCarry
	}
	return nil
}

func publicationDropSet(drop []string) map[string]struct{} {
	dropped := make(map[string]struct{}, len(drop))
	for _, id := range drop {
		dropped[id] = struct{}{}
	}
	return dropped
}

func publicationConfigurationWithout(configuration config.Config, drop []string) config.Config {
	if len(drop) == 0 {
		return configuration
	}
	dropped := publicationDropSet(drop)
	targets := make([]config.Target, 0, len(configuration.Targets))
	for _, target := range configuration.Targets {
		if _, ok := dropped[target.ID]; ok {
			continue
		}
		targets = append(targets, target)
	}
	configuration.Targets = targets
	return configuration
}

func ValidatePublicationDrop(
	drop []string,
	recordRaw []byte,
	configuration config.Config,
) error {
	if len(drop) == 0 {
		return nil
	}
	record, err := publication.DecodeSnapshot(recordRaw)
	if err != nil {
		return ErrPublicationCarry
	}
	return publicationDropRefusal(drop, record, configuration)
}

func PublicationConfigurationWithoutDrop(configuration config.Config, drop []string) config.Config {
	return publicationConfigurationWithout(configuration, drop)
}

func PublicationCarryOfRecord(
	recordRaw []byte,
	configuration config.Config,
	drop []string,
) (PublicationCarry, error) {
	record, err := publication.DecodeSnapshot(recordRaw)
	if err != nil {
		return PublicationCarry{}, ErrPublicationCarry
	}
	carry := PublicationCarry{
		Payloads: make(map[string][]byte, len(record.Segments)),
		Entries:  make(map[string][]publication.PayloadEntry, len(record.Segments)),
	}
	configured := make(map[string]struct{}, len(configuration.Targets))
	for _, target := range configuration.Targets {
		configured[target.ID] = struct{}{}
	}
	dropped := publicationDropSet(drop)
	for _, segment := range record.Segments {
		if _, ok := configured[segment.Target.ID]; ok {
			continue
		}
		if _, ok := dropped[segment.Target.ID]; ok {
			continue
		}
		carry.Segments = append(carry.Segments, segment)
	}
	return carry, nil
}

func PublicationCarryOfAccepted(
	acceptedRecordRaw []byte,
	material publicationstate.AcceptedMaterial,
	configuration config.Config,
	drop []string,
) (PublicationCarry, error) {
	if len(acceptedRecordRaw) == 0 {
		return PublicationCarry{}, ErrPublicationCarry
	}
	record, err := publication.DecodeSnapshot(acceptedRecordRaw)
	if err != nil {
		return PublicationCarry{}, ErrPublicationCarry
	}
	return publicationCarryOf(record, material, configuration, drop)
}

func PublicationFloorMatchesRecord(
	floor publicationstate.Floor,
	record publication.SnapshotRecord,
) bool {
	return publicationFloorMatchesRecord(floor, record)
}

func publicationFloorMatchesRecord(
	floor publicationstate.Floor,
	record publication.SnapshotRecord,
) bool {
	if len(floor.Segments) != len(record.Segments) {
		return false
	}
	for index, segment := range record.Segments {
		if !publicationSegmentMatchesSummary(segment, floor.Segments[index]) {
			return false
		}
	}
	return true
}

func publicationSegmentMatchesSummary(
	segment publication.SnapshotSegment,
	summary publicationstate.SegmentSummary,
) bool {
	if summary.TargetID != segment.Target.ID || publicationFormOfSegment(segment) != summary.Form {
		return false
	}
	switch segment.Form {
	case publication.SegmentFormPacked:
		return bytes.Equal(summary.BlobCID, segment.Blob.CID) && summary.BlobSize == segment.Blob.Size &&
			len(summary.Entries) == 0
	case publication.SegmentFormEntries:
		if len(summary.Entries) != len(segment.Entries) || len(summary.BlobCID) != 0 ||
			summary.BlobSize != 0 {
			return false
		}
		for entryIndex, entry := range segment.Entries {
			reference := summary.Entries[entryIndex]
			if reference.Path != entry.Path || reference.Size != entry.Size ||
				!bytes.Equal(reference.CID, entry.Blob.CID) {
				return false
			}
		}
		return true
	case publication.SegmentFormSettings:
		return len(summary.Entries) == 0 && len(summary.BlobCID) == 0 && summary.BlobSize == 0 &&
			summary.Settings == publication.SettingsDigest(segment.Settings)
	}
	return false
}

func publicationFormOfSegment(segment publication.SnapshotSegment) publicationstate.PayloadForm {
	switch segment.Form {
	case publication.SegmentFormEntries:
		return publicationstate.PayloadFormFileSet
	case publication.SegmentFormSettings:
		return publicationstate.PayloadFormSettings
	default:
		return publicationstate.PayloadFormPacked
	}
}

func acceptedSnapshotFromSegments(
	record publication.SnapshotRecord,
	material publicationstate.AcceptedMaterial,
) (model.Snapshot, error) {
	snapshot := model.Snapshot{Version: model.SnapshotVersion}
	segments := make(map[string]publicationstate.AcceptedMaterialSegment, len(material.Segments))
	for _, segment := range material.Segments {
		segments[segment.Summary.TargetID] = segment
	}
	for _, segment := range record.Segments {
		materialSegment, present := segments[segment.Target.ID]
		if !present {
			return model.Snapshot{}, publication.ErrInvalidRecord
		}
		switch segment.Form {
		case publication.SegmentFormPacked:
			packed, err := publication.DecodeSegmentPayload(materialSegment.Blob, segment)
			if err != nil {
				return model.Snapshot{}, err
			}
			snapshot.Targets = append(snapshot.Targets, segment.Target)
			snapshot.Entries = append(snapshot.Entries, packed.Entries...)
		case publication.SegmentFormEntries:
			entries := make([]publication.PayloadEntry, 0, len(materialSegment.Entries))
			for _, entry := range materialSegment.Entries {
				entries = append(entries, publication.PayloadEntry{
					Path: entry.Path, Mode: entry.Mode, Size: uint64(len(entry.Content)),
					Content: bytes.Clone(entry.Content),
				})
			}
			projected, err := fileSetProjection(segment.Target, entries)
			if err != nil {
				return model.Snapshot{}, err
			}
			snapshot.Targets = append(snapshot.Targets, projected.Targets...)
			snapshot.Entries = append(snapshot.Entries, projected.Entries...)
		case publication.SegmentFormSettings:
			snapshot.Targets = append(snapshot.Targets, segment.Target)
			for _, setting := range segment.Settings {
				snapshot.Entries = append(snapshot.Entries, model.Entry{
					TargetID: segment.Target.ID,
					Setting: &model.SettingEntry{
						SchemaID: setting.SchemaID, Path: setting.Path, Key: setting.Key,
						State: setting.State, Value: setting.Value,
					},
				})
			}
		default:
			return model.Snapshot{}, publication.ErrInvalidRecord
		}
	}
	return snapshot, nil
}

type publicationBaseReason publicationReconciliationReason

const (
	publicationBaseStage       publicationReconciliationStage = "base"
	publicationBaseReasonInput publicationBaseReason          = "request_invalid"

	publicationBaseMaxUnionKeys  = 20000
	publicationBaseMaxFileBytes  = 8 << 20
	publicationBaseMaxTotalBytes = 256 << 20
)

func publicationBaseFailure(
	ctx context.Context,
	stage publicationReconciliationStage,
	reason publicationBaseReason,
	cause error,
) error {
	return publicationReconciliationFailure(ctx, stage, publicationReconciliationReason(reason), cause)
}

func capturePublicationTarget(ctx context.Context, selection publicationSelection) (publicationCapture, error) {
	switch selection.portable.Source {
	case model.SourceFiles:
		return capturePublicationFiles(ctx, selection)
	case model.SourceGNOME:
		return capturePublicationGNOME(ctx, selection)
	default:
		return publicationCapture{}, publicationBaseFailure(ctx, publicationBaseStage, publicationBaseReasonInput, nil)
	}
}

func publicationBaseLocalEntries(captured publicationCapture) ([]model.Entry, []model.EntryKey) {
	entries := make([]model.Entry, 0, len(captured.observations))
	unknown := make([]model.EntryKey, 0)
	for _, observation := range captured.observations {
		switch observation.State {
		case model.ObservationPresent:
			if observation.Entry != nil {
				entries = append(entries, *observation.Entry)
			}
		case model.ObservationUnknown:
			unknown = append(unknown, observation.Identity)
		case model.ObservationMissing, model.ObservationUntracked:
			continue
		}
	}
	return entries, unknown
}

func publicationBaseWithinBounds(
	base []model.Entry,
	local syncengine.LocalView,
	remote []model.Entry,
	untracked []model.EntryKey,
) bool {
	views := [][]model.Entry{base, local.Entries, remote}
	occurrences := []int{
		len(base),
		len(local.Entries),
		len(remote),
		len(local.Unknown),
		len(local.Untracked),
		len(untracked),
	}
	totalOccurrences := 0
	for _, count := range occurrences {
		if count < 0 || count > publicationBaseMaxUnionKeys || totalOccurrences > int(^uint(0)>>1)-count {
			return false
		}
		totalOccurrences += count
	}

	capacity := min(totalOccurrences, publicationBaseMaxUnionKeys)
	keys := make(map[model.EntryKey]struct{}, capacity)
	addKey := func(key model.EntryKey) bool {
		keys[key] = struct{}{}
		return len(keys) <= publicationBaseMaxUnionKeys
	}
	for _, view := range views {
		for _, entry := range view {
			if !addKey(entry.Identity()) {
				return false
			}
		}
	}
	for _, key := range local.Unknown {
		if !addKey(key) {
			return false
		}
	}
	for _, key := range local.Untracked {
		if !addKey(key) {
			return false
		}
	}
	for _, key := range untracked {
		if !addKey(key) {
			return false
		}
	}

	var contentBytes uint64
	for _, view := range views {
		for _, entry := range view {
			if entry.File == nil || entry.File.Kind != model.FileRegular {
				continue
			}
			size := uint64(len(entry.File.Content))
			if size > publicationBaseMaxFileBytes || size > publicationBaseMaxTotalBytes-contentBytes {
				return false
			}
			contentBytes += size
		}
	}
	return true
}

type BootstrapOutcome string

const (
	BootstrapLocalIdentityRecorded BootstrapOutcome = "local-identity-recorded"
	BootstrapNotRecorded           BootstrapOutcome = "not-recorded"
)

type BootstrapRequest struct {
	VaultName     string
	Vault         [32]byte
	KeyLayout     publication.KeyLayout
	DeviceID      string
	Alias         string
	AliasFromName bool
	AccountDID    string
}

type BootstrapResult struct {
	Outcome      BootstrapOutcome
	Vault        [32]byte
	Alias        string
	AliasDropped bool
}

func (coordinator *Coordinator) PreflightVault(
	ctx context.Context,
	vault [32]byte,
) (publication.KeyLayout, error) {
	if err := coordinator.lock(ctx); err != nil {
		return "", err
	}
	defer coordinator.mu.Unlock()
	if coordinator.deps.GenesisPreflight == nil {
		return "", errors.New("genesis preflight port is unavailable")
	}
	return coordinator.deps.GenesisPreflight.Preflight(ctx, vault)
}

func (coordinator *Coordinator) InitializeVault(
	ctx context.Context,
	request BootstrapRequest,
) (BootstrapResult, error) {
	if err := coordinator.lock(ctx); err != nil {
		return BootstrapResult{}, err
	}
	defer coordinator.mu.Unlock()
	return coordinator.initializeVaultLocked(ctx, request)
}

func (coordinator *Coordinator) initializeVaultLocked(
	ctx context.Context,
	request BootstrapRequest,
) (BootstrapResult, error) {
	if coordinator.deps.State == nil {
		return BootstrapResult{}, errors.New("bootstrap coordinator state port is unavailable")
	}
	if request.VaultName == "" {
		return BootstrapResult{}, errors.New("bootstrap vault name is required")
	}
	if request.DeviceID == "" {
		return BootstrapResult{}, errors.New("bootstrap device id is required")
	}
	vaultID := request.Vault
	if vaultID == ([32]byte{}) {
		var err error
		vaultID, err = newLocalVaultID(request.VaultName)
		if err != nil {
			return BootstrapResult{}, err
		}
	}
	if !request.KeyLayout.Valid() {
		return BootstrapResult{}, errors.New("bootstrap key layout is invalid")
	}
	result := BootstrapResult{Outcome: BootstrapNotRecorded, Vault: vaultID, Alias: request.Alias}
	selection := state.VaultSelection{
		Vault:      vaultID,
		DeviceID:   request.DeviceID,
		RecordedAt: coordinator.deps.Clock().Unix(),
		Alias:      request.Alias,
		AccountDID: request.AccountDID,
	}
	if err := coordinator.deps.State.PutVaultSelection(ctx, selection); err != nil {
		if !request.AliasFromName || !errors.Is(err, state.ErrVaultSelectionAliasExists) {
			return result, fmt.Errorf("record the local vault selection: %w", err)
		}
		selection.Alias = ""
		if retryErr := coordinator.deps.State.PutVaultSelection(ctx, selection); retryErr != nil {
			return result, fmt.Errorf("record the local vault selection: %w", retryErr)
		}
		result.Alias = ""
		result.AliasDropped = true
	}
	result.Outcome = BootstrapLocalIdentityRecorded
	return result, nil
}

func MintVaultIdentity(vaultName string) ([32]byte, error) {
	return newLocalVaultID(vaultName)
}

func newLocalVaultID(vaultName string) ([32]byte, error) {
	seed := make([]byte, 32)
	if _, err := rand.Read(seed); err != nil {
		return [32]byte{}, fmt.Errorf("mint a local vault identity: %w", err)
	}
	preimage := append([]byte("dottie/v2/vault\x00"), []byte(vaultName)...)
	preimage = append(preimage, 0)
	preimage = append(preimage, seed...)
	return sha256.Sum256(preimage), nil
}

var (
	ErrNoVaultSelection        = errors.New("no local vault selection")
	ErrAmbiguousVaultSelection = errors.New("multiple local vault selections require an explicit vault")
	ErrGNOMEReapproval         = errors.New("GNOME category approval requires re-approval")
	ErrUnapprovedEntry         = errors.New("remote or base entry is not approved by local target policy")
	ErrRevokeApprovalMismatch  = errors.New(
		"revocation approval fingerprint does not match the current verified device",
	)
)

type ConfigPort interface {
	Load(context.Context) (config.Config, error)
	Snapshot(context.Context) (config.Snapshot, error)
	Update(context.Context, config.Token, func(config.Config) (config.Config, error)) (config.Snapshot, error)
}

type ConfigGuard interface {
	Release()
}

type ReviewSource interface {
	Acquire(context.Context) (publicationstate.LocalReviewContext, config.Token, ConfigGuard, error)
}

type CapturePort interface {
	Capture(context.Context, config.Target, string) (files.Result, error)
}

type SettingsPort interface {
	Resolve(context.Context, string, string, string) (string, error)
	Capture(context.Context, string, []SettingRef) (SettingsCapture, error)
	Backend() syncengine.SettingsBackend
}

type GenesisPreflightPort interface {
	Preflight(context.Context, [32]byte) (publication.KeyLayout, error)
}

type VaultSelection struct {
	Vault      [32]byte
	DeviceID   string
	Alias      string
	AccountDID string
	Backend    string
	Layout     string
}

type SettingRef struct {
	SchemaID string
	Path     string
	Key      string
}

type SettingsCapture struct {
	Entries []model.Entry
	Unknown []model.EntryKey
}

type Dependencies struct {
	Config           ConfigPort
	State            *state.Store
	Files            CapturePort
	Settings         SettingsPort
	GenesisPreflight GenesisPreflightPort
	Clock            func() time.Time
	Filesystem       files.ApplyFileSystem
	Paths            platform.Paths
}

type StatusState string

const (
	StatusCaptured            StatusState = "captured"
	StatusPending             StatusState = "pending"
	StatusCommitted           StatusState = "committed"
	StatusDownloaded          StatusState = "downloaded"
	StatusApplied             StatusState = "applied"
	StatusSkipped             StatusState = "skipped"
	StatusConflicted          StatusState = "conflicted"
	StatusUnknown             StatusState = "unknown"
	StatusLocked              StatusState = "locked"
	StatusAuthExpired         StatusState = "auth-expired"
	StatusFreshnessUnverified StatusState = "freshness-unverified"
	StatusBaseRecordingFailed StatusState = "base-recording-failed"
	StatusNoOp                StatusState = "no-op"
	StatusQueued              StatusState = "queued"
	StatusStarved             StatusState = "starved"
	StatusFenceLost           StatusState = "fence-lost"
	StatusSuperseded          StatusState = "superseded"
	StatusUnavailable         StatusState = "unavailable"
	StatusRejected            StatusState = "rejected"
)

type Status struct {
	Vaults         []VaultSelection
	AdoptedVault   [32]byte
	AdoptedBackend string
	AdoptedLayout  string
	Targets        []TargetStatus
}

type TargetStatus struct {
	ID     string
	Source string
	Mode   config.Mode
	State  StatusState
	Reason string
	Items  int
}

var (
	ErrPublicationReaderInput    = errors.New("publication reader configuration is incomplete")
	ErrPublicationReaderIdentity = errors.New("publication reader refuses the configured identity")
	ErrPublicationReaderAccepted = errors.New("publication reader refuses the accepted publication")
)

type PublicationReaderConfig struct {
	Binding publicationstate.Binding
	DID     string
	Session *atproto.Session
	Adapter *ATProtoMaterialTransport
	Blobs   atproto.BlobReader
}

type PublicationReader struct {
	binding publicationstate.Binding
	did     string
	session *atproto.Session
	adapter *ATProtoMaterialTransport
	blobs   atproto.BlobReader
}

type AcceptedPublication struct {
	View    publicationstate.SuppliedRepositoryView
	Payload publication.Payload
}

func NewPublicationReader(config PublicationReaderConfig) (*PublicationReader, error) {
	reader := &PublicationReader{
		binding: config.Binding, did: config.DID, session: config.Session,
		adapter: config.Adapter, blobs: config.Blobs,
	}
	if reader.did == "" || reader.session == nil || reader.adapter == nil || reader.blobs.Transport == nil {
		return nil, ErrPublicationReaderInput
	}
	return reader, nil
}

func (reader *PublicationReader) ReadView(ctx context.Context) (publicationstate.SuppliedRepositoryView, error) {
	if err := reader.authorize(); err != nil {
		return publicationstate.SuppliedRepositoryView{}, err
	}
	return reader.adapter.ReadView(ctx)
}

func (reader *PublicationReader) ReadAcceptedPayload(ctx context.Context) (AcceptedPublication, error) {
	view, err := reader.ReadView(ctx)
	if err != nil {
		return AcceptedPublication{}, err
	}
	if len(view.Head) == 0 || len(view.Snapshots) == 0 {
		return AcceptedPublication{}, errors.Join(ErrPublicationReaderAccepted, atproto.ErrReadRecordMissing)
	}
	selected := view.Snapshots[len(view.Snapshots)-1]
	record, err := publication.DecodeSnapshot(selected.Raw)
	if err != nil {
		return AcceptedPublication{}, errors.Join(ErrPublicationReaderAccepted, err)
	}
	payload, err := publication.ResolvePayload(
		record,
		publicationReaderPayloadLimits(),
		func(reference publication.BlobReference) ([]byte, error) {
			return reader.blobs.FetchBlob(ctx, reader.did, reference.CID, int64(reference.Size))
		},
	)
	if err != nil {
		return AcceptedPublication{}, errors.Join(ErrPublicationReaderAccepted, err)
	}
	return AcceptedPublication{View: view, Payload: payload}, nil
}

func publicationReaderPayloadLimits() publication.PayloadLimits {
	limits := publicationstate.DefaultAttemptLimits()
	return publication.PayloadLimits{
		MaxEntries:    int(limits.ManagedObjects),
		MaxEntryBytes: uint64(publicationApplyMaxObservedBytes),
		MaxTotalBytes: limits.CustodyBytes,
	}
}

func (reader *PublicationReader) authorize() error {
	if reader == nil || reader.session == nil || reader.adapter == nil || reader.blobs.Transport == nil {
		return ErrPublicationReaderInput
	}
	if err := reader.adapter.join(); err != nil {
		return err
	}
	if reader.did != reader.adapter.did || reader.binding != reader.adapter.binding ||
		reader.session.DID != reader.did {
		return ErrPublicationReaderIdentity
	}
	return reader.session.RequirePublicationScopes()
}

type FileConfigPort struct {
	Paths platform.Paths
}

func (port FileConfigPort) Load(context.Context) (config.Config, error) {
	return config.Load(port.Paths)
}

func (port FileConfigPort) Snapshot(context.Context) (config.Snapshot, error) {
	return config.OpenSnapshot(port.Paths)
}

func (port FileConfigPort) Update(
	_ context.Context,
	expected config.Token,
	mutate func(config.Config) (config.Config, error),
) (config.Snapshot, error) {
	return config.Update(port.Paths, expected, mutate)
}

func (port FileConfigPort) Acquire(
	context.Context,
) (publicationstate.LocalReviewContext, config.Token, ConfigGuard, error) {
	snapshot, guard, err := config.AcquireReader(port.Paths)
	if err != nil {
		return publicationstate.LocalReviewContext{}, config.Token{}, nil, err
	}
	review := publicationstate.LocalReviewContext{
		SelectionDigest: snapshot.Selection.Digest, SelectionRevision: snapshot.Selection.Revision,
		ApprovalDigest: snapshot.Approval.Digest, ApprovalRevision: snapshot.Approval.Revision,
	}
	return review, snapshot.Token, guard, nil
}

func (coordinator *Coordinator) UpdateConfig(
	ctx context.Context,
	update func(config.Config) (config.Config, error),
) (config.Config, error) {
	if update == nil || coordinator.deps.Config == nil {
		return config.Config{}, errors.New("coordinator config update is unavailable")
	}
	if err := coordinator.lock(ctx); err != nil {
		return config.Config{}, err
	}
	defer coordinator.mu.Unlock()
	snapshot, err := coordinator.deps.Config.Snapshot(ctx)
	if err != nil {
		return config.Config{}, err
	}
	updated, err := coordinator.deps.Config.Update(ctx, snapshot.Token, update)
	if err != nil {
		return config.Config{}, err
	}
	return updated.Config, nil
}
