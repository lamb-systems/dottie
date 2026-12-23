package service

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/binary"
	"errors"
	"reflect"
	"slices"

	"github.com/lamb-systems/dottie/internal/config"
	"github.com/lamb-systems/dottie/internal/model"
	"github.com/lamb-systems/dottie/internal/publication"
	"github.com/lamb-systems/dottie/internal/publicationstate"
	"github.com/lamb-systems/dottie/internal/remote/atproto"
	"github.com/lamb-systems/dottie/internal/source/files"
)

var (
	ErrPublishMaterial           = errors.New("publication material refused")
	ErrConfigChangedSincePrepare = errors.New("configuration changed since the publication was prepared")
	ErrReviewMismatch            = errors.New("publication review identity does not match the configuration")
)

const (
	materialProposalTag        = "dottie/material-proposal/v1"
	materialFileSetProposalTag = "dottie/material-proposal/file-set/v1"
)

type publishMaterialStage string
type publishMaterialReason string

type publishMaterialError struct {
	stage  publishMaterialStage
	reason publishMaterialReason
	cause  error
}

func (e *publishMaterialError) Error() string {
	return "publication material: " + string(e.stage) + "/" + string(e.reason)
}

func (e *publishMaterialError) Is(target error) bool { return target == ErrPublishMaterial }
func (e *publishMaterialError) Unwrap() error        { return e.cause }
func (e *publishMaterialError) Stage() string        { return string(e.stage) }
func (e *publishMaterialError) Reason() string       { return string(e.reason) }

const (
	publishMaterialStageInput      publishMaterialStage = "input"
	publishMaterialStagePosition   publishMaterialStage = "position"
	publishMaterialStageView       publishMaterialStage = "view"
	publishMaterialStageBatch      publishMaterialStage = "batch"
	publishMaterialStageConsent    publishMaterialStage = "consent"
	publishMaterialStageUpload     publishMaterialStage = "upload"
	publishMaterialStageSubmission publishMaterialStage = "submission"
	publishMaterialStageOutcome    publishMaterialStage = "outcome"

	publishMaterialReasonRequestInvalid publishMaterialReason = "request_invalid"
	publishMaterialReasonCanceled       publishMaterialReason = "canceled"
	publishMaterialReasonPosition       publishMaterialReason = "position_invalid"
	publishMaterialReasonView           publishMaterialReason = "view_invalid"
	publishMaterialReasonObservation    publishMaterialReason = "observation_stale"
	publishMaterialReasonBatch          publishMaterialReason = "batch_invalid"
	publishMaterialReasonConfirmation   publishMaterialReason = "confirmation_mismatch"
	publishMaterialReasonBlob           publishMaterialReason = "blob_mismatch"
	publishMaterialReasonSubmission     publishMaterialReason = "submission_mismatch"
	publishMaterialReasonUpload         publishMaterialReason = "upload_failed"
	publishMaterialReasonUnresolved     publishMaterialReason = "submission_unresolved"
	publishMaterialReasonRejected       publishMaterialReason = "submission_rejected"
	publishMaterialReasonOutcome        publishMaterialReason = "outcome_not_current"
	publishMaterialReasonReview         publishMaterialReason = "review_changed"
	publishMaterialReasonReviewMismatch publishMaterialReason = "review_mismatch"
)

const materialHeadKey = publication.HeadRKeySelf

const materialRegistryKey = "self"

type MaterialTransport interface {
	UploadPayload(ctx context.Context, payload []byte) (publication.BlobReference, error)
	PrepareWrites(ctx context.Context, batch MaterialWriteBatch) (MaterialPreparedWrites, error)
	SendWrites(ctx context.Context, prepared MaterialPreparedWrites) (MaterialWriteOutcome, error)
	ReadView(ctx context.Context) (publicationstate.SuppliedRepositoryView, error)
	CreateRegistry(
		ctx context.Context,
		expected publicationstate.SuppliedContext,
		request MaterialRegistryRequest,
	) (MaterialRegistryOutcome, error)
}

type MaterialRegistryRequest struct {
	Vault [32]byte
	Alias string
}

type MaterialRegistryStatus string

const (
	MaterialRegistryCreated    MaterialRegistryStatus = "created"
	MaterialRegistryPresent    MaterialRegistryStatus = "present"
	MaterialRegistryMoved      MaterialRegistryStatus = "moved"
	MaterialRegistryNotGranted MaterialRegistryStatus = "not_granted"
	MaterialRegistryUnverified MaterialRegistryStatus = "unverified"
	MaterialRegistryUpdated    MaterialRegistryStatus = "updated"
	MaterialRegistryConflict   MaterialRegistryStatus = "conflict"
	MaterialRegistryCapacity   MaterialRegistryStatus = "capacity"
	MaterialRegistryRefused    MaterialRegistryStatus = "refused"
	MaterialRegistryUnknown    MaterialRegistryStatus = "unknown"
)

type MaterialRegistryOutcome struct {
	Status MaterialRegistryStatus
}

type MaterialWriteBatch struct {
	SnapshotCollection    string
	SnapshotKey           string
	SnapshotRecord        []byte
	ExpectedSnapshotCID   []byte
	SnapshotCreateOnly    bool
	HeadCollection        string
	HeadKey               string
	HeadRecord            []byte
	HeadCreate            bool
	ExpectedPredecessor   *publicationstate.RecordReference
	ExpectedContext       publicationstate.SuppliedContext
	RequiresAtomicBatch   bool
	RequiresCreateExclude bool
	RequiresPolicyCheck   bool
}

type MaterialWriteOutcome struct {
	Committed bool
}

type MaterialPreparedWrites struct {
	Secret   string
	Dispatch int
}

type materialWriteDispatch struct {
	prepared MaterialPreparedWrites
	sent     bool
}

func (dispatch *materialWriteDispatch) ready() bool {
	return !dispatch.sent && dispatch.prepared.Secret != "" && dispatch.prepared.Dispatch == 1
}

func (dispatch *materialWriteDispatch) send(
	ctx context.Context,
	transport MaterialTransport,
) error {
	if !dispatch.ready() {
		return publishMaterialFailure(
			ctx,
			publishMaterialStageSubmission,
			publishMaterialReasonSubmission,
			nil,
		)
	}
	dispatch.sent = true
	outcome, err := transport.SendWrites(ctx, dispatch.prepared)
	if err != nil {
		return publishMaterialFailure(
			ctx,
			publishMaterialStageSubmission,
			publishMaterialReasonUnresolved,
			err,
		)
	}
	if !outcome.Committed {
		return publishMaterialFailure(
			ctx,
			publishMaterialStageSubmission,
			publishMaterialReasonUnresolved,
			nil,
		)
	}
	return nil
}

type MaterialPublishRequest struct {
	Store         *publicationstate.Store
	Transport     MaterialTransport
	Binding       publicationstate.Binding
	Form          publication.PayloadForm
	Snapshot      model.Snapshot
	Accepted      *PublicationAccepted
	Carry         PublicationCarry
	PublicationID [16]byte
	Reviews       ReviewSource
}

type MaterialPublishProposal struct {
	Store         *publicationstate.Store
	Transport     MaterialTransport
	Binding       publicationstate.Binding
	Form          publication.PayloadForm
	Review        publicationstate.LocalReviewContext
	ConfigToken   config.Token
	ProposalToken [32]byte
	Reviews       ReviewSource
	PublicationID [16]byte
	View          publicationstate.SuppliedRepositoryView
	Candidate     publicationstate.CandidateInput
	Proposal      publicationstate.AttemptProposal
	Batch         MaterialWriteBatch
	Confirmation  [32]byte
}

type MaterialPublishResult struct {
	Floor    publicationstate.Floor
	Attempt  publicationstate.Attempt
	Outcome  publicationstate.AttemptOutcome
	Registry MaterialRegistryOutcome
}

func (coordinator *Coordinator) PreparePublishMaterial(
	ctx context.Context,
	request MaterialPublishRequest,
) (MaterialPublishProposal, error) {
	if err := coordinator.lock(ctx); err != nil {
		return MaterialPublishProposal{}, err
	}
	defer coordinator.mu.Unlock()
	if !validMaterialPublishRequest(request) {
		return MaterialPublishProposal{}, publishMaterialFailure(
			ctx,
			publishMaterialStageInput,
			publishMaterialReasonRequestInvalid,
			nil,
		)
	}
	if err := ctx.Err(); err != nil {
		return MaterialPublishProposal{}, publishMaterialFailure(
			ctx,
			publishMaterialStageInput,
			publishMaterialReasonCanceled,
			err,
		)
	}
	review, configToken, guard, err := request.Reviews.Acquire(ctx)
	if err != nil {
		return MaterialPublishProposal{}, publishMaterialFailure(
			ctx,
			publishMaterialStageConsent,
			publishMaterialReasonReview,
			err,
		)
	}
	defer guard.Release()
	floor, present, err := request.Store.Load(ctx)
	if err != nil {
		return MaterialPublishProposal{}, err
	}
	if present && floor.Binding != request.Binding {
		return MaterialPublishProposal{}, publishMaterialFailure(
			ctx,
			publishMaterialStagePosition,
			publishMaterialReasonPosition,
			nil,
		)
	}
	accepted := (*PublicationAccepted)(nil)
	if acceptedCacheUsable(request.Accepted, floor, present) {
		accepted = request.Accepted
	}
	if accepted == nil && present {
		material, err := request.Store.ReadAcceptedMaterial(ctx, request.Binding, floor)
		if err != nil {
			return MaterialPublishProposal{}, err
		}
		snapshot, err := publicationAcceptedSnapshotOfMaterial(material)
		if err != nil {
			return MaterialPublishProposal{}, err
		}
		accepted = publicationAcceptedOfSnapshot(floor.RecordCID, snapshot)
	}
	if accepted != nil {
		if err := publicationRebindRefusal(accepted.Targets, request.Snapshot.Targets); err != nil {
			return MaterialPublishProposal{}, err
		}
	}
	view, err := request.Transport.ReadView(ctx)
	if err != nil {
		return MaterialPublishProposal{}, publishMaterialFailure(
			ctx,
			publishMaterialStageView,
			publishMaterialReasonView,
			err,
		)
	}
	if view.Origin != request.Binding {
		return MaterialPublishProposal{}, publishMaterialFailure(
			ctx,
			publishMaterialStageView,
			publishMaterialReasonView,
			nil,
		)
	}
	var acceptedPaths PublicationAcceptedPaths
	if accepted != nil {
		acceptedPaths = accepted.Paths
	}
	candidate, batch, err := buildPublicationMaterial(
		request.Binding,
		request.Snapshot,
		floor,
		present,
		acceptedPaths,
		request.Carry,
		view,
		request.PublicationID,
	)
	if err != nil {
		return MaterialPublishProposal{}, publishMaterialFailure(
			ctx,
			publishMaterialStageBatch,
			publishMaterialReasonBatch,
			err,
		)
	}
	attemptProposal, err := request.Store.PrepareAttempt(ctx, candidate, view, review)
	if err != nil {
		return MaterialPublishProposal{}, err
	}
	sealed, err := publication.DecodeSnapshot(candidate.SnapshotRecord)
	if err != nil {
		return MaterialPublishProposal{}, publishMaterialFailure(
			ctx,
			publishMaterialStageBatch,
			publishMaterialReasonBatch,
			err,
		)
	}
	proposalToken, err := materialProposalToken(review, candidate, request.PublicationID)
	if err != nil {
		return MaterialPublishProposal{}, publishMaterialFailure(
			ctx,
			publishMaterialStageBatch,
			publishMaterialReasonBatch,
			err,
		)
	}
	return MaterialPublishProposal{
		Store:         request.Store,
		Transport:     request.Transport,
		Binding:       request.Binding,
		Form:          sealed.PayloadForm(),
		Review:        review,
		ConfigToken:   configToken,
		ProposalToken: proposalToken,
		Reviews:       request.Reviews,
		PublicationID: request.PublicationID,
		View:          cloneMaterialView(view),
		Candidate:     cloneMaterialCandidate(candidate),
		Proposal:      attemptProposal,
		Batch:         batch,
		Confirmation:  attemptProposal.Confirmation,
	}, nil
}

func (coordinator *Coordinator) PublishMaterial(
	ctx context.Context,
	proposal MaterialPublishProposal,
	confirmation [32]byte,
) (MaterialPublishResult, error) {
	if err := coordinator.lock(ctx); err != nil {
		return MaterialPublishResult{}, err
	}
	defer coordinator.mu.Unlock()
	if !validMaterialPublishProposal(proposal) {
		return MaterialPublishResult{}, publishMaterialFailure(
			ctx,
			publishMaterialStageInput,
			publishMaterialReasonRequestInvalid,
			nil,
		)
	}
	if err := ctx.Err(); err != nil {
		return MaterialPublishResult{}, publishMaterialFailure(
			ctx,
			publishMaterialStageInput,
			publishMaterialReasonCanceled,
			err,
		)
	}
	if !bytes.Equal(confirmation[:], proposal.Confirmation[:]) ||
		!bytes.Equal(confirmation[:], proposal.Proposal.Confirmation[:]) {
		return MaterialPublishResult{}, publishMaterialFailure(
			ctx,
			publishMaterialStageConsent,
			publishMaterialReasonConfirmation,
			nil,
		)
	}
	bound, err := materialProposalToken(proposal.Review, proposal.Candidate, proposal.PublicationID)
	if err != nil || bound != proposal.ProposalToken {
		return MaterialPublishResult{}, publishMaterialFailure(
			ctx,
			publishMaterialStageConsent,
			publishMaterialReasonReviewMismatch,
			ErrReviewMismatch,
		)
	}
	expected, err := newMaterialWriteBatch(
		proposal.Binding,
		proposal.Proposal.CapturedFloor,
		proposal.View,
		proposal.Candidate,
	)
	if err != nil || !sameMaterialWriteBatch(expected, proposal.Batch) {
		return MaterialPublishResult{}, publishMaterialFailure(
			ctx,
			publishMaterialStageBatch,
			publishMaterialReasonBatch,
			err,
		)
	}
	sealed, err := publication.DecodeSnapshot(proposal.Batch.SnapshotRecord)
	if err != nil || sealed.PayloadForm() != proposal.Form {
		return MaterialPublishResult{}, publishMaterialFailure(
			ctx,
			publishMaterialStageBatch,
			publishMaterialReasonBlob,
			err,
		)
	}
	if err := verifyCandidateMaterial(proposal.Candidate, sealed); err != nil {
		return MaterialPublishResult{}, publishMaterialFailure(
			ctx,
			publishMaterialStageBatch,
			publishMaterialReasonBlob,
			err,
		)
	}
	observation, err := proposal.Transport.ReadView(ctx)
	if err != nil {
		return MaterialPublishResult{}, publishMaterialFailure(
			ctx,
			publishMaterialStageView,
			publishMaterialReasonView,
			err,
		)
	}
	if observation.Origin != proposal.Binding || observation.Scope != proposal.View.Scope ||
		!sameMaterialContext(observation.SuppliedContext, proposal.Batch.ExpectedContext) {
		return MaterialPublishResult{}, publishMaterialFailure(
			ctx,
			publishMaterialStageView,
			publishMaterialReasonObservation,
			nil,
		)
	}

	id := proposal.Proposal.AttemptID
	attempt, err := proposal.Store.CreateAttempt(
		ctx,
		proposal.Proposal.StateToken,
		proposal.Candidate,
		proposal.View,
		proposal.Review,
		confirmation,
	)
	if err != nil {
		return MaterialPublishResult{}, err
	}
	if attempt.ID != id {
		return MaterialPublishResult{
			Attempt: attempt,
		}, publishMaterialFailure(
			ctx,
			publishMaterialStageSubmission,
			publishMaterialReasonSubmission,
			nil,
		)
	}
	uploadProposal, err := proposal.Store.PrepareDispatch(
		ctx,
		id,
		publicationstate.DispatchUpload,
		proposal.View,
		proposal.Review,
	)
	if err != nil {
		return MaterialPublishResult{Attempt: attempt}, err
	}
	upload, err := proposal.Store.BeginUpload(
		ctx,
		id,
		uploadProposal.StateToken,
		proposal.View,
		proposal.Review,
		uploadProposal.Confirmation,
	)
	if err != nil {
		return MaterialPublishResult{Attempt: attempt}, err
	}
	var uploadedRefs []publicationstate.PayloadEntryReference
	entryIndex := 0
	for index, segment := range sealed.Segments {
		if index >= len(upload.Segments) || index >= len(upload.Payloads) {
			return MaterialPublishResult{Attempt: attempt}, publishMaterialFailure(
				ctx, publishMaterialStageUpload, publishMaterialReasonBlob, nil,
			)
		}
		switch segment.Form {
		case publication.SegmentFormPacked:
			payload := upload.Payloads[index]
			if err := publication.VerifyPayload(payload, segment.Blob); err != nil {
				return MaterialPublishResult{Attempt: attempt}, publishMaterialFailure(
					ctx, publishMaterialStageUpload, publishMaterialReasonBlob, err,
				)
			}
			uploaded, err := proposal.Transport.UploadPayload(ctx, payload)
			if err != nil {
				return MaterialPublishResult{Attempt: attempt}, publishMaterialFailure(
					ctx, publishMaterialStageUpload, publishMaterialReasonUpload, err,
				)
			}
			if !sameMaterialBlob(uploaded, segment.Blob) || uploaded.MIMEType != segment.Blob.MIMEType {
				return MaterialPublishResult{Attempt: attempt}, publishMaterialFailure(
					ctx, publishMaterialStageUpload, publishMaterialReasonBlob, nil,
				)
			}
		case publication.SegmentFormEntries:
			for _, entry := range segment.Entries {
				if entryIndex >= len(upload.Entries) {
					return MaterialPublishResult{Attempt: attempt}, publishMaterialFailure(
						ctx, publishMaterialStageUpload, publishMaterialReasonBlob, nil,
					)
				}
				supplied := upload.Entries[entryIndex]
				entryIndex++
				if supplied.Path != entry.Path || !sameMaterialBlob(supplied.Blob, entry.Blob) {
					return MaterialPublishResult{Attempt: attempt}, publishMaterialFailure(
						ctx, publishMaterialStageUpload, publishMaterialReasonBlob, nil,
					)
				}
				contentCID, err := publication.RawPayloadCID(supplied.Payload)
				if err != nil || !bytes.Equal(contentCID, entry.Blob.CID) {
					return MaterialPublishResult{Attempt: attempt}, publishMaterialFailure(
						ctx, publishMaterialStageUpload, publishMaterialReasonBlob, err,
					)
				}
				uploaded, err := proposal.Transport.UploadPayload(ctx, supplied.Payload)
				if err != nil {
					return MaterialPublishResult{Attempt: attempt}, publishMaterialFailure(
						ctx, publishMaterialStageUpload, publishMaterialReasonUpload, err,
					)
				}
				if !sameMaterialBlob(uploaded, entry.Blob) {
					return MaterialPublishResult{Attempt: attempt}, publishMaterialFailure(
						ctx, publishMaterialStageUpload, publishMaterialReasonBlob, nil,
					)
				}
				uploadedRefs = append(uploadedRefs, publicationstate.PayloadEntryReference{
					Path: entry.Path, CID: bytes.Clone(uploaded.CID), Size: uploaded.Size,
				})
			}
		case publication.SegmentFormSettings:
		default:
			return MaterialPublishResult{Attempt: attempt}, publishMaterialFailure(
				ctx, publishMaterialStageUpload, publishMaterialReasonBlob, nil,
			)
		}
	}
	if entryIndex != len(upload.Entries) {
		return MaterialPublishResult{Attempt: attempt}, publishMaterialFailure(
			ctx, publishMaterialStageUpload, publishMaterialReasonBlob, nil,
		)
	}
	review, configToken, guard, err := proposal.Reviews.Acquire(ctx)
	if err != nil {
		return MaterialPublishResult{
			Attempt: attempt,
		}, publishMaterialFailure(
			ctx,
			publishMaterialStageConsent,
			publishMaterialReasonReview,
			err,
		)
	}
	defer guard.Release()
	if review != proposal.Review {
		if configToken == proposal.ConfigToken {
			return MaterialPublishResult{
				Attempt: attempt,
			}, publishMaterialFailure(
				ctx,
				publishMaterialStageConsent,
				publishMaterialReasonReviewMismatch,
				ErrReviewMismatch,
			)
		}
		return MaterialPublishResult{
			Attempt: attempt,
		}, publishMaterialFailure(
			ctx,
			publishMaterialStageConsent,
			publishMaterialReasonReview,
			ErrConfigChangedSincePrepare,
		)
	}
	prepared, err := proposal.Transport.PrepareWrites(ctx, cloneMaterialWriteBatch(proposal.Batch))
	if err != nil {
		return MaterialPublishResult{
			Attempt: attempt,
		}, publishMaterialFailure(
			ctx,
			publishMaterialStageBatch,
			publishMaterialReasonBatch,
			err,
		)
	}
	dispatch := materialWriteDispatch{prepared: prepared}
	if !dispatch.ready() {
		return MaterialPublishResult{
			Attempt: attempt,
		}, publishMaterialFailure(
			ctx,
			publishMaterialStageSubmission,
			publishMaterialReasonSubmission,
			nil,
		)
	}
	submissionProposal, err := proposal.Store.PrepareDispatch(
		ctx,
		id,
		publicationstate.DispatchSubmission,
		proposal.View,
		proposal.Review,
	)
	if err != nil {
		return MaterialPublishResult{Attempt: attempt}, err
	}
	var submission publicationstate.SubmissionMaterial
	if publicationSegmentsCarryEntries(sealed.Segments) {
		submission, err = proposal.Store.BeginFileSetSubmission(
			ctx,
			id,
			submissionProposal.StateToken,
			proposal.View,
			proposal.Review,
			submissionProposal.Confirmation,
			uploadedRefs,
		)
	} else {
		submission, err = proposal.Store.BeginSubmission(
			ctx,
			id,
			submissionProposal.StateToken,
			proposal.View,
			proposal.Review,
			submissionProposal.Confirmation,
		)
	}
	if err != nil {
		return MaterialPublishResult{Attempt: attempt}, err
	}
	if !sameMaterialWriteBatch(proposal.Batch, materialWriteBatchFromSubmission(submission)) {
		return MaterialPublishResult{
			Attempt: attempt,
		}, publishMaterialFailure(
			ctx,
			publishMaterialStageSubmission,
			publishMaterialReasonSubmission,
			nil,
		)
	}
	if err := dispatch.send(ctx, proposal.Transport); err != nil {
		if !errors.Is(err, ErrMaterialSubmissionRejected) {
			return MaterialPublishResult{Attempt: attempt}, err
		}
		return coordinator.retireRejectedMaterialSubmission(ctx, proposal, attempt, err)
	}
	resolved, err := proposal.Transport.ReadView(ctx)
	if err != nil {
		return MaterialPublishResult{
			Attempt: attempt,
		}, publishMaterialFailure(
			ctx,
			publishMaterialStageOutcome,
			publishMaterialReasonView,
			err,
		)
	}
	loaded, err := proposal.Store.LoadAttempt(ctx, id)
	if err != nil {
		return MaterialPublishResult{Attempt: attempt}, err
	}
	resolution, err := proposal.Store.ResolveAttempt(ctx, id, loaded.StateDigest, resolved)
	if err != nil {
		return MaterialPublishResult{Attempt: attempt}, err
	}
	if resolution.Outcome != publicationstate.OutcomeCurrent || resolution.Attempt.ID != id {
		return MaterialPublishResult{
			Attempt: resolution.Attempt,
			Outcome: resolution.Outcome,
		}, publishMaterialFailure(
			ctx,
			publishMaterialStageOutcome,
			publishMaterialReasonOutcome,
			nil,
		)
	}
	finalization, err := proposal.Store.FinalizeAttempt(ctx, id, resolution.Attempt.StateDigest, resolved)
	if err != nil {
		return MaterialPublishResult{Attempt: resolution.Attempt, Outcome: resolution.Outcome}, err
	}
	return MaterialPublishResult{
		Floor:    finalization.Floor,
		Attempt:  finalization.Attempt,
		Outcome:  resolution.Outcome,
		Registry: coordinator.createPublishedRegistry(ctx, proposal, resolved),
	}, nil
}

func (coordinator *Coordinator) localVaultAlias(
	ctx context.Context,
	binding publicationstate.Binding,
) (string, error) {
	if coordinator.deps.State == nil {
		return "", nil
	}
	selections, err := coordinator.deps.State.VaultSelections(ctx)
	if err != nil {
		return "", err
	}
	for _, selection := range selections {
		if selection.Vault == binding.Vault && selection.AccountDID == binding.AccountDID {
			return selection.Alias, nil
		}
	}
	return "", nil
}

func (coordinator *Coordinator) createPublishedRegistry(
	ctx context.Context,
	proposal MaterialPublishProposal,
	confirmed publicationstate.SuppliedRepositoryView,
) MaterialRegistryOutcome {
	alias, err := coordinator.localVaultAlias(ctx, confirmed.Origin)
	if err != nil {
		return MaterialRegistryOutcome{Status: MaterialRegistryUnknown}
	}
	outcome, err := proposal.Transport.CreateRegistry(
		ctx,
		confirmed.SuppliedContext,
		MaterialRegistryRequest{Vault: confirmed.Origin.Vault, Alias: alias},
	)
	if err != nil {
		if outcome.Status == "" {
			return MaterialRegistryOutcome{Status: MaterialRegistryUnknown}
		}
		return outcome
	}
	return outcome
}

func (coordinator *Coordinator) retireRejectedMaterialSubmission(
	ctx context.Context,
	proposal MaterialPublishProposal,
	attempt publicationstate.Attempt,
	cause error,
) (MaterialPublishResult, error) {
	refusal := publishMaterialFailure(ctx, publishMaterialStageSubmission, publishMaterialReasonRejected, cause)
	submitted, err := proposal.Store.LoadAttempt(ctx, attempt.ID)
	if err != nil {
		return MaterialPublishResult{Attempt: attempt}, errors.Join(refusal, err)
	}
	rejected, err := proposal.Store.RejectAttempt(ctx, submitted.ID, submitted.StateDigest)
	if err != nil {
		return MaterialPublishResult{Attempt: submitted}, errors.Join(refusal, err)
	}
	return MaterialPublishResult{Attempt: rejected, Outcome: publicationstate.OutcomeRejected}, refusal
}

func newMaterialWriteBatch(
	binding publicationstate.Binding,
	captured *publicationstate.Floor,
	view publicationstate.SuppliedRepositoryView,
	candidate publicationstate.CandidateInput,
) (MaterialWriteBatch, error) {
	snapshot, err := publication.DecodeSnapshot(candidate.SnapshotRecord)
	if err != nil {
		return MaterialWriteBatch{}, err
	}
	key, err := publication.SequenceKey(snapshot.PublicationSeq)
	if err != nil || key != candidate.SnapshotKey {
		return MaterialWriteBatch{}, errors.New("publication material candidate key does not match its sequence")
	}
	if err := verifyCandidateMaterial(candidate, snapshot); err != nil {
		return MaterialWriteBatch{}, err
	}
	if err := publication.VerifyHeadBinding(
		candidate.HeadRecord,
		candidate.SnapshotRecord,
		candidate.SnapshotKey,
	); err != nil {
		return MaterialWriteBatch{}, err
	}
	snapshotCID, err := publication.RecordCID(candidate.SnapshotRecord)
	if err != nil {
		return MaterialWriteBatch{}, err
	}
	batch := MaterialWriteBatch{
		SnapshotCollection: publication.SnapshotNSID,
		SnapshotKey:        candidate.SnapshotKey,
		SnapshotRecord: bytes.Clone(
			candidate.SnapshotRecord,
		),
		ExpectedSnapshotCID:   snapshotCID,
		SnapshotCreateOnly:    true,
		HeadCollection:        publication.HeadNSID,
		HeadKey:               materialHeadKey,
		HeadRecord:            bytes.Clone(candidate.HeadRecord),
		HeadCreate:            captured == nil,
		ExpectedContext:       cloneMaterialContext(view.SuppliedContext),
		RequiresAtomicBatch:   true,
		RequiresCreateExclude: true,
		RequiresPolicyCheck:   binding.Backend == publicationstate.BackendSpaces,
	}
	if captured == nil {
		if snapshot.PublicationSeq != 0 || len(snapshot.Parent) != 0 {
			return MaterialWriteBatch{}, errors.New("publication material candidate is not a genesis record")
		}
		return batch, nil
	}
	if snapshot.PublicationSeq != captured.Sequence+1 || !bytes.Equal(snapshot.Parent, captured.RecordCID) {
		return MaterialWriteBatch{}, errors.New("publication material candidate does not extend the captured floor")
	}
	batch.ExpectedPredecessor = &publicationstate.RecordReference{
		Key:      captured.SnapshotKey,
		CID:      bytes.Clone(captured.RecordCID),
		Sequence: captured.Sequence,
	}
	return batch, nil
}

func materialWriteBatchFromSubmission(material publicationstate.SubmissionMaterial) MaterialWriteBatch {
	return MaterialWriteBatch{
		SnapshotCollection: material.SnapshotCollection,
		SnapshotKey:        material.SnapshotKey,
		SnapshotRecord: bytes.Clone(
			material.SnapshotRecord,
		),
		ExpectedSnapshotCID:   bytes.Clone(material.ExpectedSnapshotCID),
		SnapshotCreateOnly:    material.SnapshotCreateOnly,
		HeadCollection:        material.HeadCollection,
		HeadKey:               material.HeadKey,
		HeadRecord:            bytes.Clone(material.HeadRecord),
		HeadCreate:            material.HeadCreate,
		ExpectedPredecessor:   cloneMaterialPredecessor(material.ExpectedPredecessor),
		ExpectedContext:       cloneMaterialContext(material.ExpectedContext),
		RequiresAtomicBatch:   material.RequiresAtomicBatch,
		RequiresCreateExclude: material.RequiresCreateExclude,
		RequiresPolicyCheck:   material.RequiresPolicyCheck,
	}
}

func sameMaterialWriteBatch(left, right MaterialWriteBatch) bool {
	return left.SnapshotCollection == right.SnapshotCollection &&
		left.SnapshotKey == right.SnapshotKey &&
		bytes.Equal(left.SnapshotRecord, right.SnapshotRecord) &&
		bytes.Equal(left.ExpectedSnapshotCID, right.ExpectedSnapshotCID) &&
		left.SnapshotCreateOnly == right.SnapshotCreateOnly &&
		left.HeadCollection == right.HeadCollection &&
		left.HeadKey == right.HeadKey &&
		bytes.Equal(left.HeadRecord, right.HeadRecord) &&
		left.HeadCreate == right.HeadCreate &&
		sameMaterialPredecessor(left.ExpectedPredecessor, right.ExpectedPredecessor) &&
		sameMaterialContext(left.ExpectedContext, right.ExpectedContext) &&
		left.RequiresAtomicBatch == right.RequiresAtomicBatch &&
		left.RequiresCreateExclude == right.RequiresCreateExclude &&
		left.RequiresPolicyCheck == right.RequiresPolicyCheck
}

func sameMaterialBlob(left, right publication.BlobReference) bool {
	return left.Size == right.Size && bytes.Equal(left.CID, right.CID)
}

func sameMaterialContext(left, right publicationstate.SuppliedContext) bool {
	if left.RepositoryRevision != right.RepositoryRevision ||
		!bytes.Equal(left.RepositoryDigest, right.RepositoryDigest) {
		return false
	}
	if left.Policy == nil || right.Policy == nil {
		return left.Policy == nil && right.Policy == nil
	}
	return left.Policy.Revision == right.Policy.Revision && left.Policy.OwnerOnly == right.Policy.OwnerOnly &&
		bytes.Equal(left.Policy.Identity, right.Policy.Identity)
}

func sameMaterialPredecessor(left, right *publicationstate.RecordReference) bool {
	if left == nil || right == nil {
		return left == nil && right == nil
	}
	return left.Key == right.Key && left.Sequence == right.Sequence && bytes.Equal(left.CID, right.CID)
}

func cloneMaterialWriteBatch(batch MaterialWriteBatch) MaterialWriteBatch {
	out := batch
	out.SnapshotRecord = bytes.Clone(batch.SnapshotRecord)
	out.ExpectedSnapshotCID = bytes.Clone(batch.ExpectedSnapshotCID)
	out.HeadRecord = bytes.Clone(batch.HeadRecord)
	out.ExpectedPredecessor = cloneMaterialPredecessor(batch.ExpectedPredecessor)
	out.ExpectedContext = cloneMaterialContext(batch.ExpectedContext)
	return out
}

func cloneMaterialPredecessor(reference *publicationstate.RecordReference) *publicationstate.RecordReference {
	if reference == nil {
		return nil
	}
	return &publicationstate.RecordReference{
		Key:      reference.Key,
		CID:      bytes.Clone(reference.CID),
		Sequence: reference.Sequence,
	}
}

func cloneMaterialContext(context publicationstate.SuppliedContext) publicationstate.SuppliedContext {
	out := publicationstate.SuppliedContext{
		RepositoryRevision: context.RepositoryRevision,
		RepositoryDigest:   bytes.Clone(context.RepositoryDigest),
	}
	if context.Policy != nil {
		out.Policy = &publicationstate.Policy{
			Revision:  context.Policy.Revision,
			Identity:  bytes.Clone(context.Policy.Identity),
			OwnerOnly: context.Policy.OwnerOnly,
		}
	}
	return out
}

func cloneMaterialView(view publicationstate.SuppliedRepositoryView) publicationstate.SuppliedRepositoryView {
	out := publicationstate.SuppliedRepositoryView{
		Origin:          view.Origin,
		Scope:           view.Scope,
		SuppliedContext: cloneMaterialContext(view.SuppliedContext),
		Head:            bytes.Clone(view.Head),
	}
	out.Snapshots = make([]publicationstate.SnapshotBlock, len(view.Snapshots))
	for index, block := range view.Snapshots {
		out.Snapshots[index] = publicationstate.SnapshotBlock{Key: block.Key, Raw: bytes.Clone(block.Raw)}
	}
	return out
}

func cloneMaterialCandidate(candidate publicationstate.CandidateInput) publicationstate.CandidateInput {
	cloned := publicationstate.CandidateInput{
		SnapshotKey: candidate.SnapshotKey, SnapshotRecord: bytes.Clone(candidate.SnapshotRecord),
		HeadRecord: bytes.Clone(candidate.HeadRecord),
	}
	for _, payload := range candidate.Payloads {
		cloned.Payloads = append(cloned.Payloads, bytes.Clone(payload))
	}
	for _, segment := range candidate.Segments {
		copied := publicationstate.CandidateSegment{
			TargetID: segment.TargetID, Form: segment.Form, SettingsDigest: segment.SettingsDigest,
		}
		if segment.Blob != nil {
			blob := *segment.Blob
			blob.CID = bytes.Clone(blob.CID)
			copied.Blob = &blob
		}
		for _, entry := range segment.Entries {
			copied.Entries = append(copied.Entries, publicationstate.PayloadEntryReference{
				Path: entry.Path, CID: bytes.Clone(entry.CID), Size: entry.Size,
			})
		}
		cloned.Segments = append(cloned.Segments, copied)
	}
	if len(candidate.Entries) != 0 {
		cloned.Entries = make([]publication.PayloadEntry, 0, len(candidate.Entries))
		for _, entry := range candidate.Entries {
			cloned.Entries = append(cloned.Entries, publication.PayloadEntry{
				Path: entry.Path, Mode: entry.Mode, Size: entry.Size, Content: bytes.Clone(entry.Content),
			})
		}
	}
	return cloned
}

func sameFileSetSnapshotEntries(left, right []publication.SnapshotEntry) bool {
	if len(left) != len(right) {
		return false
	}
	for index, entry := range left {
		other := right[index]
		if entry.Path != other.Path || entry.Mode != other.Mode || entry.Size != other.Size ||
			entry.Kind != other.Kind || !bytes.Equal(entry.Blob.CID, other.Blob.CID) ||
			entry.Blob.Size != other.Blob.Size || entry.Blob.MIMEType != other.Blob.MIMEType {
			return false
		}
	}
	return true
}

func materialProposalToken(
	review publicationstate.LocalReviewContext,
	candidate publicationstate.CandidateInput,
	publicationID [16]byte,
) ([32]byte, error) {
	snapshotCID, err := publication.RecordCID(candidate.SnapshotRecord)
	if err != nil {
		return [32]byte{}, err
	}
	record, err := publication.DecodeSnapshot(candidate.SnapshotRecord)
	if err != nil {
		return [32]byte{}, err
	}
	if err := verifyCandidateMaterial(candidate, record); err != nil {
		return [32]byte{}, err
	}
	payloads, err := candidatePayloadDigest(candidate)
	if err != nil {
		return [32]byte{}, err
	}
	message := make([]byte, 0, len(materialProposalTag)+4*32+16)
	message = append(message, materialProposalTag...)
	message = append(message, review.SelectionDigest[:]...)
	var revisions [16]byte
	binary.BigEndian.PutUint64(revisions[0:8], review.SelectionRevision)
	binary.BigEndian.PutUint64(revisions[8:16], review.ApprovalRevision)
	message = append(message, revisions[:]...)
	message = append(message, review.ApprovalDigest[:]...)
	message = append(message, snapshotCID...)
	message = append(message, payloads[:]...)
	message = append(message, publicationID[:]...)
	return sha256.Sum256(message), nil
}

func verifyCandidateMaterial(candidate publicationstate.CandidateInput, record publication.SnapshotRecord) error {
	if len(candidate.Segments) != len(record.Segments) || len(candidate.Payloads) != len(record.Segments) {
		return publication.ErrPayloadFormMismatch
	}
	entryIndex := 0
	for index, segment := range record.Segments {
		if candidate.Segments[index].TargetID != segment.Target.ID {
			return publication.ErrPayloadFormMismatch
		}
		switch segment.Form {
		case publication.SegmentFormPacked:
			if err := publication.VerifyPayload(candidate.Payloads[index], segment.Blob); err != nil {
				return err
			}
		case publication.SegmentFormEntries:
			for _, entry := range segment.Entries {
				if entryIndex >= len(candidate.Entries) {
					return publication.ErrPayloadFormMismatch
				}
				supplied := candidate.Entries[entryIndex]
				entryIndex++
				if supplied.Path != entry.Path || supplied.Mode != entry.Mode ||
					supplied.Size != entry.Size || uint64(len(supplied.Content)) != entry.Size {
					return publication.ErrPayloadFormMismatch
				}
				cid, err := publication.RawPayloadCID(supplied.Content)
				if err != nil || !bytes.Equal(cid, entry.Blob.CID) {
					return publication.ErrPayloadFormMismatch
				}
			}
		case publication.SegmentFormSettings:
			if len(candidate.Payloads[index]) != 0 {
				return publication.ErrPayloadFormMismatch
			}
		default:
			return publication.ErrPayloadFormMismatch
		}
	}
	if entryIndex != len(candidate.Entries) {
		return publication.ErrPayloadFormMismatch
	}
	return nil
}

func candidatePayloadDigest(candidate publicationstate.CandidateInput) ([32]byte, error) {
	record, err := publication.DecodeSnapshot(candidate.SnapshotRecord)
	if err != nil {
		return [32]byte{}, err
	}
	if err := verifyCandidateMaterial(candidate, record); err != nil {
		return [32]byte{}, err
	}
	hash := sha256.New()
	hash.Write([]byte("systems.lamb.dottie.publication-payload-set.v1\x00"))
	for index, segment := range record.Segments {
		hash.Write([]byte(segment.Target.ID))
		hash.Write([]byte(string(segment.Form)))
		switch segment.Form {
		case publication.SegmentFormPacked:
			hash.Write(candidate.Payloads[index])
		case publication.SegmentFormEntries:
			for _, entry := range segment.Entries {
				hash.Write([]byte(entry.Path))
			}
		case publication.SegmentFormSettings:
			settings := publication.SettingsDigest(segment.Settings)
			hash.Write(settings[:])
		}
	}

	var digest [32]byte
	copy(digest[:], hash.Sum(nil))
	return digest, nil
}

func sameRecordSegments(left, right []publication.SnapshotSegment) bool {
	if len(left) != len(right) {
		return false
	}
	for index, segment := range left {
		other := right[index]
		if !reflect.DeepEqual(segment.Target, other.Target) || segment.Form != other.Form {
			return false
		}
		switch segment.Form {
		case publication.SegmentFormPacked:
			if !bytes.Equal(segment.Blob.CID, other.Blob.CID) || segment.Blob.Size != other.Blob.Size {
				return false
			}
		case publication.SegmentFormEntries:
			if !sameFileSetSnapshotEntries(segment.Entries, other.Entries) {
				return false
			}
		case publication.SegmentFormSettings:
			if publication.SettingsDigest(segment.Settings) != publication.SettingsDigest(other.Settings) {
				return false
			}
		}
	}
	return true
}

func validMaterialPublishRequest(request MaterialPublishRequest) bool {
	if request.Store == nil || request.Transport == nil || request.Reviews == nil ||
		!validMaterialBinding(request.Binding) {
		return false
	}
	if request.PublicationID == ([16]byte{}) || request.Snapshot.Validate() != nil {
		return false
	}
	switch request.Form {
	case "", publication.PayloadFormPacked, publication.PayloadFormFileSet,
		publication.PayloadFormSettings, publication.PayloadFormMixed:
		return true
	default:
		return false
	}
}

func validMaterialPublishProposal(proposal MaterialPublishProposal) bool {
	if proposal.Store == nil || proposal.Transport == nil || proposal.Reviews == nil ||
		!validMaterialBinding(proposal.Binding) {
		return false
	}
	if allZeroMaterial(proposal.Proposal.StateToken[:]) || proposal.Proposal.AttemptID == ([16]byte{}) ||
		allZeroMaterial(proposal.Confirmation[:]) {
		return false
	}
	if allZeroMaterial(proposal.ProposalToken[:]) {
		return false
	}
	if proposal.Candidate.SnapshotKey == "" || len(proposal.Candidate.SnapshotRecord) == 0 ||
		len(proposal.Candidate.HeadRecord) == 0 {
		return false
	}
	if len(proposal.Batch.SnapshotRecord) == 0 || len(proposal.Batch.ExpectedSnapshotCID) == 0 ||
		len(proposal.Batch.HeadRecord) == 0 {
		return false
	}
	if len(proposal.Candidate.Segments) == 0 ||
		len(proposal.Candidate.Segments) != len(proposal.Candidate.Payloads) {
		return false
	}
	return true
}

func validMaterialBinding(binding publicationstate.Binding) bool {
	if binding.AccountDID == "" || binding.Repository == "" || binding.Vault == ([32]byte{}) ||
		!binding.KeyLayout.Valid() {
		return false
	}
	if binding.Backend == publicationstate.BackendSpaces && binding.KeyLayout != publication.KeyLayoutOriginal {
		return false
	}
	return binding.Backend == publicationstate.BackendPublicRepo || binding.Backend == publicationstate.BackendSpaces
}

func allZeroMaterial(data []byte) bool {
	for _, value := range data {
		if value != 0 {
			return false
		}
	}
	return true
}

func publishMaterialFailure(
	ctx context.Context,
	stage publishMaterialStage,
	reason publishMaterialReason,
	cause error,
) error {
	if stage == publishMaterialStageInput && ctx != nil && ctx.Err() != nil {
		reason = publishMaterialReasonCanceled
	}
	return &publishMaterialError{stage: stage, reason: reason, cause: cause}
}

var (
	ErrPublicationProposal         = errors.New("publication proposal refused")
	ErrPublicationProposalAbsent   = errors.New("no retained publication proposal matches the reviewed confirmation")
	ErrPublicationProposalConsumed = errors.New(
		"the retained publication proposal was already consumed; re-run dottie push without --confirm to review a new proposal",
	)
	ErrPublicationProposalStale = errors.New(
		"the publication proposal is stale; state changed since review, re-run dottie push",
	)
	ErrPublicationProposalActive = errors.New(
		"a publication attempt is already active past submission and is unresolved; resolve it before preparing again",
	)
	ErrPublicationProposalUnresolved = errors.New(
		"the publication attempt passed submission and has an unresolved outcome; there is no abandonment and no retry; resolve it through the publication store readback",
	)
)

const publicationProposalRecordVersion uint64 = 3

type PublicationProposalRecord struct {
	Version            uint64
	Binding            publicationstate.Binding
	DatabaseID         [32]byte
	Generation         uint64
	FloorRevision      uint64
	CandidateRecordCID []byte
	Form               publication.PayloadForm
	Segments           []byte
	Drop               []string
	PayloadsDigest     [32]byte
	Review             publicationstate.LocalReviewContext
	PublicationID      [16]byte
	Lifecycle          publicationstate.AttemptLifecycle
	Consumed           bool
	Confirmation       [32]byte
}

type PublicationProposalStore interface {
	List(context.Context) ([]PublicationProposalRecord, error)
	Issue(context.Context, PublicationProposalRecord) error
	Consume(context.Context, [16]byte) error
	Delete(context.Context, [16]byte) error
}

type PublicationAcceptedSource interface {
	ReadAcceptedPayload(context.Context) (AcceptedPublication, error)
}

type PublicationPushRequest struct {
	Store         *publicationstate.Store
	Transport     MaterialTransport
	Reader        PublicationAcceptedSource
	Records       PublicationProposalStore
	Binding       publicationstate.Binding
	Configuration config.Config
	Drop          []string
	Reviews       ReviewSource
	PublicationID [16]byte
	Record        *PublicationProposalRecord
}

type PublicationPushPreparation struct {
	Proposal MaterialPublishProposal
	Record   PublicationProposalRecord
	Issued   bool
	NoOp     bool
	Present  bool
	Floor    publicationstate.Floor
	Form     publication.PayloadForm
	Targets  int
	Entries  int
	Carried  []string
	Dropped  []string
}

func VerifyPublicationProposalRecord(record PublicationProposalRecord) error {
	if record.Version != publicationProposalRecordVersion || record.PublicationID == ([16]byte{}) ||
		allZeroMaterial(record.Confirmation[:]) ||
		allZeroMaterial(record.Review.SelectionDigest[:]) ||
		allZeroMaterial(record.Review.ApprovalDigest[:]) ||
		record.Review.SelectionRevision == 0 ||
		record.Review.ApprovalRevision == 0 ||
		!validMaterialBinding(record.Binding) ||
		len(record.CandidateRecordCID) == 0 ||
		len(record.Segments) == 0 ||
		allZeroMaterial(record.PayloadsDigest[:]) {
		return ErrPublicationProposal
	}
	segments, err := publicationstate.DecodeSegmentSummaries(record.Segments)
	if err != nil || len(segments) == 0 {
		return ErrPublicationProposal
	}
	published := make(map[string]struct{}, len(segments))
	for _, segment := range segments {
		published[segment.TargetID] = struct{}{}
	}
	for index, id := range record.Drop {
		if id == "" {
			return ErrPublicationProposal
		}
		if index > 0 && record.Drop[index-1] >= id {
			return ErrPublicationProposal
		}
		if _, ok := published[id]; ok {
			return ErrPublicationProposal
		}
	}
	if record.Form != publicationFormOfSummaries(segments) {
		return ErrPublicationProposal
	}
	for _, segment := range segments {
		switch segment.Form {
		case publicationstate.PayloadFormPacked:
			if len(segment.BlobCID) == 0 || segment.BlobSize == 0 {
				return ErrPublicationProposal
			}
		case publicationstate.PayloadFormFileSet:
			if len(segment.Entries) == 0 {
				return ErrPublicationProposal
			}
		case publicationstate.PayloadFormSettings:
		default:
			return ErrPublicationProposal
		}
	}
	return nil
}

func (coordinator *Coordinator) PreparePublicationPush(
	ctx context.Context,
	request PublicationPushRequest,
) (PublicationPushPreparation, error) {
	if err := ctx.Err(); err != nil {
		return PublicationPushPreparation{}, err
	}
	if !validPublicationPushRequest(request) {
		return PublicationPushPreparation{}, ErrPublicationProposal
	}
	if request.Record != nil {
		if err := VerifyPublicationProposalRecord(*request.Record); err != nil {
			return PublicationPushPreparation{}, err
		}
		if request.Record.Consumed {
			return PublicationPushPreparation{}, ErrPublicationProposalConsumed
		}
		if request.Record.PublicationID != request.PublicationID || request.Record.Binding != request.Binding {
			return PublicationPushPreparation{}, ErrPublicationProposal
		}
		if !slices.Equal(request.Record.Drop, request.Drop) {
			return PublicationPushPreparation{}, ErrPublicationProposalStale
		}
	}
	floor, present, err := request.Store.Load(ctx)
	if err != nil {
		return PublicationPushPreparation{}, err
	}
	if present && floor.Binding != request.Binding {
		return PublicationPushPreparation{}, ErrPublicationProposal
	}
	if !present && len(request.Drop) != 0 {
		return PublicationPushPreparation{}, ErrPublicationCarry
	}
	configuration := publicationConfigurationWithout(request.Configuration, request.Drop)
	if len(configuration.Targets) == 0 && len(request.Drop) == 0 {
		return PublicationPushPreparation{}, ErrPublicationProposal
	}
	base := model.Snapshot{}
	var acceptedMaterial publicationstate.AcceptedMaterial
	var carry PublicationCarry
	if present {
		acceptedMaterial, err = request.Store.ReadAcceptedMaterial(ctx, request.Binding, floor)
		if err != nil {
			return PublicationPushPreparation{}, err
		}
		base, _, err = acceptedPublicationSnapshot(acceptedMaterial)
		if err != nil {
			return PublicationPushPreparation{}, err
		}
		carriedRecord, recordErr := publication.DecodeSnapshot(acceptedMaterial.SnapshotRecord)
		if recordErr != nil {
			return PublicationPushPreparation{}, recordErr
		}
		if err := publicationDropRefusal(request.Drop, carriedRecord, request.Configuration); err != nil {
			return PublicationPushPreparation{}, err
		}
		if carry, err = publicationCarryOf(
			carriedRecord, acceptedMaterial, configuration, request.Drop,
		); err != nil {
			return PublicationPushPreparation{}, err
		}
	}
	if present {
		proposed := make([]model.Target, 0, len(configuration.Targets))
		for _, target := range configuration.Targets {
			portable, modelErr := target.Model()
			if modelErr != nil {
				return PublicationPushPreparation{}, modelErr
			}
			proposed = append(proposed, portable)
		}
		if err := publicationRebindRefusal(base.Targets, proposed); err != nil {
			return PublicationPushPreparation{}, err
		}
	}
	remote := model.Snapshot{}
	accepted, err := request.Reader.ReadAcceptedPayload(ctx)
	switch {
	case err == nil:
		remote, err = publicationPayloadSnapshot(accepted.Payload)
		if err != nil {
			return PublicationPushPreparation{}, err
		}
	case errors.Is(err, atproto.ErrReadRecordMissing) && !present:
	default:
		return PublicationPushPreparation{}, err
	}
	snapshot, err := coordinator.buildPublicationSnapshot(ctx, PublicationCandidateRequest{
		Configuration: configuration, BaseSnapshot: base,
		RemoteSnapshot: remote, Carry: carry, PublicationID: request.PublicationID,
	})
	if err != nil {
		return PublicationPushPreparation{}, err
	}
	acceptedState := (*PublicationAccepted)(nil)
	acceptedRecord := publication.SnapshotRecord{}
	if present {
		if acceptedRecord, err = publication.DecodeSnapshot(acceptedMaterial.SnapshotRecord); err != nil {
			return PublicationPushPreparation{}, err
		}
		acceptedState = publicationAcceptedOfSnapshot(floor.RecordCID, base)
		if acceptedRecord.PayloadForm() == publication.PayloadFormFileSet {
			if target, _, targetErr := fileSetPublicationTarget(configuration); targetErr == nil {
				acceptedState = &PublicationAccepted{
					FloorCID: acceptedState.FloorCID,
					Targets:  acceptedState.Targets,
					Paths:    publicationAcceptedPathsAs(acceptedState.Paths, target.ID),
				}
			}
		}
		if err := publicationRebindRefusal(acceptedState.Targets, snapshot.Targets); err != nil {
			return PublicationPushPreparation{}, err
		}
	}
	var acceptedPaths PublicationAcceptedPaths
	if acceptedState != nil {
		acceptedPaths = acceptedState.Paths
	}
	candidate, err := encodePublicationCandidateWithCarry(
		request.Binding, snapshot, floor, present, acceptedPaths, carry, request.PublicationID,
	)
	if err != nil {
		return PublicationPushPreparation{}, err
	}
	sealed, err := publication.DecodeSnapshot(candidate.SnapshotRecord)
	if err != nil {
		return PublicationPushPreparation{}, err
	}
	form := sealed.PayloadForm()
	counts := PublicationPushPreparation{
		Present: present,
		Floor:   floor,
		Form:    form,
		Targets: len(sealed.Segments),
		Entries: len(snapshot.Entries),
		Carried: carry.TargetIDs(),
		Dropped: append([]string(nil), request.Drop...),
	}
	if present {
		if sameRecordSegments(acceptedRecord.Segments, sealed.Segments) {
			counts.NoOp = true
			return coordinator.preparePublicationPushNoOp(ctx, request, counts)
		}
	}
	proposal, err := coordinator.PreparePublishMaterial(ctx, MaterialPublishRequest{
		Store: request.Store, Transport: request.Transport, Binding: request.Binding,
		Form: form, Snapshot: snapshot, Accepted: acceptedState, Carry: carry,
		PublicationID: request.PublicationID, Reviews: request.Reviews,
	})
	if err != nil {
		return PublicationPushPreparation{}, coordinator.publicationPushRefusal(ctx, request, err)
	}
	record, err := newPublicationProposalRecord(proposal, request.Drop)
	if err != nil {
		return PublicationPushPreparation{}, err
	}
	counts.Proposal = proposal
	counts.Record = record
	if request.Record != nil {
		return counts, nil
	}
	if err := request.Records.Issue(ctx, record); err != nil {
		return PublicationPushPreparation{}, err
	}
	counts.Issued = true
	return counts, nil
}

func (coordinator *Coordinator) ConfirmPublicationPush(
	ctx context.Context,
	request PublicationPushRequest,
	preparation PublicationPushPreparation,
	confirmation [32]byte,
) (MaterialPublishResult, error) {
	if err := ctx.Err(); err != nil {
		return MaterialPublishResult{}, err
	}
	if preparation.NoOp || preparation.Proposal.Proposal.AttemptID == ([16]byte{}) {
		return MaterialPublishResult{}, ErrPublicationProposal
	}
	if !bytes.Equal(confirmation[:], preparation.Proposal.Confirmation[:]) {
		return MaterialPublishResult{}, ErrPublicationProposalStale
	}
	if err := request.Records.Consume(ctx, preparation.Proposal.PublicationID); err != nil {
		return MaterialPublishResult{}, err
	}
	result, err := coordinator.PublishMaterial(ctx, preparation.Proposal, confirmation)
	if err != nil {
		coordinator.cleanStrandedPublication(ctx, request, preparation.Proposal.PublicationID)
		return result, err
	}
	if err := request.Records.Delete(ctx, preparation.Proposal.PublicationID); err != nil {
		return result, err
	}
	return result, nil
}

func (coordinator *Coordinator) AbandonPublicationPush(
	ctx context.Context,
	request PublicationPushRequest,
) (publicationstate.Attempt, error) {
	if err := coordinator.lock(ctx); err != nil {
		return publicationstate.Attempt{}, err
	}
	defer coordinator.mu.Unlock()
	if request.Store == nil || request.Records == nil || request.PublicationID == ([16]byte{}) {
		return publicationstate.Attempt{}, ErrPublicationProposal
	}
	active, has, err := request.Store.ActiveAttempt(ctx)
	if err != nil {
		return publicationstate.Attempt{}, err
	}
	if !has {
		if err := request.Records.Consume(ctx, request.PublicationID); err != nil {
			return publicationstate.Attempt{}, err
		}
		return publicationstate.Attempt{}, request.Records.Delete(ctx, request.PublicationID)
	}
	if active.ID != request.PublicationID ||
		(active.Lifecycle != publicationstate.AttemptPrepared && active.Lifecycle != publicationstate.AttemptUploadStarted) {
		return publicationstate.Attempt{}, ErrPublicationProposalUnresolved
	}
	proposal, err := request.Store.PrepareAbandon(ctx, request.PublicationID, nil)
	if err != nil {
		return publicationstate.Attempt{}, err
	}
	attempt, err := request.Store.AbandonAttempt(
		ctx,
		request.PublicationID,
		proposal.StateToken,
		nil,
		proposal.Confirmation,
	)
	if err != nil {
		return publicationstate.Attempt{}, err
	}
	if err := request.Records.Consume(ctx, request.PublicationID); err != nil {
		return attempt, err
	}
	return attempt, request.Records.Delete(ctx, request.PublicationID)
}

func (coordinator *Coordinator) cleanStrandedPublication(
	ctx context.Context,
	request PublicationPushRequest,
	publicationID [16]byte,
) {
	active, present, activeErr := request.Store.ActiveAttempt(ctx)
	if activeErr != nil || !present || active.ID != publicationID {
		return
	}
	if active.Lifecycle != publicationstate.AttemptPrepared &&
		active.Lifecycle != publicationstate.AttemptUploadStarted {
		return
	}
	proposal, abandonErr := request.Store.PrepareAbandon(ctx, publicationID, nil)
	if abandonErr != nil {
		return
	}
	if _, abandonErr := request.Store.AbandonAttempt(
		ctx,
		publicationID,
		proposal.StateToken,
		nil,
		proposal.Confirmation,
	); abandonErr != nil {
		return
	}
	_ = request.Records.Consume(ctx, publicationID)
	_ = request.Records.Delete(ctx, publicationID)
}

func (coordinator *Coordinator) preparePublicationPushNoOp(
	ctx context.Context,
	request PublicationPushRequest,
	preparation PublicationPushPreparation,
) (PublicationPushPreparation, error) {
	if request.Record != nil {
		if err := request.Records.Consume(ctx, request.PublicationID); err != nil {
			return PublicationPushPreparation{}, err
		}
		if err := request.Records.Delete(ctx, request.PublicationID); err != nil {
			return PublicationPushPreparation{}, err
		}
	}
	return preparation, nil
}

func (coordinator *Coordinator) publicationPushRefusal(
	ctx context.Context,
	request PublicationPushRequest,
	err error,
) error {
	if stateError, ok := errors.AsType[*publicationstate.Error](err); ok {
		switch stateError.Reason() {
		case publicationstate.ReasonActiveAttempt:
			return ErrPublicationProposalActive
		case publicationstate.ReasonStale:
			if request.Record != nil {
				if consumeErr := request.Records.Consume(ctx, request.PublicationID); consumeErr != nil {
					return consumeErr
				}
			}
			return ErrPublicationProposalStale
		default:
			// Any other store reason is already the caller-visible refusal.
			return err
		}
	}
	return err
}

func publicationSegmentsCarryEntries(segments []publication.SnapshotSegment) bool {
	for _, segment := range segments {
		if segment.Form == publication.SegmentFormEntries {
			return true
		}
	}
	return false
}

func publicationFormOfSummaries(summaries []publicationstate.SegmentSummary) publication.PayloadForm {
	if len(summaries) != 1 {
		return publication.PayloadFormMixed
	}
	switch summaries[0].Form {
	case publicationstate.PayloadFormPacked:
		return publication.PayloadFormPacked
	case publicationstate.PayloadFormFileSet:
		return publication.PayloadFormFileSet
	case publicationstate.PayloadFormSettings:
		return publication.PayloadFormSettings
	default:
		return ""
	}
}

func newPublicationProposalRecord(proposal MaterialPublishProposal, drop []string) (PublicationProposalRecord, error) {
	encoded, err := publicationstate.EncodeSegmentSummaries(proposal.Proposal.CandidateSegments)
	if err != nil {
		return PublicationProposalRecord{}, err
	}
	digest, err := candidatePayloadDigest(proposal.Candidate)
	if err != nil {
		return PublicationProposalRecord{}, err
	}
	record := PublicationProposalRecord{
		Version: publicationProposalRecordVersion, Binding: proposal.Binding,
		Generation:         proposal.Proposal.CapturedGeneration,
		CandidateRecordCID: bytes.Clone(proposal.Proposal.CandidateRecordCID),
		Form:               proposal.Form,
		Segments:           encoded,
		Drop:               append([]string(nil), drop...),
		PayloadsDigest:     digest,
		Review:             proposal.Review, PublicationID: proposal.PublicationID,
		Lifecycle: publicationstate.AttemptPrepared, Confirmation: proposal.Confirmation,
	}
	if proposal.Proposal.CapturedFloor != nil {
		record.DatabaseID = proposal.Proposal.CapturedFloor.DatabaseID
		record.FloorRevision = proposal.Proposal.CapturedFloor.Revision
	}
	return record, nil
}

func validPublicationPushRequest(request PublicationPushRequest) bool {
	if request.Store == nil || request.Transport == nil || request.Reader == nil || request.Records == nil ||
		request.Reviews == nil ||
		!validMaterialBinding(request.Binding) {
		return false
	}
	if request.PublicationID == ([16]byte{}) || request.Configuration.Validate() != nil {
		return false
	}
	return true
}

func acceptedCacheUsable(cached *PublicationAccepted, floor publicationstate.Floor, present bool) bool {
	if !present || cached == nil || len(cached.Targets) == 0 {
		return false
	}
	return bytes.Equal(cached.FloorCID, floor.RecordCID)
}

type RegistryStatus string

const (
	RegistryVerified    RegistryStatus = "verified"
	RegistryAbsent      RegistryStatus = "absent"
	RegistryUnavailable RegistryStatus = "unavailable"
)

var (
	ErrPublicationRegistryInput    = errors.New("publication registry configuration is incomplete")
	ErrPublicationRegistryIdentity = errors.New("publication registry reader refuses the configured identity")
)

type PublicationRegistryConfig struct {
	DID     string
	Session *atproto.Session
	Reader  atproto.RevisionReader
}

type PublishedRegistry struct {
	Status  RegistryStatus
	Vaults  []publication.RegistryEntry
	Default [32]byte
}

type PublishedVault struct {
	Vault     [32]byte
	KeyLayout publication.KeyLayout
	Registry  PublishedRegistry
}

func ReadPublishedRegistry(ctx context.Context, config PublicationRegistryConfig) (PublishedRegistry, error) {
	revision, err := readPublicationRevision(ctx, config)
	if err != nil {
		return PublishedRegistry{}, err
	}
	return publishedRegistryFromRevision(revision, config.Session.Scopes)
}

func ResolvePublishedVault(ctx context.Context, config PublicationRegistryConfig) (PublishedVault, error) {
	revision, err := readPublicationRevision(ctx, config)
	if err != nil {
		return PublishedVault{}, err
	}
	registry, err := publishedRegistryFromRevision(revision, config.Session.Scopes)
	if err != nil {
		return PublishedVault{}, err
	}
	if registry.Status == RegistryVerified {
		heads, _, err := atprotoMaterialHeads(revision)
		if err != nil {
			return PublishedVault{}, err
		}
		if registry.Default != ([32]byte{}) {
			_, selfPresent := heads[publication.HeadRKeySelf]
			for _, entry := range registry.Vaults {
				if entry.Vault != registry.Default {
					continue
				}
				layout, layoutErr := publication.RegistryEntryLayout(entry)
				if layoutErr != nil {
					return PublishedVault{}, atprotoMaterialRefusal(ErrATProtoMaterialView, "registry_head", layoutErr)
				}
				if layout == publication.KeyLayoutExtra && !selfPresent {
					return PublishedVault{Registry: registry}, nil
				}
				return PublishedVault{Vault: entry.Vault, KeyLayout: layout, Registry: registry}, nil
			}
			return PublishedVault{}, atprotoMaterialRefusal(ErrATProtoMaterialView, "registry_default", nil)
		}
		if len(registry.Vaults) != 1 || len(heads) != 1 {
			return PublishedVault{Registry: registry}, nil
		}
		entry := registry.Vaults[0]
		layout, err := publication.RegistryEntryLayout(entry)
		if err != nil {
			return PublishedVault{}, atprotoMaterialRefusal(ErrATProtoMaterialView, "registry_head", err)
		}
		return PublishedVault{Vault: entry.Vault, KeyLayout: layout, Registry: registry}, nil
	}
	head, present, ambiguous, err := atprotoMaterialPublishedFallback(revision)
	if err != nil {
		return PublishedVault{}, err
	}
	if ambiguous {
		return PublishedVault{Registry: registry}, nil
	}
	if !present {
		return PublishedVault{}, ErrPublicationHeadAbsent
	}
	return PublishedVault{
		Vault: head.Vault, KeyLayout: publication.KeyLayoutOriginal, Registry: registry,
	}, nil
}

func readPublicationRevision(ctx context.Context, config PublicationRegistryConfig) (*atproto.Revision, error) {
	if ctx == nil || config.DID == "" || config.Session == nil || config.Reader.Transport == nil {
		return nil, ErrPublicationRegistryInput
	}
	if config.Reader.DIDDocumentID != config.DID || config.Session.DID != config.DID {
		return nil, ErrPublicationRegistryIdentity
	}
	if err := config.Session.RequirePublicationScopes(); err != nil {
		return nil, err
	}
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	return config.Reader.Read(ctx, config.DID)
}

func publishedRegistryFromRevision(
	revision *atproto.Revision,
	granted []string,
) (PublishedRegistry, error) {
	if !atproto.HasRegistryScope(granted) {
		return PublishedRegistry{Status: RegistryUnavailable}, nil
	}
	record, present, err := atprotoMaterialRegistry(revision)
	if err != nil {
		return PublishedRegistry{}, err
	}
	if !present {
		return PublishedRegistry{Status: RegistryAbsent}, nil
	}
	return PublishedRegistry{Status: RegistryVerified, Vaults: record.Vaults, Default: record.Default}, nil
}

func (coordinator *Coordinator) captureLocal(
	ctx context.Context,
	target config.Target,
) ([]model.Observation, []model.Entry, []model.EntryKey, []string, error) {
	observations := make([]model.Observation, 0)
	entries := make([]model.Entry, 0)
	unknown := make([]model.EntryKey, 0)
	coverage := make([]string, 0, 1)
	switch target.Source {
	case model.SourceFiles:
		if target.Root == nil {
			return nil, nil, nil, nil, errors.New("filesystem target has no root")
		}
		path, err := target.ResolvedPath(coordinator.deps.Paths)
		if err != nil {
			return nil, nil, nil, nil, err
		}
		capture := coordinator.deps.Files
		if capture == nil {
			capture = LocalFilesCapture{}
		}
		result, err := capture.Capture(ctx, target, path)
		if err != nil {
			return nil, nil, nil, nil, err
		}
		observations = append(observations, result.Observations...)
		for _, observation := range result.Observations {
			switch observation.State {
			case model.ObservationPresent:
				entries = append(entries, *observation.Entry)
			case model.ObservationUnknown:
				unknown = append(unknown, observation.Identity)
			case model.ObservationMissing, model.ObservationUntracked:
				continue
			}
		}
		if len(unknown) == 0 {
			coverage = append(coverage, target.ID)
		}
	case model.SourceGNOME:
		if coordinator.deps.Settings == nil {
			return nil, nil, nil, nil, errors.New("GNOME settings source is unavailable")
		}
		refs, err := approvedSettings(ctx, coordinator.deps.Settings, target)
		if err != nil {
			return nil, nil, nil, nil, err
		}
		captured, err := coordinator.deps.Settings.Capture(ctx, target.ID, refs)
		if err != nil {
			return nil, nil, nil, nil, err
		}
		allowed := make(map[model.EntryKey]struct{}, len(refs))
		for _, ref := range refs {
			allowed[model.EntryKey{TargetID: target.ID, Source: model.SourceGNOME, SchemaID: ref.SchemaID, SettingsPath: ref.Path, SettingKey: ref.Key}] = struct{}{}
		}
		for _, entry := range captured.Entries {
			if entry.TargetID != target.ID {
				return nil, nil, nil, nil, ErrUnapprovedEntry
			}
			if _, ok := allowed[entry.Identity()]; !ok {
				return nil, nil, nil, nil, ErrUnapprovedEntry
			}
			observation := model.Observation{State: model.ObservationPresent, Identity: entry.Identity(), Entry: &entry}
			observations = append(observations, observation)
			entries = append(entries, entry)
		}
		for _, key := range captured.Unknown {
			if _, ok := allowed[key]; !ok {
				return nil, nil, nil, nil, ErrUnapprovedEntry
			}
			unknown = append(unknown, key)
			observations = append(observations, model.Observation{State: model.ObservationUnknown, Identity: key})
		}
		if len(unknown) == 0 {
			coverage = append(coverage, target.ID)
		}
	default:
		return nil, nil, nil, nil, errors.New("unsupported target source")
	}
	return observations, entries, unknown, coverage, nil
}

var _ CapturePort = LocalFilesCapture{}

type LocalFilesCapture struct{}

func (LocalFilesCapture) Capture(_ context.Context, target config.Target, path string) (files.Result, error) {
	if target.Root == nil {
		return files.Result{}, errors.New("filesystem target has no root")
	}
	return files.Capture(
		files.Root{
			TargetID: target.ID,
			Path:     path,
			Kind:     target.Root.Kind,
			Exclude:  append([]string(nil), target.Root.Exclude...),
		},
	)
}
