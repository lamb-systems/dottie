package publicationstate

import (
	"bytes"
	"context"
	"database/sql"
	"encoding/binary"
	"errors"
	"math"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"sync"

	"golang.org/x/sys/unix"
	_ "modernc.org/sqlite" // registers the sqlite driver with database/sql

	"github.com/lamb-systems/dottie/internal/publication"
	statestore "github.com/lamb-systems/dottie/internal/statestore"
)

type abandonConfirmationWire struct {
	Version           uint32     `json:"version"`
	DatabaseID        []byte     `json:"databaseId"`
	MutationToken     []byte     `json:"mutationToken"`
	AttemptID         []byte     `json:"attemptId"`
	CandidateDigest   []byte     `json:"candidateDigest"`
	Floor             *floorWire `json:"floor"`
	Lifecycle         string     `json:"lifecycle"`
	Outcome           string     `json:"outcome"`
	Blocked           string     `json:"blocked"`
	Evidence          []byte     `json:"evidence"`
	ReferenceReleased bool       `json:"referenceReleased"`
	Warning           string     `json:"warning"`
}

func (s *Store) PrepareAbandon(
	ctx context.Context,
	id [16]byte,
	input *SuppliedRepositoryView,
) (AbandonProposal, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if err := s.checkContext(ctx, StageAbandon); err != nil {
		return AbandonProposal{}, err
	}
	if err := s.requireReadback(StageAbandon); err != nil {
		return AbandonProposal{}, err
	}
	state, err := s.readState(ctx, s.db, StageAbandon)
	if err != nil {
		return AbandonProposal{}, err
	}
	stored, err := s.loadStoredAttempt(ctx, s.db, id, StageAbandon)
	if err != nil {
		return AbandonProposal{}, err
	}
	if stored.lifecycle == AttemptRetiredAbandoned || stored.lifecycle == AttemptRetiredSuccess {
		return AbandonProposal{}, classified(ErrConsent, StageAbandon, ReasonTransition)
	}
	outcome, evidence, err := s.abandonEligibility(stored, input)
	if err != nil {
		return AbandonProposal{}, err
	}
	token, err := s.currentToken(ctx, s.db, state, StageAbandon)
	if err != nil {
		return AbandonProposal{}, err
	}
	confirmation, err := s.makeAbandonConfirmation(stored, state, token, outcome, evidence)
	if err != nil {
		return AbandonProposal{}, classified(ErrInvalid, StageAbandon, ReasonRecordSet)
	}
	return AbandonProposal{AttemptID: id, StateToken: token, Confirmation: confirmation, Warning: AbandonWarning}, nil
}

func (s *Store) AbandonAttempt(
	ctx context.Context,
	id [16]byte,
	expectedToken [32]byte,
	input *SuppliedRepositoryView,
	confirmation [32]byte,
) (Attempt, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if err := s.checkContext(ctx, StageAbandon); err != nil {
		return Attempt{}, err
	}
	if err := s.requireReadback(StageAbandon); err != nil {
		return Attempt{}, err
	}
	state, err := s.readState(ctx, s.db, StageAbandon)
	if err != nil {
		return Attempt{}, err
	}
	stored, err := s.loadStoredAttempt(ctx, s.db, id, StageAbandon)
	if err != nil {
		return Attempt{}, err
	}
	if stored.lifecycle == AttemptRetiredAbandoned || stored.lifecycle == AttemptRetiredSuccess {
		return Attempt{}, classified(ErrConsent, StageAbandon, ReasonTransition)
	}
	outcome, evidence, err := s.abandonEligibility(stored, input)
	if err != nil {
		return Attempt{}, err
	}
	token, err := s.currentToken(ctx, s.db, state, StageAbandon)
	if err != nil || !bytes.Equal(token[:], expectedToken[:]) {
		return Attempt{}, classified(ErrConsent, StageAbandon, ReasonStale)
	}
	want, err := s.makeAbandonConfirmation(stored, state, token, outcome, evidence)
	if err != nil || !bytes.Equal(want[:], confirmation[:]) {
		return Attempt{}, classified(ErrConsent, StageAbandon, ReasonConfirmation)
	}
	if err := s.preflightSidecars(); err != nil {
		return Attempt{}, storageFailure(ctx, StageAbandon, err)
	}
	var nextMutation uint64
	var retiredAttempt Attempt
	err = s.withTx(ctx, StageAbandon, func(tx *sql.Tx) error {
		fresh, err := s.loadStoredAttempt(ctx, tx, id, StageAbandon)
		if err != nil {
			return err
		}
		freshState, err := s.readState(ctx, tx, StageAbandon)
		if err != nil {
			return err
		}
		freshToken, err := s.currentToken(ctx, tx, freshState, StageAbandon)
		if err != nil || !bytes.Equal(freshToken[:], expectedToken[:]) {
			return classified(ErrConsent, StageAbandon, ReasonStale)
		}
		freshOutcome, freshEvidence, err := s.abandonEligibility(fresh, input)
		if err != nil {
			return err
		}
		freshConfirmation, err := s.makeAbandonConfirmation(fresh, freshState, freshToken, freshOutcome, freshEvidence)
		if err != nil || !bytes.Equal(freshConfirmation[:], confirmation[:]) {
			return classified(ErrConsent, StageAbandon, ReasonConfirmation)
		}
		retirement := freshEvidence
		if retirement == nil {
			retirement, err = encodeAttemptEvidence(
				attemptEvidenceWire{
					Version:         1,
					Role:            "retirement",
					AttemptedKey:    fresh.core.SnapshotKey,
					AttemptedRecord: bytes.Clone(fresh.core.SnapshotRecord),
					Outcome:         string(freshOutcome),
				},
			)
			if err != nil {
				return classified(ErrInvalid, StageAbandon, ReasonRecordSet)
			}
		}
		if freshEvidence != nil {
			outcomeEvent := ""
			if freshOutcome != fresh.outcome {
				outcomeEvent = "outcome-" + string(freshOutcome)
			}
			var outcomeDigest [32]byte
			var mutation uint64
			if freshOutcome == OutcomeLostFence && !terminalOutcome(fresh.outcome) {
				mutation, err = s.updateAttemptTxWithFirstConflict(
					ctx,
					tx,
					fresh,
					fresh.lifecycle,
					freshOutcome,
					fresh.blocked,
					"outcome",
					freshEvidence,
					nil,
					outcomeEvent,
					nil,
					freshEvidence,
					&outcomeDigest,
					StageAbandon,
				)
			} else {
				mutation, err = s.updateAttemptTx(
					ctx,
					tx,
					fresh,
					fresh.lifecycle,
					freshOutcome,
					fresh.blocked,
					"outcome",
					freshEvidence,
					nil,
					outcomeEvent,
					nil,
					&outcomeDigest,
					StageAbandon,
				)
			}
			if err != nil {
				return err
			}
			fresh.outcome = freshOutcome
			fresh.mutationRevision = mutation
			fresh.stateDigest = bytes.Clone(outcomeDigest[:])
			fresh.terminal = bytes.Clone(freshEvidence)
		}
		var newStateDigest [32]byte
		nextMutation, err = s.updateAttemptTx(
			ctx,
			tx,
			fresh,
			AttemptRetiredAbandoned,
			freshOutcome,
			fresh.blocked,
			"retirement",
			retirement,
			retirement,
			"retired-abandoned",
			nil,
			&newStateDigest,
			StageAbandon,
		)
		if err != nil {
			return err
		}
		retiredAttempt = projectAttempt(
			fresh.core,
			AttemptRetiredAbandoned,
			freshOutcome,
			fresh.blocked,
			nextMutation,
			AvailabilityUnchecked,
		)
		retiredAttempt.StateDigest = newStateDigest
		for _, statement := range []struct {
			query string
			args  []any
		}{
			{"DELETE FROM attempt_payload_refs WHERE attempt_id=?", []any{id[:]}},
			{"DELETE FROM active_publication_attempt WHERE singleton=1 AND attempt_id=?", []any{id[:]}},
			{"DELETE FROM pending_genesis WHERE attempt_id=?", []any{id[:]}},
			{"DELETE FROM attempt_reservations WHERE attempt_id=?", []any{id[:]}},
		} {
			if _, err := tx.ExecContext(ctx, statement.query, statement.args...); err != nil {
				return classified(ErrStorage, StageAbandon, ReasonIO)
			}
		}
		return nil
	})
	if err != nil {
		return Attempt{}, err
	}
	s.attemptMutationRevision = nextMutation
	return retiredAttempt, nil
}

func (s *Store) abandonEligibility(
	stored storedAttempt,
	input *SuppliedRepositoryView,
) (AttemptOutcome, []byte, error) {
	neverSubmitted := stored.lifecycle == AttemptPrepared || stored.lifecycle == AttemptUploadStarted
	if neverSubmitted {
		if input == nil {
			return OutcomeNotSubmitted, nil, nil
		}
		view, err := validateSuppliedRepositoryView(
			*input,
			s.binding,
			s.limits,
			stored.core.Kind == string(AttemptGenesis),
		)
		if err != nil {
			return "", nil, err
		}
		if observed, ok := view.byKey[stored.core.SnapshotKey]; ok &&
			bytes.Equal(observed.raw, stored.core.SnapshotRecord) {
			return "", nil, classified(ErrContinuity, StageAbandon, ReasonTransition)
		}
		evidence, err := s.compactAttemptEvidence(stored, view, OutcomeNotSubmitted)
		if err != nil {
			return "", nil, err
		}
		return OutcomeNotSubmitted, evidence, nil
	}
	if stored.lifecycle != AttemptMayHaveSubmitted || input == nil {
		return "", nil, classified(ErrContinuity, StageAbandon, ReasonSubmittedUnknown)
	}
	view, err := validateSuppliedRepositoryView(*input, s.binding, s.limits, stored.core.Kind == string(AttemptGenesis))
	if err != nil {
		return "", nil, err
	}
	if err := s.validateAttemptPolicy(stored.core, view.input.SuppliedContext, StageAbandon); err != nil {
		return "", nil, err
	}
	outcome, evidence, err := s.deriveAttemptOutcome(stored, view)
	if err != nil {
		return "", nil, err
	}
	if !terminalOutcome(outcome) {
		return "", nil, classified(ErrContinuity, StageAbandon, ReasonSubmittedUnknown)
	}
	if err := preserveTerminalOutcome(stored, outcome, evidence); err != nil {
		return "", nil, err
	}
	return outcome, evidence, nil
}

func (s *Store) makeAbandonConfirmation(
	stored storedAttempt,
	state stateSnapshot,
	token [32]byte,
	outcome AttemptOutcome,
	evidence []byte,
) ([32]byte, error) {
	var floor *floorWire
	if state.floor != nil {
		wire := floorToWire(*state.floor)
		floor = &wire
	}
	coreDigest := makeAttemptCoreDigest(stored.coreBytes)
	wire := abandonConfirmationWire{
		Version:           1,
		DatabaseID:        bytes.Clone(s.databaseID[:]),
		MutationToken:     bytes.Clone(token[:]),
		AttemptID:         bytes.Clone(stored.core.AttemptID),
		CandidateDigest:   bytes.Clone(coreDigest[:]),
		Floor:             floor,
		Lifecycle:         string(stored.lifecycle),
		Outcome:           string(outcome),
		Blocked:           stored.blocked,
		Evidence:          bytes.Clone(evidence),
		ReferenceReleased: true,
		Warning:           AbandonWarning,
	}
	body, err := canonicalJSON(wire)
	if err != nil {
		return [32]byte{}, err
	}
	return domainHash("systems.lamb.dottie.local-attempt-abandon.v1", body), nil
}

func (s *Store) FinalizeAttempt(
	ctx context.Context,
	id [16]byte,
	expectedToken [32]byte,
	input SuppliedRepositoryView,
) (Finalization, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if err := s.checkContext(ctx, StageFinalize); err != nil {
		return Finalization{}, err
	}
	if err := s.requireReadback(StageFinalize); err != nil {
		return Finalization{}, err
	}
	state, err := s.readState(ctx, s.db, StageFinalize)
	if err != nil {
		return Finalization{}, err
	}
	stored, err := s.loadStoredAttempt(ctx, s.db, id, StageFinalize)
	if err != nil {
		return Finalization{}, err
	}
	if !bytes.Equal(stored.stateDigest, expectedToken[:]) {
		return Finalization{}, classified(ErrConsent, StageFinalize, ReasonStale)
	}
	if stored.lifecycle != AttemptMayHaveSubmitted || stored.blocked != "" {
		return Finalization{}, classified(ErrConsent, StageFinalize, ReasonTransition)
	}
	if state.revision != stored.core.CapturedRevision || state.generation != stored.core.CapturedGeneration ||
		!sameCapturedFloor(stored.core.CapturedFloor, state.floor) {
		return Finalization{}, classified(ErrContinuity, StageFinalize, ReasonStale)
	}
	view, err := validateSuppliedRepositoryView(input, s.binding, s.limits, false)
	if err != nil {
		return Finalization{}, err
	}
	if err := s.validateAttemptPolicy(stored.core, view.input.SuppliedContext, StageFinalize); err != nil {
		return Finalization{}, err
	}
	outcome, evidence, err := s.deriveAttemptOutcome(stored, view)
	if err != nil {
		return Finalization{}, err
	}
	if outcome != OutcomeCurrent {
		return Finalization{}, classified(ErrContinuity, StageFinalize, ReasonSubmittedUnknown)
	}
	if err := preserveTerminalOutcome(stored, outcome, evidence); err != nil {
		return Finalization{}, err
	}
	candidate, err := s.readCandidateUnlocked(ctx, stored, StageFinalize)
	if err != nil {
		return Finalization{}, err
	}
	observation := repositoryViewToObservation(view)
	validated, err := validateFinalizationObservation(observation, s.binding, s.limits)
	if err != nil {
		return Finalization{}, err
	}
	if !bytes.Equal(validated.candidate.ref.CID, stored.core.SnapshotCID) ||
		!bytes.Equal(validated.candidate.raw, candidate.SnapshotRecord) {
		return Finalization{}, classified(ErrContinuity, StageFinalize, ReasonRecordSet)
	}
	retainedSegments, err := segmentSummariesFromWire(stored.core.Segments)
	if err != nil {
		return Finalization{}, classified(ErrSchema, StageFinalize, ReasonCorrupt)
	}
	retainedSegmentsRaw, err := encodeSegmentSummaries(retainedSegments)
	if err != nil {
		return Finalization{}, classified(ErrSchema, StageFinalize, ReasonCorrupt)
	}
	trace, err := s.resolveTrace(ctx, s.db, validated, state.floor, StageFinalize)
	if err != nil {
		return Finalization{}, err
	}
	mode := ModeAdvance
	if state.floor == nil {
		mode = ModeFirstUse
	}
	if err := s.preflightSidecars(); err != nil {
		return Finalization{}, storageFailure(ctx, StageFinalize, err)
	}
	var floor Floor
	var nextMutation uint64
	var finalizedAttempt Attempt
	err = s.withTx(ctx, StageFinalize, func(tx *sql.Tx) error {
		freshState, err := s.readState(ctx, tx, StageFinalize)
		if err != nil {
			return err
		}
		fresh, err := s.loadStoredAttempt(ctx, tx, id, StageFinalize)
		if err != nil {
			return err
		}
		if !bytes.Equal(fresh.stateDigest, expectedToken[:]) || fresh.lifecycle != AttemptMayHaveSubmitted ||
			fresh.blocked != "" ||
			freshState.revision != stored.core.CapturedRevision ||
			freshState.generation != stored.core.CapturedGeneration ||
			!sameCapturedFloor(stored.core.CapturedFloor, freshState.floor) {
			return classified(ErrConsent, StageFinalize, ReasonStale)
		}
		freshValidatedView, err := validateSuppliedRepositoryView(input, s.binding, s.limits, false)
		if err != nil {
			return err
		}
		if err := s.validateAttemptPolicy(
			fresh.core,
			freshValidatedView.input.SuppliedContext,
			StageFinalize,
		); err != nil {
			return err
		}
		freshOutcome, freshEvidence, err := s.deriveAttemptOutcome(fresh, freshValidatedView)
		if err != nil {
			return err
		}
		if freshOutcome != OutcomeCurrent {
			return classified(ErrContinuity, StageFinalize, ReasonSubmittedUnknown)
		}
		if err := preserveTerminalOutcome(fresh, freshOutcome, freshEvidence); err != nil {
			return err
		}
		floor, err = s.acceptFloorTx(ctx, tx, mode, freshState, validated, trace, StageFinalize, id[:])
		if err != nil {
			return err
		}
		if _, err := tx.ExecContext(
			ctx,
			"INSERT INTO retained_publications(record_cid,attempt_id,sequence,segments,accepted_revision) VALUES(?,?,?,?,?)",
			fresh.core.SnapshotCID,
			id[:],
			int64(floor.Sequence),
			retainedSegmentsRaw,
			int64(floor.Revision),
		); err != nil {
			return classified(ErrStorage, StageFinalize, ReasonIO)
		}
		if _, err := tx.ExecContext(ctx, "DELETE FROM attempt_payload_refs WHERE attempt_id=?", id[:]); err != nil {
			return classified(ErrStorage, StageFinalize, ReasonIO)
		}
		if _, err := tx.ExecContext(
			ctx,
			"DELETE FROM active_publication_attempt WHERE singleton=1 AND attempt_id=?",
			id[:],
		); err != nil {
			return classified(ErrStorage, StageFinalize, ReasonIO)
		}
		if _, err := tx.ExecContext(ctx, "DELETE FROM pending_genesis WHERE attempt_id=?", id[:]); err != nil {
			return classified(ErrStorage, StageFinalize, ReasonIO)
		}
		if _, err := tx.ExecContext(ctx, "DELETE FROM attempt_reservations WHERE attempt_id=?", id[:]); err != nil {
			return classified(ErrStorage, StageFinalize, ReasonIO)
		}
		var finalizedStateDigest [32]byte
		retiredMutation, err := s.updateAttemptTx(
			ctx,
			tx,
			fresh,
			AttemptRetiredSuccess,
			OutcomeCurrent,
			"",
			"outcome",
			freshEvidence,
			nil,
			"retired-success",
			nil,
			&finalizedStateDigest,
			StageFinalize,
		)
		if err != nil {
			return err
		}
		nextMutation = retiredMutation
		finalizedAttempt = projectAttempt(
			fresh.core,
			AttemptRetiredSuccess,
			OutcomeCurrent,
			"",
			retiredMutation,
			AvailabilityAvailable,
		)
		finalizedAttempt.StateDigest = finalizedStateDigest
		return nil
	})
	if err != nil {
		return Finalization{}, err
	}
	s.attemptMutationRevision = nextMutation
	return Finalization{Attempt: finalizedAttempt, Floor: floor}, nil
}

func repositoryViewToObservation(view validatedRepositoryView) Observation {
	blocks := make([]SnapshotBlock, 0, len(view.blocks))
	for _, record := range view.blocks {
		blocks = append(blocks, SnapshotBlock{Key: record.ref.Key, Raw: bytes.Clone(record.raw)})
	}
	return Observation{
		Origin:          view.input.Origin,
		SuppliedContext: cloneContext(view.input.SuppliedContext),
		Head:            bytes.Clone(view.input.Head),
		Snapshots:       blocks,
	}
}

func (s *Store) attemptReservationSize() uint64 {
	return s.attemptLimits.CoreBytes + uint64(
		s.attemptLimits.LifecycleEvents,
	)*s.attemptLimits.EventBytes + 3*(s.attemptLimits.EvidenceSlotBytes+32)
}

type AbandonProposal = statestore.AbandonProposal

const AbandonWarning = statestore.AbandonWarning

type Attempt = statestore.Attempt
type AttemptAvailability = statestore.AttemptAvailability
type AttemptEvidence = statestore.AttemptEvidence

const AttemptGenesis = statestore.AttemptGenesis

type AttemptKind = statestore.AttemptKind
type AttemptLifecycle = statestore.AttemptLifecycle
type AttemptLimits = statestore.AttemptLimits

const AttemptMayHaveSubmitted = statestore.AttemptMayHaveSubmitted

type AttemptOutcome = statestore.AttemptOutcome
type AttemptPage = statestore.AttemptPage

const AttemptPrepared = statestore.AttemptPrepared

type AttemptProposal = statestore.AttemptProposal
type AttemptResolution = statestore.AttemptResolution

const AttemptRetiredAbandoned = statestore.AttemptRetiredAbandoned
const AttemptRetiredSuccess = statestore.AttemptRetiredSuccess
const AttemptSuccessor = statestore.AttemptSuccessor
const AttemptUploadStarted = statestore.AttemptUploadStarted
const AvailabilityAvailable = statestore.AvailabilityAvailable
const AvailabilityCorrupt = statestore.AvailabilityCorrupt
const AvailabilityMissing = statestore.AvailabilityMissing
const AvailabilityUnavailable = statestore.AvailabilityUnavailable
const AvailabilityUnchecked = statestore.AvailabilityUnchecked
const AvailabilityUnsafe = statestore.AvailabilityUnsafe

type Backend = statestore.Backend

const BackendPublicRepo = statestore.BackendPublicRepo
const BackendSpaces = statestore.BackendSpaces

type Binding = statestore.Binding
type BindingDirectory = statestore.BindingDirectory
type CandidateInput = statestore.CandidateInput
type CandidateMaterial = statestore.CandidateMaterial
type CandidateSegment = statestore.CandidateSegment
type CandidateSegments = statestore.CandidateSegments

var DecodeSegmentSummaries = statestore.DecodeSegmentSummaries
var DefaultAttemptLimits = statestore.DefaultAttemptLimits
var DefaultLimits = statestore.DefaultLimits

type DispatchKind = statestore.DispatchKind
type DispatchProposal = statestore.DispatchProposal

const DispatchSubmission = statestore.DispatchSubmission
const DispatchUpload = statestore.DispatchUpload

var EncodeSegmentSummaries = statestore.EncodeSegmentSummaries
var ErrClosed = statestore.ErrClosed
var ErrConsent = statestore.ErrConsent
var ErrContinuity = statestore.ErrContinuity
var ErrInvalid = statestore.ErrInvalid
var ErrLimit = statestore.ErrLimit
var ErrLocked = statestore.ErrLocked
var ErrProvisionalInstalledUndurable = statestore.ErrProvisionalInstalledUndurable
var ErrSchema = statestore.ErrSchema
var ErrStorage = statestore.ErrStorage
var ErrUnsupported = statestore.ErrUnsupported

type Error = statestore.Error
type FileSetPayload = statestore.FileSetPayload
type Finalization = statestore.Finalization
type Floor = statestore.Floor
type HistoryEvent = statestore.HistoryEvent
type HistoryPage = statestore.HistoryPage
type Inspection = statestore.Inspection

var InstallProvisional = statestore.InstallProvisional
var IsRebuildRequired = statestore.IsRebuildRequired

type Journal = statestore.Journal
type JournalAnchor = statestore.JournalAnchor
type JournalBlockedError = statestore.JournalBlockedError
type JournalEntry = statestore.JournalEntry
type JournalIntent = statestore.JournalIntent
type JournalLease = statestore.JournalLease
type JournalOutcome = statestore.JournalOutcome

const JournalOutcomeApplied = statestore.JournalOutcomeApplied
const JournalOutcomeFailed = statestore.JournalOutcomeFailed
const JournalOutcomeIndeterminate = statestore.JournalOutcomeIndeterminate
const JournalOutcomeRollbackPending = statestore.JournalOutcomeRollbackPending
const JournalOutcomeRolledBack = statestore.JournalOutcomeRolledBack
const JournalOutcomeUnobserved = statestore.JournalOutcomeUnobserved

type JournalResolution = statestore.JournalResolution

const JournalSettingAbsent = statestore.JournalSettingAbsent
const JournalSettingPresent = statestore.JournalSettingPresent

type JournalStage = statestore.JournalStage

const JournalStageApplyComplete = statestore.JournalStageApplyComplete
const JournalStageApplyFailed = statestore.JournalStageApplyFailed
const JournalStageApplyPending = statestore.JournalStageApplyPending
const JournalStageIndeterminate = statestore.JournalStageIndeterminate
const JournalStageRollbackComplete = statestore.JournalStageRollbackComplete
const JournalStageRollbackPending = statestore.JournalStageRollbackPending

type JournalState = statestore.JournalState

const JournalStateApplied = statestore.JournalStateApplied
const JournalStateFailed = statestore.JournalStateFailed
const JournalStateIndeterminate = statestore.JournalStateIndeterminate
const JournalStatePending = statestore.JournalStatePending
const JournalStateRolledBack = statestore.JournalStateRolledBack

type Limits = statestore.Limits

var LiveJournalRows = statestore.LiveJournalRows

type LocalReviewContext = statestore.LocalReviewContext
type MaterialInput = statestore.MaterialInput
type Mode = statestore.Mode

const ModeAdvance = statestore.ModeAdvance
const ModeFirstUse = statestore.ModeFirstUse
const ModeReplaceFloor = statestore.ModeReplaceFloor

var NewFileSetCapacityError = statestore.NewFileSetCapacityError
var NewJournalAnchor = statestore.NewJournalAnchor

type Observation = statestore.Observation
type ObservedFile = statestore.ObservedFile

var ObservedJournalFile = statestore.ObservedJournalFile
var OpenJournal = statestore.OpenJournal

const OutcomeAbsentUnresolved = statestore.OutcomeAbsentUnresolved
const OutcomeCurrent = statestore.OutcomeCurrent
const OutcomeLostFence = statestore.OutcomeLostFence
const OutcomeNotSubmitted = statestore.OutcomeNotSubmitted
const OutcomeRejected = statestore.OutcomeRejected
const OutcomeSuperseded = statestore.OutcomeSuperseded
const OutcomeUnresolved = statestore.OutcomeUnresolved

type PayloadEntryReference = statestore.PayloadEntryReference
type PayloadEntryReferenceWire = statestore.PayloadEntryReferenceWire
type PayloadForm = statestore.PayloadForm

const PayloadFormFileSet = statestore.PayloadFormFileSet
const PayloadFormPacked = statestore.PayloadFormPacked
const PayloadFormSettings = statestore.PayloadFormSettings

type Policy = statestore.Policy
type Proposal = statestore.Proposal
type Provenance = statestore.Provenance

const ProvenanceFirst = statestore.ProvenanceFirst
const ProvenanceReplace = statestore.ProvenanceReplace

var ProvisionalDirectory = statestore.ProvisionalDirectory
var ReadBinding = statestore.ReadBinding
var ReadBindingDirectories = statestore.ReadBindingDirectories

type Reason = statestore.Reason

const ReasonActiveAttempt = statestore.ReasonActiveAttempt
const ReasonBinding = statestore.ReasonBinding
const ReasonCanceled = statestore.ReasonCanceled
const ReasonCandidateCorrupt = statestore.ReasonCandidateCorrupt
const ReasonCandidateMissing = statestore.ReasonCandidateMissing
const ReasonCandidateUnsafe = statestore.ReasonCandidateUnsafe
const ReasonCapacity = statestore.ReasonCapacity
const ReasonClosed = statestore.ReasonClosed
const ReasonCommitUnknown = statestore.ReasonCommitUnknown
const ReasonConfirmation = statestore.ReasonConfirmation
const ReasonContext = statestore.ReasonContext
const ReasonCorrupt = statestore.ReasonCorrupt
const ReasonFirstUseRequired = statestore.ReasonFirstUseRequired
const ReasonFloorReplaced = statestore.ReasonFloorReplaced
const ReasonFork = statestore.ReasonFork
const ReasonIO = statestore.ReasonIO
const ReasonJournalBackup = statestore.ReasonJournalBackup
const ReasonJournalBlocked = statestore.ReasonJournalBlocked
const ReasonJournalEntry = statestore.ReasonJournalEntry
const ReasonJournalIntent = statestore.ReasonJournalIntent
const ReasonJournalObservation = statestore.ReasonJournalObservation
const ReasonLimits = statestore.ReasonLimits
const ReasonLocked = statestore.ReasonLocked
const ReasonMaterialCorrupt = statestore.ReasonMaterialCorrupt
const ReasonMaterialMissing = statestore.ReasonMaterialMissing
const ReasonMaterialNotRetained = statestore.ReasonMaterialNotRetained
const ReasonMaterialUnsafe = statestore.ReasonMaterialUnsafe
const ReasonMissingLineage = statestore.ReasonMissingLineage
const ReasonMode = statestore.ReasonMode
const ReasonPayloadForm = statestore.ReasonPayloadForm
const ReasonPositionAbsent = statestore.ReasonPositionAbsent
const ReasonRebuildRequired = statestore.ReasonRebuildRequired
const ReasonRecordSet = statestore.ReasonRecordSet
const ReasonRollback = statestore.ReasonRollback
const ReasonSchema = statestore.ReasonSchema
const ReasonSettingsJournalEntry = statestore.ReasonSettingsJournalEntry
const ReasonSettingsJournalObservation = statestore.ReasonSettingsJournalObservation
const ReasonSettingsJournalTransition = statestore.ReasonSettingsJournalTransition
const ReasonStale = statestore.ReasonStale
const ReasonSubmittedUnknown = statestore.ReasonSubmittedUnknown
const ReasonTransition = statestore.ReasonTransition
const ReasonUploadIncomplete = statestore.ReasonUploadIncomplete

type RecordEvidence = statestore.RecordEvidence
type RecordReference = statestore.RecordReference
type SegmentSummary = statestore.SegmentSummary
type SettingsJournalAnchor = statestore.SettingsJournalAnchor
type SettingsJournalEntry = statestore.SettingsJournalEntry
type SettingsJournalIntent = statestore.SettingsJournalIntent
type SettingsJournalResolution = statestore.SettingsJournalResolution
type SettingsValue = statestore.SettingsValue
type SnapshotBlock = statestore.SnapshotBlock
type Stage = statestore.Stage

const StageAbandon = statestore.StageAbandon
const StageAccept = statestore.StageAccept
const StageAttempt = statestore.StageAttempt
const StageClose = statestore.StageClose
const StageCustody = statestore.StageCustody
const StageDispatch = statestore.StageDispatch
const StageFinalize = statestore.StageFinalize
const StageHistory = statestore.StageHistory
const StageInput = statestore.StageInput
const StageInspect = statestore.StageInspect
const StageJournal = statestore.StageJournal
const StageJournalOpen = statestore.StageJournalOpen
const StageLoad = statestore.StageLoad
const StageObserve = statestore.StageObserve
const StageOpen = statestore.StageOpen
const StagePrepare = statestore.StagePrepare
const StageReadAcceptedMaterial = statestore.StageReadAcceptedMaterial
const StageReject = statestore.StageReject
const StageResolve = statestore.StageResolve
const StageSettingsJournal = statestore.StageSettingsJournal

type SubmissionMaterial = statestore.SubmissionMaterial
type SuppliedContext = statestore.SuppliedContext
type SuppliedRepositoryView = statestore.SuppliedRepositoryView
type UploadEntry = statestore.UploadEntry
type UploadMaterial = statestore.UploadMaterial
type ViewScope = statestore.ViewScope

const ViewScopeDedicatedSpace = statestore.ViewScopeDedicatedSpace
const ViewScopePublicRepository = statestore.ViewScopePublicRepository
const ViewScopeWholeRepository = statestore.ViewScopeWholeRepository
const WarningFirstUse = statestore.WarningFirstUse
const WarningReplacement = statestore.WarningReplacement

var advanceKeepsFloorLineage = statestore.AdvanceKeepsFloorLineage
var allZero = statestore.AllZero

const applicationID = statestore.ApplicationID

var attemptCoreForm = statestore.AttemptCoreForm
var attemptCoreVersion = statestore.AttemptCoreVersion

type attemptCoreWire = statestore.AttemptCoreWire

var attemptEventKindsWellOrdered = statestore.AttemptEventKindsWellOrdered

type attemptEventWire = statestore.AttemptEventWire
type attemptEvidenceWire = statestore.AttemptEvidenceWire

var attemptIDFromCore = statestore.AttemptIDFromCore

type attemptLimitsWire = statestore.AttemptLimitsWire

var attemptOutcomeForEvent = statestore.AttemptOutcomeForEvent
var attemptOutcomeTransitionAllowed = statestore.AttemptOutcomeTransitionAllowed
var attemptSchemaStatements = statestore.AttemptSchemaStatements

type attemptTokenWire = statestore.AttemptTokenWire

var bindingFromWire = statestore.BindingFromWire
var bindingToWire = statestore.BindingToWire
var blobReference = statestore.BlobReference
var canceled = statestore.Canceled
var candidateSummary = statestore.CandidateSummary
var canonicalJSON = statestore.CanonicalJSON
var checkAttemptMetadata = statestore.CheckAttemptMetadata
var checkPrivateDirectory = statestore.CheckPrivateDirectory
var checkSchema = statestore.CheckSchema
var checkedAttemptAdd = statestore.CheckedAttemptAdd
var classified = statestore.Classified
var classifyAcceptedMaterialDirectory = statestore.ClassifyAcceptedMaterialDirectory
var classifyAcceptedMaterialRead = statestore.ClassifyAcceptedMaterialRead
var classifyCandidateDirectory = statestore.ClassifyCandidateDirectory
var classifyCandidateRead = statestore.ClassifyCandidateRead
var classifySQLiteOpenError = statestore.ClassifySQLiteOpenError
var cloneContext = statestore.CloneContext
var cloneFloor = statestore.CloneFloor
var cloneFloorPointer = statestore.CloneFloorPointer
var cloneReference = statestore.CloneReference
var cloneReferences = statestore.CloneReferences
var cloneSegmentSummaries = statestore.CloneSegmentSummaries
var cloneSnapshotBlocks = statestore.CloneSnapshotBlocks
var cloneSuppliedView = statestore.CloneSuppliedView

type closedError = statestore.ClosedError

var compareMetadata = statestore.CompareMetadata
var contextFromWire = statestore.ContextFromWire
var contextToWire = statestore.ContextToWire

type contextWire = statestore.ContextWire

var copyHash = statestore.CopyHash
var countEventKind = statestore.CountEventKind
var dbDSN = statestore.DBDSN
var dbImmutableDSN = statestore.DBImmutableDSN
var decodeAttemptCore = statestore.DecodeAttemptCore
var decodeFloor = statestore.DecodeFloor
var decodeSegmentSummaries = statestore.ExportDecodeSegmentSummaries
var domainHash = statestore.DomainHash
var encodeAttemptCore = statestore.EncodeAttemptCore
var encodeAttemptEvent = statestore.EncodeAttemptEvent
var encodeAttemptEvidence = statestore.EncodeAttemptEvidence
var encodeAttemptLimits = statestore.EncodeAttemptLimits
var encodeBinding = statestore.EncodeBinding
var encodeFloor = statestore.EncodeFloor
var encodeLimits = statestore.EncodeLimits
var encodeSegmentSummaries = statestore.ExportEncodeSegmentSummaries
var equalStrings = statestore.EqualStrings
var errContextLimit = statestore.ErrContextLimit
var errCorruptPayloadObject = statestore.ErrCorruptPayloadObject
var errInvalidPayloadInput = statestore.ErrInvalidPayloadInput
var errSQLiteOpenUnsafePath = statestore.ErrSQLiteOpenUnsafePath
var errStoredValue = statestore.ErrStoredValue
var errUnsafePayloadObject = statestore.ErrUnsafePayloadObject

type eventBodyWire = statestore.EventBodyWire

var eventLogicalBytes = statestore.EventLogicalBytes

const fileSetCapacityCustodyBytes = statestore.FileSetCapacityCustodyBytes
const fileSetCapacityManagedObjects = statestore.FileSetCapacityManagedObjects

var fileSetPayloadUnsupported = statestore.FileSetPayloadUnsupported

type firstConflictWire = statestore.FirstConflictWire

var floorCoreToWire = statestore.FloorCoreToWire
var floorFromWire = statestore.FloorFromWire
var floorPayloadMatchesRecord = statestore.FloorPayloadMatchesRecord
var floorToWire = statestore.FloorToWire

type floorWire = statestore.FloorWire

const incomingMaterialOpenDestinationFault = statestore.IncomingMaterialOpenDestinationFault
const incomingMaterialOpenPreflightFault = statestore.IncomingMaterialOpenPreflightFault
const incomingMaterialOpenRootSyncFault = statestore.IncomingMaterialOpenRootSyncFault
const incomingMaterialOpenSidecarsFault = statestore.IncomingMaterialOpenSidecarsFault

var initializeSchema = statestore.InitializeSchema
var inspectionProbeError = statestore.InspectionProbeError

const journalDatabaseName = statestore.JournalDatabaseName
const journalLeaseName = statestore.JournalLeaseName
const journalLockName = statestore.JournalLockName
const journalShmName = statestore.JournalShmName
const journalWalName = statestore.JournalWalName

var limitsToWire = statestore.LimitsToWire
var makeAttemptCoreDigest = statestore.MakeAttemptCoreDigest
var makeAttemptEvent = statestore.MakeAttemptEvent
var makeAttemptStateDigest = statestore.MakeAttemptStateDigest
var makeCandidateConfirmation = statestore.MakeCandidateConfirmation
var makeConfirmation = statestore.MakeConfirmation
var makeDispatchConfirmation = statestore.MakeDispatchConfirmation
var makeEventBody = statestore.MakeEventBody
var makeObservationDigest = statestore.MakeObservationDigest
var makeSetDigest = statestore.MakeSetDigest
var makeStateToken = statestore.MakeStateToken
var makeViewDigest = statestore.MakeViewDigest

const maxSegmentSummariesBytes = statestore.MaxSegmentSummariesBytes

var maximumAttemptEventKind = statestore.MaximumAttemptEventKind
var mustCanonicalFloor = statestore.MustCanonicalFloor
var nullable = statestore.Nullable

const openConnectionAcquiredFault = statestore.OpenConnectionAcquiredFault
const openCreatedDatabaseChmodFault = statestore.OpenCreatedDatabaseChmodFault
const openLockAcquiredFault = statestore.OpenLockAcquiredFault
const openRootAcquiredFault = statestore.OpenRootAcquiredFault

var openSQLiteFile = statestore.OpenSQLiteFile

const ordinaryPublicationLimit = statestore.OrdinaryPublicationLimit

var ownedPayloadStatSafe = statestore.OwnedPayloadStatSafe
var payloadBasename = statestore.PayloadBasename
var payloadBasenameFromCID = statestore.PayloadBasenameFromCID

const payloadDirectoryName = statestore.PayloadDirectoryName
const payloadSuffix = statestore.PayloadSuffix

var preflightFile = statestore.PreflightFile
var preflightStoreFiles = statestore.PreflightStoreFiles
var probeStoreLifetimeLock = statestore.ProbeStoreLifetimeLock
var projectAttempt = statestore.ProjectAttempt
var queryInt64 = statestore.QueryInt64
var queryReadError = statestore.QueryReadError

type queryer = statestore.Queryer

var rawBytes = statestore.RawBytes
var rawInt64 = statestore.RawInt64
var rawNullableBytes = statestore.RawNullableBytes
var rawNullableInt64 = statestore.RawNullableInt64
var readCustodyPayloadFD = statestore.ReadCustodyPayloadFD
var readInspection = statestore.ReadInspection
var readMeta = statestore.ReadMeta
var readValueBounded = statestore.ReadValueBounded
var referenceToWire = statestore.ReferenceToWire

type referenceWire = statestore.ReferenceWire

var refuseUncheckpointedWAL = statestore.RefuseUncheckpointedWAL
var replacementFloorShape = statestore.ReplacementFloorShape
var reviewMatches = statestore.ReviewMatches
var reviewToWire = statestore.ReviewToWire
var sameAcceptedFloor = statestore.SameAcceptedFloor
var sameBinding = statestore.SameBinding
var sameCapturedFloor = statestore.SameCapturedFloor
var sameObjects = statestore.SameObjects
var samePolicy = statestore.SamePolicy
var sameSegmentSummaries = statestore.SameSegmentSummaries
var scanRawValues = statestore.ScanRawValues
var schema4AttemptSchemaStatements = statestore.Schema4AttemptSchemaStatements

const schema4RetainedPublicationsStatement = statestore.Schema4RetainedPublicationsStatement

var schemaInventoryForVersion = statestore.SchemaInventoryForVersion
var schemaOrStorageError = statestore.SchemaOrStorageError
var secureCreatedSidecars = statestore.SecureCreatedSidecars
var segmentSummariesFromWire = statestore.SegmentSummariesFromWire
var segmentSummariesToWire = statestore.SegmentSummariesToWire

type segmentSummaryWire = statestore.SegmentSummaryWire
type sqliteFile = statestore.SqliteFile
type sqliteFileConfig = statestore.SqliteFileConfig
type sqliteFileHooks = statestore.SqliteFileHooks
type sqliteFileInitializer = statestore.SqliteFileInitializer
type stateTokenWire = statestore.StateTokenWire

var statementTableName = statestore.StatementTableName
var storageFailure = statestore.StorageFailure

const storageProfile = statestore.StorageProfile
const storeDatabaseName = statestore.StoreDatabaseName
const storeLockName = statestore.StoreLockName
const storeWalName = statestore.StoreWalName

var storedOrInputError = statestore.StoredOrInputError
var storedOrQueryError = statestore.StoredOrQueryError
var strictJSON = statestore.StrictJSON
var summariesOfRecord = statestore.SummariesOfRecord
var summaryOfSegment = statestore.SummaryOfSegment
var terminalEvidenceExtends = statestore.TerminalEvidenceExtends
var terminalOutcome = statestore.TerminalOutcome
var uint64Bytes = statestore.Uint64Bytes
var uploadedEntriesMatch = statestore.UploadedEntriesMatch
var validAttemptEventKind = statestore.ValidAttemptEventKind
var validAttemptEvidenceRole = statestore.ValidAttemptEvidenceRole
var validLifecycle = statestore.ValidLifecycle
var validMode = statestore.ValidMode
var validOutcome = statestore.ValidOutcome
var validPayloadBasename = statestore.ValidPayloadBasename
var validateAttemptLimits = statestore.ValidateAttemptLimits
var validateBinding = statestore.ValidateBinding
var validateContext = statestore.ValidateContext
var validateExpectedAcceptedFloor = statestore.ValidateExpectedAcceptedFloor
var validateFileSetEntryForCustody = statestore.ValidateFileSetEntryForCustody
var validateFileSetPayloadCustody = statestore.ValidateFileSetPayloadCustody
var validateFloorPayload = statestore.ValidateFloorPayload
var validateLimits = statestore.ValidateLimits
var validatePayloadForCustody = statestore.ValidatePayloadForCustody
var validatePersistedFloor = statestore.ValidatePersistedFloor
var validateSegmentSummaries = statestore.ValidateSegmentSummaries
var validateStoredAttemptCore = statestore.ValidateStoredAttemptCore
var zeroFloor = statestore.ZeroFloor

type Store struct {
	mu                      sync.Mutex
	db                      *sqliteFile
	directory               string
	binding                 Binding
	limits                  Limits
	attemptLimits           AttemptLimits
	databaseID              [32]byte
	attemptMutationRevision uint64
	needsReadback           bool
	payloadFD               int
	schemaVersion           int
	custodyOps              custodyOperations
	commitTransaction       func(*sql.Tx) error
}

func Open(directory string, binding Binding) (*Store, error) {
	return OpenWithOptions(directory, binding, DefaultOpenOptions())
}

func OpenWithLimits(directory string, binding Binding, limits Limits) (*Store, error) {
	options := DefaultOpenOptions()
	options.PositionLimits = limits
	return OpenWithOptions(directory, binding, options)
}

func OpenWithOptions(directory string, binding Binding, options OpenOptions) (*Store, error) {
	limits := options.PositionLimits
	attemptLimits := options.AttemptLimits
	if err := validateBinding(binding); err != nil {
		return nil, classified(ErrInvalid, StageOpen, ReasonBinding)
	}
	if err := validateLimits(limits); err != nil {
		return nil, classified(ErrInvalid, StageOpen, ReasonLimits)
	}
	if err := validateAttemptLimits(attemptLimits); err != nil {
		return nil, classified(ErrInvalid, StageOpen, ReasonLimits)
	}
	var hooks *sqliteFileHooks
	if options.openFault != nil {
		hooks = &sqliteFileHooks{Fault: func(point int, file *sqliteFile) error {
			if err := options.openFault(point, file); err != nil {
				return storageFailure(context.Background(), StageOpen, err)
			}
			return nil
		}}
	}
	file, err := openSQLiteFile(directory, sqliteFileConfig{
		LockName:     storeLockName,
		DatabaseName: storeDatabaseName,
		Preflight:    preflightStoreFiles,
		Prepare: func(path string) (sqliteFileInitializer, error) {
			return prepareStoreSchema(path, binding, limits, attemptLimits)
		},
	}, hooks)
	if err != nil {
		return nil, classifySQLiteOpenError(StageOpen, err)
	}
	transferred := false
	defer func() {
		if !transferred {
			_ = file.Close()
		}
	}()
	if options.openFault != nil {
		if err := options.openFault(incomingMaterialOpenDestinationFault, file); err != nil {
			return nil, storageFailure(context.Background(), StageOpen, err)
		}
	}
	ctx := context.Background()
	if err := checkSchema(ctx, file); err != nil {
		return nil, schemaOrStorageError(ctx, StageOpen, err)
	}
	if err := compareMetadata(ctx, file, binding, limits); err != nil {
		return nil, err
	}
	if err := checkAttemptMetadata(ctx, file, attemptLimits); err != nil {
		return nil, err
	}
	dbidBytes, dbidErr := readValueBounded(ctx, file, "database_id", 32)
	if dbidErr != nil {
		return nil, storedOrQueryError(ctx, StageOpen, dbidErr)
	}
	if len(dbidBytes) != 32 || allZero(dbidBytes) {
		return nil, classified(ErrSchema, StageOpen, ReasonCorrupt)
	}
	mutationBytes, mutationErr := readValueBounded(ctx, file, "attempt_mutation_revision", 8)
	if mutationErr != nil || len(mutationBytes) != 8 {
		return nil, classified(ErrSchema, StageOpen, ReasonCorrupt)
	}
	var databaseID [32]byte
	copy(databaseID[:], dbidBytes)
	attemptMutationRevision := binary.BigEndian.Uint64(mutationBytes)
	store := &Store{
		db:                      file,
		directory:               directory,
		binding:                 binding,
		limits:                  limits,
		attemptLimits:           attemptLimits,
		databaseID:              databaseID,
		attemptMutationRevision: attemptMutationRevision,
		payloadFD:               -1,
		schemaVersion:           4,
		custodyOps:              defaultCustodyOperations(),
		commitTransaction:       func(tx *sql.Tx) error { return tx.Commit() },
	}
	if _, err := store.readState(ctx, store.db, StageOpen); err != nil {
		if _, ok := errors.AsType[*Error](err); ok {
			return nil, err
		}
		return nil, storageFailure(ctx, StageOpen, err)
	}
	dbPath := filepath.Join(directory, storeDatabaseName)
	if file.Created() {
		if options.openFault != nil {
			if err := options.openFault(openCreatedDatabaseChmodFault, file); err != nil {
				return nil, storageFailure(context.Background(), StageOpen, err)
			}
		}
		if options.createdDatabaseChmod != nil {
			if err := options.createdDatabaseChmod(dbPath); err != nil {
				return nil, classified(ErrStorage, StageOpen, ReasonIO)
			}
		} else if err := os.Chmod(dbPath, 0o600); err != nil {
			return nil, classified(ErrStorage, StageOpen, ReasonIO)
		}
	}
	if options.openFault != nil {
		if err := options.openFault(incomingMaterialOpenSidecarsFault, file); err != nil {
			return nil, storageFailure(context.Background(), StageOpen, err)
		}
	}
	if err := secureCreatedSidecars(directory); err != nil {
		return nil, classified(ErrStorage, StageOpen, ReasonIO)
	}
	if options.openFault != nil {
		if err := options.openFault(incomingMaterialOpenRootSyncFault, file); err != nil {
			return nil, storageFailure(context.Background(), StageOpen, err)
		}
	}
	if err := file.SyncRoot(); err != nil {
		return nil, classified(ErrStorage, StageOpen, ReasonIO)
	}
	if options.openFault != nil {
		if err := options.openFault(incomingMaterialOpenPreflightFault, file); err != nil {
			return nil, storageFailure(context.Background(), StageOpen, err)
		}
	}
	if err := preflightStoreFiles(directory); err != nil {
		return nil, classified(ErrInvalid, StageOpen, ReasonBinding)
	}
	transferred = true
	return store, nil
}

func prepareStoreSchema(
	path string,
	binding Binding,
	limits Limits,
	attemptLimits AttemptLimits,
) (sqliteFileInitializer, error) {
	probe, err := probeSchema(path, binding, limits, attemptLimits)
	if err != nil {
		return nil, err
	}
	if probe.initial {
		return func(conn *sql.Conn, rootFD int) error {
			ctx := context.Background()
			err := initializeSchema(ctx, conn, binding, limits, attemptLimits, rootFD)
			return schemaOrStorageError(ctx, StageOpen, err)
		}, nil
	}
	if !probe.recognized {
		return nil, classified(ErrSchema, StageOpen, ReasonSchema)
	}
	if probe.version != 4 {
		return nil, classified(ErrSchema, StageOpen, ReasonRebuildRequired)
	}
	return func(conn *sql.Conn, _ int) error {
		ctx := context.Background()
		return schemaOrStorageError(ctx, StageOpen, checkSchema(ctx, conn))
	}, nil
}

type schemaProbe struct {
	initial    bool
	recognized bool
	version    int
}

func probeSchema(path string, binding Binding, limits Limits, attemptLimits AttemptLimits) (schemaProbe, error) {
	return probeSchemaWithDSN(path, dbDSN(path, true), binding, limits, attemptLimits)
}

func probeSchemaImmutable(
	path string,
	binding Binding,
	limits Limits,
	attemptLimits AttemptLimits,
) (schemaProbe, error) {
	return probeSchemaWithDSN(path, dbImmutableDSN(path), binding, limits, attemptLimits)
}

func probeSchemaWithDSN(
	path, dsn string,
	binding Binding,
	limits Limits,
	attemptLimits AttemptLimits,
) (schemaProbe, error) {
	info, err := os.Stat(path)
	if err != nil {
		return schemaProbe{}, err
	}
	if info.Size() == 0 {
		if _, walErr := os.Lstat(path + "-wal"); errors.Is(walErr, os.ErrNotExist) {
			return schemaProbe{initial: true}, nil
		} else if walErr != nil {
			return schemaProbe{}, walErr
		}
	}
	db, err := sql.Open("sqlite", dsn)
	if err != nil {
		return schemaProbe{}, err
	}
	defer db.Close()
	ctx := context.Background()
	var appID, version int
	if err := db.QueryRowContext(ctx, "PRAGMA application_id").Scan(&appID); err != nil {
		return schemaProbe{}, err
	}
	if err := db.QueryRowContext(ctx, "PRAGMA user_version").Scan(&version); err != nil {
		return schemaProbe{}, err
	}
	rows, err := db.QueryContext(
		ctx,
		"SELECT name, type, sql FROM sqlite_master WHERE name NOT GLOB 'sqlite_*' ORDER BY name",
	)
	if err != nil {
		return schemaProbe{}, err
	}
	objects := map[string]string{}
	definitions := map[string]string{}
	for rows.Next() {
		var name, kind, definition string
		if err := rows.Scan(&name, &kind, &definition); err != nil {
			_ = rows.Close()
			return schemaProbe{}, err
		}
		objects[name] = kind
		definitions[name] = definition
	}
	if err := rows.Err(); err != nil {
		_ = rows.Close()
		return schemaProbe{}, err
	}
	if err := rows.Close(); err != nil {
		return schemaProbe{}, err
	}
	mode := ""
	if err := db.QueryRowContext(ctx, "PRAGMA journal_mode").Scan(&mode); err != nil {
		return schemaProbe{}, err
	}
	if appID == 0 && version == 0 && len(objects) == 0 {
		return schemaProbe{initial: true}, nil
	}
	inventory, inventoryErr := schemaInventoryForVersion(version)
	recognized := appID == applicationID && inventoryErr == nil && sameObjects(objects, inventory.Objects)
	if recognized {
		for _, statement := range inventory.Statements {
			name := statementTableName(statement)
			if strings.TrimSpace(definitions[name]) != statement {
				recognized = false
				break
			}
		}
	}
	if recognized && version != 4 {
		return schemaProbe{recognized: true, version: version}, nil
	}
	if recognized {
		metaRows, metaErr := db.QueryContext(ctx, "SELECT key FROM store_meta ORDER BY key")
		if metaErr != nil {
			return schemaProbe{}, metaErr
		}
		metaKeys := make([]string, 0, 7)
		for metaRows.Next() {
			var key string
			if err := metaRows.Scan(&key); err != nil {
				_ = metaRows.Close()
				return schemaProbe{}, err
			}
			metaKeys = append(metaKeys, key)
		}
		if err := metaRows.Err(); err != nil {
			_ = metaRows.Close()
			return schemaProbe{}, err
		}
		if err := metaRows.Close(); err != nil {
			return schemaProbe{}, err
		}
		if !equalStrings(metaKeys, inventory.MetadataKeys) {
			return schemaProbe{}, classified(ErrSchema, StageOpen, ReasonSchema)
		}
		wantedBinding, _ := encodeBinding(binding)
		wantedLimits, _ := encodeLimits(limits)
		storedBinding, bindingErr := readValueBounded(ctx, db, "binding", 16384)
		storedLimits, limitsErr := readValueBounded(ctx, db, "limits", 16384)
		dbid, dbidErr := readValueBounded(ctx, db, "database_id", 32)
		revision, revisionErr := readValueBounded(ctx, db, "revision", 8)
		generation, generationErr := readValueBounded(ctx, db, "generation", 8)
		for _, readErr := range []error{bindingErr, limitsErr, dbidErr, revisionErr, generationErr} {
			if readErr != nil {
				return schemaProbe{}, storedOrQueryError(ctx, StageOpen, readErr)
			}
		}
		if len(dbid) != 32 || allZero(dbid) || len(revision) != 8 || len(generation) != 8 {
			return schemaProbe{}, classified(ErrSchema, StageOpen, ReasonCorrupt)
		}
		if !bytes.Equal(storedBinding, wantedBinding) {
			return schemaProbe{}, classified(ErrInvalid, StageOpen, ReasonBinding)
		}
		if !bytes.Equal(storedLimits, wantedLimits) {
			return schemaProbe{}, classified(ErrInvalid, StageOpen, ReasonLimits)
		}
		var mutationRevision uint64
		if version == 2 || version == 3 {
			storedAttemptLimits, attemptErr := readValueBounded(ctx, db, "attempt_limits", 16384)
			storedMutationRevision, mutationErr := readValueBounded(ctx, db, "attempt_mutation_revision", 8)
			if attemptErr != nil || mutationErr != nil || len(storedMutationRevision) != 8 {
				return schemaProbe{}, classified(ErrSchema, StageOpen, ReasonCorrupt)
			}
			mutationRevision = binary.BigEndian.Uint64(storedMutationRevision)
			if mutationRevision > math.MaxInt64 {
				return schemaProbe{}, classified(ErrSchema, StageOpen, ReasonCorrupt)
			}
			wantedAttemptLimits, _ := encodeAttemptLimits(attemptLimits)
			if !bytes.Equal(storedAttemptLimits, wantedAttemptLimits) {
				return schemaProbe{}, classified(ErrInvalid, StageOpen, ReasonLimits)
			}
		}
		var id [32]byte
		copy(id[:], dbid)
		tempStore := &Store{
			binding:                 binding,
			limits:                  limits,
			attemptLimits:           attemptLimits,
			databaseID:              id,
			attemptMutationRevision: mutationRevision,
			schemaVersion:           version,
		}
		if _, err := tempStore.readState(ctx, db, StageOpen); err != nil {
			return schemaProbe{}, err
		}
	}
	return schemaProbe{recognized: recognized, version: version}, nil
}

func (s *Store) Close() error {
	s.mu.Lock()
	defer s.mu.Unlock()
	var failed bool
	if s.db != nil && s.db.Close() != nil {
		failed = true
	}
	if s.payloadFD >= 0 {
		if unix.Close(s.payloadFD) != nil {
			failed = true
		}
		s.payloadFD = -1
	}
	if failed {
		return classified(ErrStorage, StageClose, ReasonIO)
	}
	return nil
}

func (s *Store) checkContext(ctx context.Context, stage Stage) error {
	if s.db == nil {
		if err := ctx.Err(); err != nil {
			return canceled(stage, err)
		}
		return nil
	}
	return s.db.CheckContext(ctx, stage)
}

func (s *Store) withTx(ctx context.Context, stage Stage, fn func(*sql.Tx) error) error {
	return s.db.WithTxHooks(
		ctx,
		stage,
		fn,
		func() error { return s.syncCustodyFD(s.db.RootFD()) },
		func(tx *sql.Tx) error {
			commit := s.commitTransaction
			if commit == nil {
				commit = func(tx *sql.Tx) error { return tx.Commit() }
			}
			if err := commit(tx); err != nil {
				s.needsReadback = true
				return err
			}
			return nil
		},
	)
}

func (s *Store) requireReadback(stage Stage) error {
	if s.needsReadback {
		return classified(ErrStorage, stage, ReasonCommitUnknown)
	}
	return nil
}

type AcceptedMaterialEntry struct {
	Path    string
	Mode    uint32
	Content []byte
}

type AcceptedMaterial struct {
	Floor          Floor
	SnapshotRecord []byte
	Segments       []AcceptedMaterialSegment
}

type AcceptedMaterialSegment struct {
	Summary SegmentSummary
	Blob    []byte
	Entries []AcceptedMaterialEntry
}

type materialOwnership struct {
	segments []SegmentSummary
	record   []byte
}

func (s *Store) ReadAcceptedMaterial(
	ctx context.Context,
	binding Binding,
	expectedFloor Floor,
) (AcceptedMaterial, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if ctx == nil {
		return AcceptedMaterial{}, classified(ErrInvalid, StageReadAcceptedMaterial, ReasonContext)
	}
	if err := s.checkContext(ctx, StageReadAcceptedMaterial); err != nil {
		return AcceptedMaterial{}, err
	}
	if err := s.requireReadback(StageReadAcceptedMaterial); err != nil {
		return AcceptedMaterial{}, err
	}
	if validateBinding(binding) != nil || !sameBinding(binding, s.binding) {
		return AcceptedMaterial{}, classified(ErrInvalid, StageReadAcceptedMaterial, ReasonBinding)
	}
	state, err := s.readState(ctx, s.db, StageReadAcceptedMaterial)
	if err != nil {
		return AcceptedMaterial{}, err
	}
	if state.floor == nil {
		return AcceptedMaterial{}, classified(ErrContinuity, StageReadAcceptedMaterial, ReasonFirstUseRequired)
	}
	if err := validateExpectedAcceptedFloor(expectedFloor, s.binding, s.limits, StageReadAcceptedMaterial); err != nil {
		return AcceptedMaterial{}, err
	}
	if !sameAcceptedFloor(*state.floor, expectedFloor) {
		return AcceptedMaterial{}, classified(ErrContinuity, StageReadAcceptedMaterial, ReasonStale)
	}
	owner, err := s.acceptedMaterialOwner(ctx, s.db, *state.floor, StageReadAcceptedMaterial)
	if err != nil {
		return AcceptedMaterial{}, err
	}
	if err := s.openPayloadDirectoryForRead(); err != nil {
		return AcceptedMaterial{}, classifyAcceptedMaterialDirectory(err, StageReadAcceptedMaterial)
	}
	snapshot, err := publication.DecodeSnapshot(owner.record)
	if err != nil || !sameSegmentSummaries(summariesOfRecord(snapshot.Segments), owner.segments) {
		return AcceptedMaterial{}, classified(ErrSchema, StageReadAcceptedMaterial, ReasonCorrupt)
	}
	recordSegments := make(map[string]publication.SnapshotSegment, len(snapshot.Segments))
	for _, segment := range snapshot.Segments {
		recordSegments[segment.Target.ID] = segment
	}
	segments := make([]AcceptedMaterialSegment, 0, len(owner.segments))
	for _, summary := range owner.segments {
		if err := s.checkContext(ctx, StageReadAcceptedMaterial); err != nil {
			return AcceptedMaterial{}, err
		}
		material := AcceptedMaterialSegment{Summary: summary}
		switch summary.Form {
		case PayloadFormPacked:
			name, nameErr := payloadBasenameFromCID(summary.BlobCID)
			if nameErr != nil || !validPayloadBasename(name) {
				return AcceptedMaterial{}, classified(ErrSchema, StageReadAcceptedMaterial, ReasonCorrupt)
			}
			blob := publication.BlobReference{
				CID:      bytes.Clone(summary.BlobCID),
				Size:     summary.BlobSize,
				MIMEType: publication.SnapshotBlobMIMEType,
			}
			data, readErr := s.inspectPayloadFile(name, nil, blob)
			if readErr != nil {
				return AcceptedMaterial{}, classifyAcceptedMaterialRead(readErr, StageReadAcceptedMaterial)
			}
			material.Blob = data
		case PayloadFormFileSet:
			entries, entryErr := s.readAcceptedSegmentEntries(ctx, summary, recordSegments[summary.TargetID])
			if entryErr != nil {
				return AcceptedMaterial{}, entryErr
			}
			material.Entries = entries
		case PayloadFormSettings:
		default:
			return AcceptedMaterial{}, classified(ErrSchema, StageReadAcceptedMaterial, ReasonCorrupt)
		}
		segments = append(segments, material)
	}
	return AcceptedMaterial{
		Floor:          cloneFloor(*state.floor),
		SnapshotRecord: bytes.Clone(owner.record),
		Segments:       segments,
	}, nil
}

func (s *Store) readAcceptedSegmentEntries(
	ctx context.Context,
	summary SegmentSummary,
	record publication.SnapshotSegment,
) ([]AcceptedMaterialEntry, error) {
	if len(record.Entries) != len(summary.Entries) {
		return nil, classified(ErrSchema, StageReadAcceptedMaterial, ReasonCorrupt)
	}
	contents := make(map[string][]byte, len(summary.Entries))
	entries := make([]AcceptedMaterialEntry, 0, len(summary.Entries))
	for index, reference := range summary.Entries {
		if err := s.checkContext(ctx, StageReadAcceptedMaterial); err != nil {
			return nil, err
		}
		entry := record.Entries[index]
		if entry.Path != reference.Path || entry.Size != reference.Size ||
			!bytes.Equal(entry.Blob.CID, reference.CID) {
			return nil, classified(ErrSchema, StageReadAcceptedMaterial, ReasonCorrupt)
		}
		key := string(reference.CID) + "\x00" + strconv.FormatUint(reference.Size, 10)
		content, present := contents[key]
		if !present {
			name, nameErr := payloadBasenameFromCID(reference.CID)
			if nameErr != nil || !validPayloadBasename(name) {
				return nil, classified(ErrSchema, StageReadAcceptedMaterial, ReasonCorrupt)
			}
			blob := publication.BlobReference{
				CID:      bytes.Clone(reference.CID),
				Size:     reference.Size,
				MIMEType: publication.SnapshotBlobMIMEType,
			}
			data, readErr := s.inspectCustodyObject(name, nil, blob, PayloadFormFileSet)
			if readErr != nil {
				return nil, classifyAcceptedMaterialRead(readErr, StageReadAcceptedMaterial)
			}
			content = data
			contents[key] = data
		}
		entries = append(entries, AcceptedMaterialEntry{
			Path:    entry.Path,
			Mode:    entry.Mode,
			Content: bytes.Clone(content),
		})
	}
	return entries, nil
}

func (s *Store) acceptedMaterialOwner(
	ctx context.Context,
	q queryer,
	floor Floor,
	stage Stage,
) (materialOwnership, error) {
	count, err := queryInt64(
		ctx,
		q,
		"SELECT COUNT(*) FROM retained_publications WHERE accepted_revision=?",
		int64(floor.Revision),
	)
	if err != nil {
		return materialOwnership{}, queryReadError(ctx, stage, err)
	}
	if count < 0 || count > 1 {
		return materialOwnership{}, classified(ErrSchema, stage, ReasonCorrupt)
	}

	incomingCount := int64(0)
	if s.schemaVersion == 4 {
		incomingCount, err = queryInt64(
			ctx,
			q,
			"SELECT COUNT(*) FROM accepted_material_refs WHERE accepted_revision=?",
			int64(floor.Revision),
		)
		if err != nil {
			return materialOwnership{}, queryReadError(ctx, stage, err)
		}
		if incomingCount < 0 || incomingCount > 1 {
			return materialOwnership{}, classified(ErrSchema, stage, ReasonCorrupt)
		}
	}
	if count == 1 && incomingCount == 1 {
		return materialOwnership{}, classified(ErrSchema, stage, ReasonCorrupt)
	}
	if count == 0 && incomingCount == 0 {
		return materialOwnership{}, classified(ErrStorage, stage, ReasonMaterialNotRetained)
	}
	if count == 1 {
		return s.finalizedAcceptedMaterialOwner(ctx, q, floor, stage)
	}
	return s.incomingAcceptedMaterialOwner(ctx, q, floor, stage)
}

func (s *Store) finalizedAcceptedMaterialOwner(
	ctx context.Context,
	q queryer,
	floor Floor,
	stage Stage,
) (materialOwnership, error) {
	var idValue, idLengthValue, recordValue, recordLengthValue any
	var segmentsTypeValue, segmentsLengthValue, segmentsValue any
	var sequenceValue, revisionValue any
	var lifecycleValue, lifecycleLengthValue, outcomeValue, outcomeLengthValue, blockedValue, blockedLengthValue any
	var recordKeyValue, recordKeyLengthValue, recordSequenceValue any
	err := q.QueryRowContext(ctx, `SELECT
		substr(rp.attempt_id,1,17),length(rp.attempt_id),
		substr(rp.record_cid,1,129),length(rp.record_cid),
		typeof(rp.segments),length(CAST(rp.segments AS BLOB)),substr(CAST(rp.segments AS BLOB),1,2097153),
		rp.sequence,rp.accepted_revision,
		substr(pa.lifecycle,1,65),length(pa.lifecycle),substr(pa.outcome,1,65),length(pa.outcome),substr(pa.blocked,1,65),length(pa.blocked),
		substr(ar.record_key,1,17),length(ar.record_key),ar.sequence
		FROM retained_publications rp
		JOIN publication_attempts pa ON pa.attempt_id=rp.attempt_id
		JOIN accepted_events ae ON ae.revision=rp.accepted_revision
		JOIN accepted_records ar ON ar.cid=rp.record_cid
		WHERE rp.accepted_revision=?`, int64(floor.Revision)).Scan(
		&idValue, &idLengthValue, &recordValue, &recordLengthValue,
		&segmentsTypeValue, &segmentsLengthValue, &segmentsValue,
		&sequenceValue, &revisionValue,
		&lifecycleValue, &lifecycleLengthValue, &outcomeValue, &outcomeLengthValue, &blockedValue, &blockedLengthValue,
		&recordKeyValue, &recordKeyLengthValue, &recordSequenceValue)
	if err != nil {
		if errors.Is(err, sql.ErrNoRows) {
			return materialOwnership{}, classified(ErrSchema, stage, ReasonCorrupt)
		}
		return materialOwnership{}, storageFailure(ctx, stage, err)
	}

	attemptID, idOK := rawBytes(idValue)
	idLength, idLengthOK := rawInt64(idLengthValue)
	recordCID, recordOK := rawBytes(recordValue)
	recordLength, recordLengthOK := rawInt64(recordLengthValue)
	segmentsType, segmentsTypeOK := segmentsTypeValue.(string)
	segmentsLength, segmentsLengthOK := rawInt64(segmentsLengthValue)
	segmentsRaw, segmentsOK := rawBytes(segmentsValue)
	sequence, sequenceOK := rawInt64(sequenceValue)
	revision, revisionOK := rawInt64(revisionValue)
	lifecycle, lifecycleOK := lifecycleValue.(string)
	lifecycleLength, lifecycleLengthOK := rawInt64(lifecycleLengthValue)
	outcome, outcomeOK := outcomeValue.(string)
	outcomeLength, outcomeLengthOK := rawInt64(outcomeLengthValue)
	blocked, blockedOK := blockedValue.(string)
	blockedLength, blockedLengthOK := rawInt64(blockedLengthValue)
	recordKey, recordKeyOK := recordKeyValue.(string)
	recordKeyLength, recordKeyLengthOK := rawInt64(recordKeyLengthValue)
	recordSequence, recordSequenceOK := rawInt64(recordSequenceValue)
	if !idOK || !idLengthOK || idLength != 16 || len(attemptID) != 16 ||
		!recordOK || !recordLengthOK || recordLength <= 0 || recordLength > publication.MaxCIDBytes || int64(len(recordCID)) != recordLength ||
		!segmentsTypeOK || segmentsType != cborTypeBlob || !segmentsLengthOK || segmentsLength < 1 ||
		segmentsLength > maxSegmentSummariesBytes || !segmentsOK || int64(len(segmentsRaw)) != segmentsLength ||
		!sequenceOK || sequence < 0 || uint64(sequence) != floor.Sequence ||
		!revisionOK || revision <= 0 || uint64(revision) != floor.Revision ||
		!lifecycleOK || !lifecycleLengthOK || lifecycleLength <= 0 || lifecycleLength > 64 || lifecycle != string(AttemptRetiredSuccess) ||
		!outcomeOK || !outcomeLengthOK || outcomeLength <= 0 || outcomeLength > 64 || outcome != string(OutcomeCurrent) ||
		!blockedOK || !blockedLengthOK || blockedLength != 0 || blocked != "" ||
		!recordKeyOK || !recordKeyLengthOK || recordKeyLength != publication.SequenceKeyLength || recordKey != floor.SnapshotKey ||
		!recordSequenceOK || recordSequence < 0 || uint64(recordSequence) != floor.Sequence ||
		!bytes.Equal(recordCID, floor.RecordCID) {
		return materialOwnership{}, classified(ErrSchema, stage, ReasonCorrupt)
	}
	segments, err := decodeSegmentSummaries(segmentsRaw)
	if err != nil || !sameSegmentSummaries(segments, floor.Segments) {
		return materialOwnership{}, classified(ErrSchema, stage, ReasonCorrupt)
	}
	cache := make(fileSetCatalogCache)
	for _, summary := range segments {
		if err := s.checkSegmentCatalog(ctx, q, summary, stage, cache); err != nil {
			return materialOwnership{}, err
		}
	}

	var id [16]byte
	copy(id[:], attemptID)
	attempt, err := s.loadStoredAttempt(ctx, q, id, stage)
	if err != nil {
		return materialOwnership{}, err
	}
	if attempt.lifecycle != AttemptRetiredSuccess || attempt.outcome != OutcomeCurrent || attempt.blocked != "" ||
		!bytes.Equal(attempt.core.SnapshotCID, floor.RecordCID) || attempt.core.SnapshotKey != floor.SnapshotKey {
		return materialOwnership{}, classified(ErrSchema, stage, ReasonCorrupt)
	}

	record, err := s.loadRecordByCID(ctx, q, floor.RecordCID, floor.SnapshotKey, floor.Sequence, stage)
	if err != nil {
		return materialOwnership{}, err
	}
	snapshot, err := publication.DecodeSnapshot(record.raw)
	if err != nil || snapshot.Vault != floor.Binding.Vault || snapshot.PublicationSeq != floor.Sequence ||
		snapshot.PublicationID != floor.PublicationID ||
		!bytes.Equal(attempt.core.SnapshotRecord, record.raw) {
		return materialOwnership{}, classified(ErrSchema, stage, ReasonCorrupt)
	}
	return materialOwnership{segments: segments, record: bytes.Clone(record.raw)}, nil
}

func (s *Store) incomingAcceptedMaterialOwner(
	ctx context.Context,
	q queryer,
	floor Floor,
	stage Stage,
) (materialOwnership, error) {
	var revisionTypeValue, revisionValue, recordTypeValue, recordLengthValue, recordValue any
	var segmentsTypeValue, segmentsLengthValue, segmentsValue any
	err := q.QueryRowContext(ctx, "SELECT typeof(accepted_revision),CASE WHEN typeof(accepted_revision)='integer' THEN accepted_revision END,typeof(record_cid),length(CAST(record_cid AS BLOB)),substr(CAST(record_cid AS BLOB),1,129),typeof(segments),length(CAST(segments AS BLOB)),substr(CAST(segments AS BLOB),1,2097153) FROM accepted_material_refs WHERE accepted_revision=?", int64(floor.Revision)).
		Scan(
			&revisionTypeValue, &revisionValue, &recordTypeValue, &recordLengthValue, &recordValue,
			&segmentsTypeValue, &segmentsLengthValue, &segmentsValue)
	if errors.Is(err, sql.ErrNoRows) {
		return materialOwnership{}, classified(ErrSchema, stage, ReasonCorrupt)
	}
	if err != nil {
		return materialOwnership{}, storageFailure(ctx, stage, err)
	}
	revisionType, revisionTypeOK := revisionTypeValue.(string)
	revision, revisionOK := rawInt64(revisionValue)
	recordType, recordTypeOK := recordTypeValue.(string)
	recordLength, recordLengthOK := rawInt64(recordLengthValue)
	recordCID, recordOK := rawBytes(recordValue)
	segmentsType, segmentsTypeOK := segmentsTypeValue.(string)
	segmentsLength, segmentsLengthOK := rawInt64(segmentsLengthValue)
	segmentsRaw, segmentsOK := rawBytes(segmentsValue)
	if !revisionTypeOK || revisionType != "integer" || !revisionOK || revision < 1 ||
		uint64(revision) != floor.Revision ||
		!recordTypeOK || recordType != cborTypeBlob || !recordLengthOK || recordLength < 1 ||
		recordLength > publication.MaxCIDBytes || !recordOK ||
		int64(len(recordCID)) != recordLength ||
		!segmentsTypeOK || segmentsType != cborTypeBlob || !segmentsLengthOK || segmentsLength < 1 ||
		segmentsLength > maxSegmentSummariesBytes || !segmentsOK || int64(len(segmentsRaw)) != segmentsLength ||
		!bytes.Equal(recordCID, floor.RecordCID) {
		return materialOwnership{}, classified(ErrSchema, stage, ReasonCorrupt)
	}
	segments, err := decodeSegmentSummaries(segmentsRaw)
	if err != nil || !sameSegmentSummaries(segments, floor.Segments) {
		return materialOwnership{}, classified(ErrSchema, stage, ReasonCorrupt)
	}
	cache := make(fileSetCatalogCache)
	for _, summary := range segments {
		if err := s.checkSegmentCatalog(ctx, q, summary, stage, cache); err != nil {
			return materialOwnership{}, err
		}
	}
	record, err := s.loadRecordByCID(ctx, q, floor.RecordCID, floor.SnapshotKey, floor.Sequence, stage)
	if err != nil {
		return materialOwnership{}, err
	}
	snapshot, err := publication.DecodeSnapshot(record.raw)
	if err != nil || !sameSegmentSummaries(summariesOfRecord(snapshot.Segments), segments) {
		return materialOwnership{}, classified(ErrSchema, stage, ReasonCorrupt)
	}
	return materialOwnership{segments: segments, record: bytes.Clone(record.raw)}, nil
}

func (s *Store) checkSegmentCatalog(
	ctx context.Context,
	q queryer,
	summary SegmentSummary,
	stage Stage,
	cache fileSetCatalogCache,
) error {
	switch summary.Form {
	case PayloadFormPacked:
		object, err := s.readPayloadCatalogRow(ctx, q, summary.BlobCID, stage)
		if err != nil {
			return err
		}
		if object.size != int64(summary.BlobSize) || !bytes.Equal(object.cid, summary.BlobCID) {
			return classified(ErrSchema, stage, ReasonCorrupt)
		}
		wantedName, nameErr := payloadBasenameFromCID(summary.BlobCID)
		if nameErr != nil || !validPayloadBasename(object.name) || object.name != wantedName {
			return classified(ErrSchema, stage, ReasonCorrupt)
		}
		return nil
	case PayloadFormFileSet:
		return s.checkIncomingFileSetCatalog(ctx, q, summary.Entries, stage, cache)
	case PayloadFormSettings:
		return nil
	default:
		return classified(ErrSchema, stage, ReasonCorrupt)
	}
}

func validateAttemptJournalProjection(kinds []string, stored storedAttempt, stage Stage) error {
	if len(kinds) == 0 || kinds[0] != "created" {
		return classified(ErrSchema, stage, ReasonCorrupt)
	}
	projection := attemptJournalProjection{lifecycle: AttemptPrepared, outcome: OutcomeNotSubmitted}
	for _, kind := range kinds[1:] {
		if projection.retired {
			return classified(ErrSchema, stage, ReasonCorrupt)
		}
		switch kind {
		case "upload-started":
			if projection.lifecycle != AttemptPrepared || projection.outcome != OutcomeNotSubmitted ||
				projection.blocked != "" {
				return classified(ErrSchema, stage, ReasonCorrupt)
			}
			projection.lifecycle = AttemptUploadStarted
		case "may-have-submitted":
			if projection.lifecycle != AttemptUploadStarted || projection.outcome != OutcomeNotSubmitted ||
				projection.blocked != "" {
				return classified(ErrSchema, stage, ReasonCorrupt)
			}
			projection.lifecycle = AttemptMayHaveSubmitted
			projection.outcome = OutcomeUnresolved
		case "blocked-floor-replaced":
			if projection.blocked != "" ||
				(projection.lifecycle != AttemptPrepared && projection.lifecycle != AttemptUploadStarted && projection.lifecycle != AttemptMayHaveSubmitted) {
				return classified(ErrSchema, stage, ReasonCorrupt)
			}
			projection.blocked = "blocked-floor-replaced"
		case "outcome-observed-absent-unresolved",
			"outcome-observed-current",
			"outcome-committed-superseded",
			"outcome-lost-fence",
			"outcome-provider-rejected":
			if projection.lifecycle != AttemptMayHaveSubmitted {
				return classified(ErrSchema, stage, ReasonCorrupt)
			}
			outcome, valid := attemptOutcomeForEvent(kind)
			if !valid || !attemptOutcomeTransitionAllowed(projection.outcome, outcome) {
				return classified(ErrSchema, stage, ReasonCorrupt)
			}
			projection.outcome = outcome
		case "retired-success":
			if projection.lifecycle != AttemptMayHaveSubmitted || projection.blocked != "" ||
				(projection.outcome != OutcomeUnresolved && projection.outcome != OutcomeAbsentUnresolved && projection.outcome != OutcomeCurrent) {
				return classified(ErrSchema, stage, ReasonCorrupt)
			}
			projection.lifecycle = AttemptRetiredSuccess
			projection.outcome = OutcomeCurrent
			projection.retired = true
		case "retired-abandoned":
			switch projection.lifecycle {
			case AttemptPrepared, AttemptUploadStarted:
				if projection.outcome != OutcomeNotSubmitted {
					return classified(ErrSchema, stage, ReasonCorrupt)
				}
			case AttemptMayHaveSubmitted:
				if !terminalOutcome(projection.outcome) {
					return classified(ErrSchema, stage, ReasonCorrupt)
				}
			default:
				return classified(ErrSchema, stage, ReasonCorrupt)
			}
			projection.lifecycle = AttemptRetiredAbandoned
			projection.retired = true
		default:
			return classified(ErrSchema, stage, ReasonCorrupt)
		}
	}
	if projection.lifecycle != stored.lifecycle || projection.outcome != stored.outcome ||
		projection.blocked != stored.blocked {
		return classified(ErrSchema, stage, ReasonCorrupt)
	}
	return nil
}

type attemptJournalProjection struct {
	lifecycle AttemptLifecycle
	outcome   AttemptOutcome
	blocked   string
	retired   bool
}

func makeAttemptToken(
	databaseID [32]byte,
	state stateSnapshot,
	mutationRevision uint64,
	activeID, activeDigest []byte,
	positionLimits Limits,
	limits AttemptLimits,
) ([32]byte, error) {
	wire := attemptTokenWire{
		Version:             2,
		DatabaseID:          bytes.Clone(databaseID[:]),
		FloorRevision:       state.revision,
		Generation:          state.generation,
		MutationRevision:    mutationRevision,
		ActiveAttemptID:     bytes.Clone(activeID),
		ActiveAttemptDigest: bytes.Clone(activeDigest),
		PositionLimits:      limitsToWire(positionLimits),
		AttemptLimits:       attemptLimitsWire(limits),
	}
	if state.floor != nil {
		floor := floorToWire(*state.floor)
		wire.Floor = &floor
	}
	body, err := canonicalJSON(wire)
	if err != nil {
		return [32]byte{}, err
	}
	return domainHash("systems.lamb.dottie.local-attempt-state.v1", body), nil
}
