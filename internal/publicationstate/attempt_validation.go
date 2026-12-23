//go:build linux

package publicationstate

import (
	"bytes"
	"context"
	"database/sql"
	"errors"
	"fmt"
	"io"
	"maps"
	"math"
	"os"
	"slices"

	"golang.org/x/sys/unix"

	"github.com/lamb-systems/dottie/internal/publication"
)

type validatedRepositoryView struct {
	input  SuppliedRepositoryView
	blocks []validatedRecord
	byKey  map[string]validatedRecord
	byCID  map[string]validatedRecord
	head   publication.HeadRecord
	digest [32]byte
	empty  bool
}

type validatedPayloadEntry struct {
	path    string
	content []byte
	blob    publication.BlobReference
}

type validatedCandidateSegment struct {
	summary SegmentSummary
	blob    publication.BlobReference
	payload []byte
	entries []validatedPayloadEntry
}

type validatedCandidate struct {
	kind        AttemptKind
	id          [16]byte
	sequence    uint64
	key         string
	snapshot    publication.SnapshotRecord
	head        publication.HeadRecord
	snapshotCID []byte
	headCID     []byte
	segments    []validatedCandidateSegment
	snapshotRaw []byte
	headRaw     []byte
	view        validatedRepositoryView
	predecessor *validatedRecord
}

func validateSuppliedRepositoryView(
	input SuppliedRepositoryView,
	binding Binding,
	limits Limits,
	allowOtherVault bool,
) (validatedRepositoryView, error) {
	if err := validateBinding(input.Origin); err != nil || !sameBinding(input.Origin, binding) {
		return validatedRepositoryView{}, classified(ErrInvalid, StageInput, ReasonBinding)
	}
	if err := validateContext(input.SuppliedContext, binding, limits); err != nil {
		if errors.Is(err, errContextLimit) {
			return validatedRepositoryView{}, classified(ErrLimit, StageInput, ReasonContext)
		}
		return validatedRepositoryView{}, classified(ErrInvalid, StageInput, ReasonContext)
	}
	switch binding.Backend {
	case BackendPublicRepo:
		if input.Scope != ViewScopeWholeRepository {
			return validatedRepositoryView{}, classified(ErrInvalid, StageInput, ReasonRecordSet)
		}
	case BackendSpaces:
		if input.Scope != ViewScopeDedicatedSpace {
			return validatedRepositoryView{}, classified(ErrInvalid, StageInput, ReasonRecordSet)
		}
	default:
		return validatedRepositoryView{}, classified(ErrInvalid, StageInput, ReasonBinding)
	}
	if len(input.Snapshots) == 0 {
		if len(input.Head) != 0 {
			return validatedRepositoryView{}, classified(ErrInvalid, StageInput, ReasonRecordSet)
		}
		digest, err := makeViewDigest(input, nil)
		if err != nil {
			return validatedRepositoryView{}, classified(ErrInvalid, StageInput, ReasonRecordSet)
		}
		return validatedRepositoryView{
			input:  cloneSuppliedView(input),
			byKey:  map[string]validatedRecord{},
			byCID:  map[string]validatedRecord{},
			digest: digest,
			empty:  true,
		}, nil
	}
	if len(input.Head) == 0 || len(input.Snapshots) > int(limits.SuppliedSnapshotCount) ||
		len(input.Head) > publication.MaxRecordBytes {
		return validatedRepositoryView{}, classified(ErrLimit, StageInput, ReasonRecordSet)
	}
	if uint64(len(input.Snapshots)-1) > uint64(limits.MaxLineageLinks) {
		return validatedRepositoryView{}, classified(ErrLimit, StageInput, ReasonRecordSet)
	}
	maxCount := min(limits.SuppliedSnapshotCount, uint32(4095))
	if uint32(len(input.Snapshots)) > maxCount {
		return validatedRepositoryView{}, classified(ErrLimit, StageInput, ReasonRecordSet)
	}
	total := uint64(len(input.Head))
	if total > limits.SuppliedTotalBytes || total > 8<<20 {
		return validatedRepositoryView{}, classified(ErrLimit, StageInput, ReasonRecordSet)
	}
	blocks := make([]validatedRecord, 0, len(input.Snapshots))
	byKey := make(map[string]validatedRecord, len(input.Snapshots))
	byCID := make(map[string]validatedRecord, len(input.Snapshots))
	publicBlocks := make([]SnapshotBlock, 0, len(input.Snapshots))
	var vault [32]byte
	for index, block := range input.Snapshots {
		if len(block.Raw) == 0 || len(block.Raw) > publication.MaxFileSetRecordBytes {
			return validatedRepositoryView{}, classified(ErrLimit, StageInput, ReasonRecordSet)
		}
		total += uint64(len(block.Raw))
		if total > limits.SuppliedTotalBytes || total > 8<<20 {
			return validatedRepositoryView{}, classified(ErrLimit, StageInput, ReasonRecordSet)
		}
		sequence, err := publication.ParseSequenceKey(block.Key)
		if err != nil || sequence != uint64(index) {
			return validatedRepositoryView{}, classified(ErrInvalid, StageInput, ReasonRecordSet)
		}
		record, err := publication.DecodeSnapshot(block.Raw)
		if err != nil {
			return validatedRepositoryView{}, classified(ErrInvalid, StageInput, ReasonRecordSet)
		}
		if index == 0 {
			vault = record.Vault
			if sequence != 0 || len(record.Parent) != 0 {
				return validatedRepositoryView{}, classified(ErrInvalid, StageInput, ReasonRecordSet)
			}
		} else {
			if record.Vault != vault {
				return validatedRepositoryView{}, classified(ErrInvalid, StageInput, ReasonRecordSet)
			}
			if err := publication.VerifySuccessor(blocks[index-1].raw, block.Raw, block.Key); err != nil {
				return validatedRepositoryView{}, classified(ErrInvalid, StageInput, ReasonRecordSet)
			}
		}
		if !allowOtherVault && record.Vault != binding.Vault {
			return validatedRepositoryView{}, classified(ErrInvalid, StageInput, ReasonBinding)
		}
		cid, err := publication.RecordCID(block.Raw)
		if err != nil {
			return validatedRepositoryView{}, classified(ErrInvalid, StageInput, ReasonRecordSet)
		}
		if _, ok := byKey[block.Key]; ok {
			return validatedRepositoryView{}, classified(ErrInvalid, StageInput, ReasonRecordSet)
		}
		if _, ok := byCID[string(cid)]; ok {
			return validatedRepositoryView{}, classified(ErrInvalid, StageInput, ReasonRecordSet)
		}
		ref := RecordReference{Key: block.Key, CID: bytes.Clone(cid), Sequence: sequence}
		validated := validatedRecord{ref: ref, raw: bytes.Clone(block.Raw)}
		blocks = append(blocks, validated)
		byKey[block.Key] = validated
		byCID[string(cid)] = validated
		publicBlocks = append(publicBlocks, SnapshotBlock{Key: block.Key, Raw: bytes.Clone(block.Raw)})
	}
	head, err := publication.DecodeHead(input.Head)
	if err != nil || head.Vault != vault {
		return validatedRepositoryView{}, classified(ErrInvalid, StageInput, ReasonRecordSet)
	}
	last := blocks[len(blocks)-1]
	if head.PublicationSeq != last.ref.Sequence || !bytes.Equal(head.SnapshotCID, last.ref.CID) ||
		publication.VerifyHeadBinding(input.Head, last.raw, last.ref.Key) != nil {
		return validatedRepositoryView{}, classified(ErrInvalid, StageInput, ReasonRecordSet)
	}
	digest, err := makeViewDigest(input, publicBlocks)
	if err != nil {
		return validatedRepositoryView{}, classified(ErrInvalid, StageInput, ReasonRecordSet)
	}
	return validatedRepositoryView{
		input:  cloneSuppliedView(input),
		blocks: blocks,
		byKey:  byKey,
		byCID:  byCID,
		head:   head,
		digest: digest,
	}, nil
}

func validateCandidateInput(input CandidateInput, binding Binding, limits AttemptLimits) (validatedCandidate, error) {
	if len(input.SnapshotRecord) == 0 || len(input.HeadRecord) == 0 ||
		len(input.HeadRecord) > publication.MaxRecordBytes {
		return validatedCandidate{}, classified(ErrLimit, StageInput, ReasonRecordSet)
	}
	snapshot, decodeErr := publication.DecodeSnapshot(input.SnapshotRecord)
	if len(input.SnapshotRecord) > publication.MaxRecordBytes && decodeErr != nil {
		return validatedCandidate{}, classified(ErrLimit, StageInput, ReasonRecordSet)
	}
	if decodeErr != nil || snapshot.Vault != binding.Vault || allZero(snapshot.PublicationID[:]) {
		return validatedCandidate{}, classified(ErrInvalid, StageInput, ReasonRecordSet)
	}
	segments, err := validateCandidateSegments(input, snapshot, limits)
	if err != nil {
		return validatedCandidate{}, err
	}
	key, err := publication.SequenceKey(snapshot.PublicationSeq)
	if err != nil || input.SnapshotKey != key {
		return validatedCandidate{}, classified(ErrInvalid, StageInput, ReasonRecordSet)
	}
	snapshotCID, err := publication.RecordCID(input.SnapshotRecord)
	if err != nil {
		return validatedCandidate{}, classified(ErrInvalid, StageInput, ReasonRecordSet)
	}
	head, err := publication.DecodeHead(input.HeadRecord)
	if err != nil || head.Vault != binding.Vault || head.PublicationSeq != snapshot.PublicationSeq ||
		!bytes.Equal(head.SnapshotCID, snapshotCID) ||
		publication.VerifyHeadBinding(input.HeadRecord, input.SnapshotRecord, input.SnapshotKey) != nil {
		return validatedCandidate{}, classified(ErrInvalid, StageInput, ReasonRecordSet)
	}
	headCID, err := publication.RecordCID(input.HeadRecord)
	if err != nil {
		return validatedCandidate{}, classified(ErrInvalid, StageInput, ReasonRecordSet)
	}
	candidate := validatedCandidate{
		id: snapshot.PublicationID, sequence: snapshot.PublicationSeq, key: key,
		snapshot: snapshot, head: head,
		snapshotCID: bytes.Clone(snapshotCID), headCID: bytes.Clone(headCID),
		segments: segments, snapshotRaw: bytes.Clone(input.SnapshotRecord),
		headRaw: bytes.Clone(input.HeadRecord),
	}
	candidate.kind = AttemptSuccessor
	if snapshot.PublicationSeq == 0 {
		candidate.kind = AttemptGenesis
	}
	return candidate, nil
}

func (s *Store) validateAttemptInput(
	ctx context.Context,
	input CandidateInput,
	viewInput SuppliedRepositoryView,
	review LocalReviewContext,
	state stateSnapshot,
	stage Stage,
) (validatedCandidate, error) {
	if review.SelectionRevision == 0 || review.ApprovalRevision == 0 || allZero(review.SelectionDigest[:]) ||
		allZero(review.ApprovalDigest[:]) {
		return validatedCandidate{}, classified(ErrInvalid, stage, ReasonContext)
	}
	view, err := validateSuppliedRepositoryView(viewInput, s.binding, s.limits, false)
	if err != nil {
		return validatedCandidate{}, err
	}
	candidate, err := validateCandidateInput(input, s.binding, s.attemptLimits)
	if err != nil {
		return validatedCandidate{}, err
	}
	candidate.view = view
	if candidate.sequence >= ordinaryPublicationLimit {
		return validatedCandidate{}, classified(ErrLimit, stage, ReasonCapacity)
	}
	if candidate.kind == AttemptGenesis {
		if state.floor != nil || !view.empty {
			return validatedCandidate{}, classified(ErrContinuity, stage, ReasonFirstUseRequired)
		}
	} else {
		if state.floor == nil || candidate.sequence != state.floor.Sequence+1 ||
			!bytes.Equal(candidate.snapshot.Parent, state.floor.RecordCID) {
			return validatedCandidate{}, classified(ErrContinuity, stage, ReasonMissingLineage)
		}
		predecessor, err := s.loadRecordByCID(
			ctx,
			s.db,
			state.floor.RecordCID,
			state.floor.SnapshotKey,
			state.floor.Sequence,
			stage,
		)
		if err != nil {
			return validatedCandidate{}, err
		}
		if err := publication.VerifySuccessor(predecessor.raw, input.SnapshotRecord, input.SnapshotKey); err != nil {
			return validatedCandidate{}, classified(ErrInvalid, stage, ReasonRecordSet)
		}
		candidate.predecessor = &predecessor
		observed, ok := view.byCID[string(state.floor.RecordCID)]
		if !ok || !bytes.Equal(observed.raw, predecessor.raw) || view.empty ||
			view.head.PublicationSeq != state.floor.Sequence ||
			!bytes.Equal(view.head.SnapshotCID, state.floor.RecordCID) {
			return validatedCandidate{}, classified(ErrContinuity, stage, ReasonMissingLineage)
		}
		if _, exists := view.byKey[candidate.key]; exists {
			return validatedCandidate{}, classified(ErrContinuity, stage, ReasonFork)
		}
	}
	if candidate.kind == AttemptGenesis && candidate.sequence != 0 ||
		candidate.kind == AttemptSuccessor && candidate.sequence == 0 {
		return validatedCandidate{}, classified(ErrInvalid, stage, ReasonRecordSet)
	}
	futureCount := uint64(len(view.blocks)) + 1
	if uint64(len(view.blocks)) > uint64(s.limits.MaxLineageLinks) {
		return validatedCandidate{}, classified(ErrLimit, stage, ReasonCapacity)
	}
	if futureCount > uint64(s.limits.SuppliedSnapshotCount) || futureCount > 4095 {
		return validatedCandidate{}, classified(ErrLimit, stage, ReasonCapacity)
	}
	futureBytes := uint64(len(candidate.snapshotRaw) + len(candidate.headRaw))
	for _, record := range view.blocks {
		futureBytes += uint64(len(record.raw))
	}
	if futureBytes > s.limits.SuppliedTotalBytes || futureBytes > 8<<20 {
		return validatedCandidate{}, classified(ErrLimit, stage, ReasonCapacity)
	}
	return candidate, nil
}

func (s *Store) checkAttemptAdmissionFeasibility(candidate validatedCandidate, stage Stage) error {
	contextBytes, err := canonicalJSON(contextToWire(candidate.view.input.SuppliedContext))
	if err != nil || uint64(len(contextBytes)) > uint64(s.limits.SuppliedContextBytes) {
		return classified(ErrSchema, stage, ReasonCorrupt)
	}
	contextExpansion := uint64(s.limits.SuppliedContextBytes) - uint64(len(contextBytes))
	submission, err := encodeAttemptEvidence(
		attemptEvidenceWire{
			Version:           1,
			Role:              "submission",
			Scope:             string(candidate.view.input.Scope),
			ViewDigest:        bytes.Clone(candidate.view.digest[:]),
			Origin:            bindingToWire(candidate.view.input.Origin),
			Context:           contextToWire(candidate.view.input.SuppliedContext),
			Head:              bytes.Clone(candidate.view.input.Head),
			AttemptedKey:      candidate.key,
			AttemptedRecord:   bytes.Clone(candidate.snapshotRaw),
			PredecessorRecord: candidatePredecessorRaw(candidate),
			Outcome:           string(OutcomeUnresolved),
		},
	)
	if err != nil {
		return classified(ErrSchema, stage, ReasonCorrupt)
	}
	maxSubmissionBytes, ok := checkedAttemptAdd(uint64(len(submission)), contextExpansion)
	if !ok || maxSubmissionBytes > s.attemptLimits.EventBytes || maxSubmissionBytes > uint64(^uint(0)>>1) {
		return classified(ErrLimit, stage, ReasonCapacity)
	}
	var stateDigest [32]byte
	previousDigest := make([]byte, 32)
	eventBody, eventDigest, err := makeAttemptEvent(
		candidate.id,
		s.attemptLimits.LifecycleEvents,
		maximumAttemptEventKind(),
		previousDigest,
		make([]byte, int(maxSubmissionBytes)),
		stateDigest,
	)
	if err != nil {
		return classified(ErrSchema, stage, ReasonCorrupt)
	}
	eventBytes, ok := checkedAttemptAdd(uint64(len(eventBody)), uint64(len(eventDigest)))
	if !ok || eventBytes > s.attemptLimits.EventBytes {
		return classified(ErrLimit, stage, ReasonCapacity)
	}
	currentViewInput := cloneSuppliedView(candidate.view.input)
	currentViewInput.Snapshots = append(
		currentViewInput.Snapshots,
		SnapshotBlock{Key: candidate.key, Raw: bytes.Clone(candidate.snapshotRaw)},
	)
	currentViewInput.Head = bytes.Clone(candidate.headRaw)
	currentView, err := validateSuppliedRepositoryView(currentViewInput, s.binding, s.limits, false)
	if err != nil {
		return classified(ErrSchema, stage, ReasonCorrupt)
	}
	proof, err := encodeAttemptEvidence(
		attemptEvidenceWire{
			Version:           1,
			Role:              "retirement",
			Scope:             string(currentView.input.Scope),
			ViewDigest:        bytes.Clone(currentView.digest[:]),
			Origin:            bindingToWire(currentView.input.Origin),
			Context:           contextToWire(currentView.input.SuppliedContext),
			Head:              bytes.Clone(currentView.input.Head),
			AttemptedKey:      candidate.key,
			AttemptedRecord:   bytes.Clone(candidate.snapshotRaw),
			PredecessorRecord: candidatePredecessorRaw(candidate),
			Suffix:            []SnapshotBlock{{Key: candidate.key, Raw: bytes.Clone(candidate.snapshotRaw)}},
			Outcome:           string(OutcomeCurrent),
		},
	)
	if err != nil {
		return classified(ErrSchema, stage, ReasonCorrupt)
	}
	maxProofBytes, ok := checkedAttemptAdd(uint64(len(proof)), contextExpansion)
	if !ok || maxProofBytes > s.attemptLimits.EvidenceSlotBytes {
		return classified(ErrLimit, stage, ReasonCapacity)
	}
	if err := s.checkFirstConflictSlotFeasibility(candidate, contextExpansion, stage); err != nil {
		return err
	}
	return nil
}

func (s *Store) checkFirstConflictSlotFeasibility(
	candidate validatedCandidate,
	contextExpansion uint64,
	stage Stage,
) error {
	occupant := candidate.snapshot
	occupant.Segments = append([]publication.SnapshotSegment(nil), occupant.Segments...)
	for index, segment := range occupant.Segments {
		switch segment.Form {
		case publication.SegmentFormEntries:
			entries := append([]publication.SnapshotEntry(nil), segment.Entries...)
			for entry := range entries {
				entries[entry].Size = publication.MaxBlobBytes
				entries[entry].Blob.Size = publication.MaxBlobBytes
			}
			occupant.Segments[index].Entries = entries
		case publication.SegmentFormPacked:
			occupant.Segments[index].Blob.Size = publication.MaxBlobBytes
		case publication.SegmentFormSettings:
		}
	}
	occupant.PublicationID[15] ^= 1
	if allZero(occupant.PublicationID[:]) {
		occupant.PublicationID[0] = 1
	}
	occupantRaw, err := publication.EncodeSnapshot(occupant)
	if err != nil {
		return classified(ErrSchema, stage, ReasonCorrupt)
	}
	occupantCID, err := publication.RecordCID(occupantRaw)
	if err != nil {
		return classified(ErrSchema, stage, ReasonCorrupt)
	}
	head, err := publication.EncodeHead(
		publication.HeadRecord{
			SchemaVersion:  publication.SchemaVersion,
			Vault:          occupant.Vault,
			PublicationSeq: occupant.PublicationSeq,
			SnapshotCID:    occupantCID,
		},
	)
	if err != nil {
		return classified(ErrSchema, stage, ReasonCorrupt)
	}
	proof := attemptEvidenceWire{
		Version:           1,
		Role:              "outcome",
		Scope:             string(candidate.view.input.Scope),
		ViewDigest:        make([]byte, 32),
		Origin:            bindingToWire(candidate.view.input.Origin),
		Context:           contextToWire(candidate.view.input.SuppliedContext),
		Head:              head,
		AttemptedKey:      candidate.key,
		AttemptedRecord:   occupantRaw,
		PredecessorRecord: candidatePredecessorRaw(candidate),
		Suffix:            []SnapshotBlock{{Key: candidate.key, Raw: occupantRaw}},
		Outcome:           string(OutcomeLostFence),
	}
	wire := firstConflictWire{
		Version:          1,
		AttemptID:        bytes.Clone(candidate.id[:]),
		CoreDigest:       make([]byte, 32),
		EventOrdinal:     s.attemptLimits.LifecycleEvents,
		MutationRevision: ^uint64(0) >> 1,
		EventStateDigest: make([]byte, 32),
		Blocked:          "blocked-floor-replaced",
		Proof:            proof,
	}
	encoded, err := canonicalJSON(wire)
	if err != nil {
		return classified(ErrSchema, stage, ReasonCorrupt)
	}
	maximum, ok := checkedAttemptAdd(uint64(len(encoded)), contextExpansion)
	if !ok || maximum > s.attemptLimits.EvidenceSlotBytes {
		return classified(ErrLimit, stage, ReasonCapacity)
	}
	return nil
}

func candidatePredecessorRaw(candidate validatedCandidate) []byte {
	if candidate.predecessor == nil {
		return nil
	}
	return bytes.Clone(candidate.predecessor.raw)
}

func (s *Store) checkFinalizationFeasibility(
	ctx context.Context,
	candidate validatedCandidate,
	state stateSnapshot,
	stage Stage,
) error {
	finalContext := cloneContext(candidate.view.input.SuppliedContext)
	encodedContext, err := canonicalJSON(contextToWire(finalContext))
	if err != nil || uint64(len(encodedContext)) > uint64(s.limits.SuppliedContextBytes) {
		return classified(ErrSchema, stage, ReasonCorrupt)
	}
	contextExpansion := uint64(s.limits.SuppliedContextBytes) - uint64(len(encodedContext))
	next := Floor{
		DatabaseID:        s.databaseID,
		Revision:          state.revision + 1,
		Generation:        state.generation,
		Provenance:        ProvenanceFirst,
		Binding:           s.binding,
		SuppliedContext:   finalContext,
		Head:              bytes.Clone(candidate.headRaw),
		SnapshotKey:       candidate.key,
		Sequence:          candidate.sequence,
		PublicationID:     candidate.id,
		RecordCID:         bytes.Clone(candidate.snapshotCID),
		Segments:          summariesOfRecord(candidate.snapshot.Segments),
		ObservationDigest: [32]byte{1},
	}
	if state.floor == nil {
		next.Generation = 1
	} else {
		next.Provenance = state.floor.Provenance
		next.AnchorCID = bytes.Clone(state.floor.AnchorCID)
	}
	refs := []RecordReference{
		{Key: candidate.key, CID: bytes.Clone(candidate.snapshotCID), Sequence: candidate.sequence},
	}
	records := []validatedRecord{{ref: refs[0], raw: candidateSnapshotRaw(candidate)}}
	var oldEncoded []byte
	if state.floor != nil {
		old := cloneFloor(*state.floor)
		oldEncoded, err = encodeFloor(old)
		if err != nil {
			return classified(ErrSchema, stage, ReasonCorrupt)
		}
		next.Provenance = old.Provenance
		refs = append(
			refs,
			RecordReference{Key: old.SnapshotKey, CID: bytes.Clone(old.RecordCID), Sequence: old.Sequence},
		)
		if candidate.predecessor == nil {
			return classified(ErrSchema, stage, ReasonCorrupt)
		}
		records = append(records, cloneValidatedRecord(*candidate.predecessor))
		next.AnchorCID = bytes.Clone(old.AnchorCID)
	} else {
		next.AnchorCID = bytes.Clone(candidate.snapshotCID)
	}
	next.ObservationDigest = [32]byte{1}
	var setDigest [32]byte
	setDigest[0] = 1
	mode := ModeAdvance
	stop := "joined"
	body, err := makeEventBody(mode, "", state.floor, next, refs, stop, next.ObservationDigest, setDigest)
	if state.floor == nil {
		mode = ModeFirstUse
		stop = "first_use"
		body, err = makeEventBody(mode, "", nil, next, refs[:1], stop, next.ObservationDigest, setDigest)
	}
	if err != nil {
		return classified(ErrInvalid, stage, ReasonRecordSet)
	}
	eventDigest := domainHash("systems.lamb.dottie.local-publication-event.v1", body)
	next.AcceptedEventDigest = eventDigest
	newEncoded, err := encodeFloor(next)
	if err != nil {
		return classified(ErrInvalid, stage, ReasonRecordSet)
	}
	eventLogical := eventLogicalBytes(body, eventDigest[:], oldEncoded, newEncoded, string(mode), "", stop)
	eventBytes := uint64(len(body) + 32 + 8)
	seen := map[string]bool{}
	for _, record := range records {
		if !seen[string(record.ref.CID)] {
			seen[string(record.ref.CID)] = true
			eventBytes += recordLogicalBytes(record)
		}
	}
	if state.floor != nil {
		if _, ok := seen[string(state.floor.RecordCID)]; !ok {
			anchor, loadErr := s.loadRecordByCID(
				ctx,
				s.db,
				state.floor.RecordCID,
				state.floor.SnapshotKey,
				state.floor.Sequence,
				stage,
			)
			if loadErr != nil {
				return loadErr
			}
			eventBytes += recordLogicalBytes(anchor)
		}
	}
	if ^uint64(0)-eventBytes < contextExpansion || ^uint64(0)-eventLogical < 2*contextExpansion {
		return classified(ErrLimit, stage, ReasonCapacity)
	}
	reservedHistoryBytes := eventBytes + contextExpansion
	reservedPrivateBytes := uint64(len(oldEncoded)) + uint64(len(newEncoded)) + uint64(len(body)) + 2*contextExpansion
	reservedEventLogicalBytes := eventLogical + 2*contextExpansion
	if reservedHistoryBytes > s.limits.HistoryEvidenceBytes || reservedPrivateBytes > 65536 {
		return classified(ErrLimit, stage, ReasonCapacity)
	}
	return s.checkAttemptCompletionCapacity(ctx, s.db, records, reservedEventLogicalBytes, stage)
}

func candidateSnapshotRaw(candidate validatedCandidate) []byte {
	return bytes.Clone(candidate.snapshotRaw)
}

func validateCandidateSegments(
	input CandidateInput,
	snapshot publication.SnapshotRecord,
	limits AttemptLimits,
) ([]validatedCandidateSegment, error) {
	if len(input.Segments) != len(snapshot.Segments) || len(input.Payloads) != len(snapshot.Segments) {
		return nil, classified(ErrInvalid, StageInput, ReasonRecordSet)
	}
	segments := make([]validatedCandidateSegment, 0, len(snapshot.Segments))
	entryIndex := 0
	for index, segment := range snapshot.Segments {
		candidate := input.Segments[index]
		if candidate.TargetID != segment.Target.ID {
			return nil, classified(ErrInvalid, StageInput, ReasonRecordSet)
		}
		supplied, summaryErr := candidateSummary(candidate)
		expected := summaryOfSegment(segment)
		if summaryErr != nil || !sameSegmentSummaries([]SegmentSummary{supplied}, []SegmentSummary{expected}) {
			return nil, classified(ErrInvalid, StageInput, ReasonRecordSet)
		}
		item := validatedCandidateSegment{summary: expected, blob: segment.Blob}
		switch segment.Form {
		case publication.SegmentFormPacked:
			if len(input.Payloads[index]) == 0 {
				return nil, classified(ErrInvalid, StageInput, ReasonRecordSet)
			}
			if _, err := publication.DecodeSegmentPayload(input.Payloads[index], segment); err != nil {
				return nil, classified(ErrInvalid, StageInput, ReasonRecordSet)
			}
			item.payload = bytes.Clone(input.Payloads[index])
		case publication.SegmentFormEntries:
			count := len(segment.Entries)
			if len(input.Payloads[index]) != 0 || count == 0 || entryIndex+count > len(input.Entries) {
				return nil, classified(ErrInvalid, StageInput, ReasonRecordSet)
			}
			fileSet := &FileSetPayload{Entries: make([]PayloadEntryReference, 0, count)}
			entries := make([]validatedPayloadEntry, 0, count)
			for _, record := range segment.Entries {
				supplied := input.Entries[entryIndex]
				entryIndex++
				contentCID, err := publication.RawPayloadCID(supplied.Content)
				if err != nil || supplied.Path != record.Path || supplied.Mode != record.Mode ||
					supplied.Size != record.Size ||
					uint64(len(supplied.Content)) != record.Size ||
					!bytes.Equal(contentCID, record.Blob.CID) {
					return nil, classified(ErrInvalid, StageInput, ReasonRecordSet)
				}
				fileSet.Entries = append(fileSet.Entries, PayloadEntryReference{
					Path: record.Path, CID: bytes.Clone(record.Blob.CID), Size: record.Size,
				})
				entries = append(entries, validatedPayloadEntry{
					path:    record.Path,
					content: bytes.Clone(supplied.Content),
					blob: publication.BlobReference{
						CID:      bytes.Clone(record.Blob.CID),
						Size:     record.Size,
						MIMEType: record.Blob.MIMEType,
					},
				})
			}
			if err := validateFileSetPayloadCustody(fileSet, limits); err != nil {
				return nil, err
			}
			item.entries = entries
		case publication.SegmentFormSettings:
			if len(input.Payloads[index]) != 0 {
				return nil, classified(ErrInvalid, StageInput, ReasonRecordSet)
			}
		default:
			return nil, classified(ErrSchema, StageInput, ReasonCorrupt)
		}
		segments = append(segments, item)
	}
	if entryIndex != len(input.Entries) {
		return nil, classified(ErrInvalid, StageInput, ReasonRecordSet)
	}
	return segments, nil
}

func (s *Store) PrepareDispatch(
	ctx context.Context,
	id [16]byte,
	kind DispatchKind,
	view SuppliedRepositoryView,
	review LocalReviewContext,
) (DispatchProposal, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if err := s.checkContext(ctx, StageDispatch); err != nil {
		return DispatchProposal{}, err
	}
	if err := s.requireReadback(StageDispatch); err != nil {
		return DispatchProposal{}, err
	}
	state, err := s.readState(ctx, s.db, StageDispatch)
	if err != nil {
		return DispatchProposal{}, err
	}
	stored, err := s.loadStoredAttempt(ctx, s.db, id, StageDispatch)
	if err != nil {
		return DispatchProposal{}, err
	}
	if err := s.validateDispatchReview(ctx, s.db, stored, kind, view, review, state, StageDispatch); err != nil {
		return DispatchProposal{}, err
	}
	token, err := s.currentToken(ctx, s.db, state, StageDispatch)
	if err != nil {
		return DispatchProposal{}, err
	}
	validatedView, err := validateSuppliedRepositoryView(
		view,
		s.binding,
		s.limits,
		stored.core.Kind == string(AttemptGenesis),
	)
	if err != nil {
		return DispatchProposal{}, err
	}
	if _, err := s.readCandidateUnlocked(ctx, stored, StageDispatch); err != nil {
		return DispatchProposal{}, err
	}
	confirmation, err := makeDispatchConfirmation(s.databaseID, token, id, kind, validatedView.digest, review)
	if err != nil {
		return DispatchProposal{}, classified(ErrInvalid, StageDispatch, ReasonRecordSet)
	}
	return DispatchProposal{AttemptID: id, Kind: kind, StateToken: token, Confirmation: confirmation}, nil
}

func (s *Store) BeginUpload(
	ctx context.Context,
	id [16]byte,
	expectedToken [32]byte,
	view SuppliedRepositoryView,
	review LocalReviewContext,
	confirmation [32]byte,
) (UploadMaterial, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if err := s.checkContext(ctx, StageDispatch); err != nil {
		return UploadMaterial{}, err
	}
	if err := s.requireReadback(StageDispatch); err != nil {
		return UploadMaterial{}, err
	}
	state, err := s.readState(ctx, s.db, StageDispatch)
	if err != nil {
		return UploadMaterial{}, err
	}
	stored, err := s.loadStoredAttempt(ctx, s.db, id, StageDispatch)
	if err != nil {
		return UploadMaterial{}, err
	}
	if err := s.validateDispatchReview(
		ctx,
		s.db,
		stored,
		DispatchUpload,
		view,
		review,
		state,
		StageDispatch,
	); err != nil {
		return UploadMaterial{}, err
	}
	viewState, err := validateSuppliedRepositoryView(
		view,
		s.binding,
		s.limits,
		stored.core.Kind == string(AttemptGenesis),
	)
	if err != nil {
		return UploadMaterial{}, err
	}
	token, err := s.currentToken(ctx, s.db, state, StageDispatch)
	if err != nil || !bytes.Equal(token[:], expectedToken[:]) {
		return UploadMaterial{}, classified(ErrConsent, StageDispatch, ReasonStale)
	}
	wantConfirmation, err := makeDispatchConfirmation(s.databaseID, token, id, DispatchUpload, viewState.digest, review)
	if err != nil || !bytes.Equal(wantConfirmation[:], confirmation[:]) {
		return UploadMaterial{}, classified(ErrConsent, StageDispatch, ReasonConfirmation)
	}
	candidate, err := s.readCandidateUnlocked(ctx, stored, StageDispatch)
	if err != nil {
		return UploadMaterial{}, err
	}
	if err := s.preflightSidecars(); err != nil {
		return UploadMaterial{}, storageFailure(ctx, StageDispatch, err)
	}
	var nextMutation uint64
	err = s.withTx(ctx, StageDispatch, func(tx *sql.Tx) error {
		fresh, err := s.loadStoredAttempt(ctx, tx, id, StageDispatch)
		if err != nil {
			return err
		}
		state, err := s.readState(ctx, tx, StageDispatch)
		if err != nil {
			return err
		}
		freshToken, err := s.currentToken(ctx, tx, state, StageDispatch)
		if err != nil || !bytes.Equal(freshToken[:], expectedToken[:]) {
			return classified(ErrConsent, StageDispatch, ReasonStale)
		}
		lifecycle := AttemptUploadStarted
		event := ""
		if fresh.lifecycle == AttemptPrepared {
			event = "upload-started"
		} else if fresh.lifecycle != AttemptUploadStarted {
			return classified(ErrConsent, StageDispatch, ReasonTransition)
		}
		nextMutation, err = s.updateAttemptTx(
			ctx,
			tx,
			fresh,
			lifecycle,
			OutcomeNotSubmitted,
			fresh.blocked,
			"",
			nil,
			nil,
			event,
			nil,
			nil,
			StageDispatch,
		)
		return err
	})
	if err != nil {
		return UploadMaterial{}, err
	}
	s.attemptMutationRevision = nextMutation
	record, err := publication.DecodeSnapshot(stored.core.SnapshotRecord)
	if err != nil || !sameSegmentSummaries(summariesOfRecord(record.Segments), candidate.Segments) {
		return UploadMaterial{}, classified(ErrSchema, StageDispatch, ReasonCorrupt)
	}
	material := UploadMaterial{AttemptID: id, Segments: candidate.Segments, Payloads: candidate.Payloads}
	entryIndex := 0
	for _, segment := range record.Segments {
		if segment.Form != publication.SegmentFormEntries {
			continue
		}
		for _, entry := range segment.Entries {
			if entryIndex >= len(candidate.Entries) {
				return UploadMaterial{}, classified(ErrSchema, StageDispatch, ReasonCorrupt)
			}
			material.Entries = append(material.Entries, UploadEntry{
				Path: entry.Path,
				Blob: publication.BlobReference{
					CID:      bytes.Clone(entry.Blob.CID),
					Size:     entry.Size,
					MIMEType: entry.Blob.MIMEType,
				},
				Payload: bytes.Clone(candidate.Entries[entryIndex].Content),
			})
			entryIndex++
		}
	}
	return material, nil
}

func (s *Store) BeginSubmission(
	ctx context.Context,
	id [16]byte,
	expectedToken [32]byte,
	view SuppliedRepositoryView,
	review LocalReviewContext,
	confirmation [32]byte,
) (SubmissionMaterial, error) {
	return s.beginSubmission(ctx, id, expectedToken, view, review, confirmation, nil)
}

func (s *Store) BeginFileSetSubmission(
	ctx context.Context,
	id [16]byte,
	expectedToken [32]byte,
	view SuppliedRepositoryView,
	review LocalReviewContext,
	confirmation [32]byte,
	uploaded []PayloadEntryReference,
) (SubmissionMaterial, error) {
	return s.beginSubmission(ctx, id, expectedToken, view, review, confirmation, uploaded)
}

func (s *Store) beginSubmission(
	ctx context.Context,
	id [16]byte,
	expectedToken [32]byte,
	view SuppliedRepositoryView,
	review LocalReviewContext,
	confirmation [32]byte,
	uploaded []PayloadEntryReference,
) (SubmissionMaterial, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if err := s.checkContext(ctx, StageDispatch); err != nil {
		return SubmissionMaterial{}, err
	}
	if err := s.requireReadback(StageDispatch); err != nil {
		return SubmissionMaterial{}, err
	}
	state, err := s.readState(ctx, s.db, StageDispatch)
	if err != nil {
		return SubmissionMaterial{}, err
	}
	stored, err := s.loadStoredAttempt(ctx, s.db, id, StageDispatch)
	if err != nil {
		return SubmissionMaterial{}, err
	}
	fileSet := attemptCoreForm(stored.core) == PayloadFormFileSet
	if fileSet != (uploaded != nil) {
		return SubmissionMaterial{}, fileSetPayloadUnsupported(StageDispatch)
	}
	if err := s.validateDispatchReview(
		ctx,
		s.db,
		stored,
		DispatchSubmission,
		view,
		review,
		state,
		StageDispatch,
	); err != nil {
		return SubmissionMaterial{}, err
	}
	validatedView, err := validateSuppliedRepositoryView(
		view,
		s.binding,
		s.limits,
		stored.core.Kind == string(AttemptGenesis),
	)
	if err != nil {
		return SubmissionMaterial{}, err
	}
	token, err := s.currentToken(ctx, s.db, state, StageDispatch)
	if err != nil || !bytes.Equal(token[:], expectedToken[:]) {
		return SubmissionMaterial{}, classified(ErrConsent, StageDispatch, ReasonStale)
	}
	wantConfirmation, err := makeDispatchConfirmation(
		s.databaseID,
		token,
		id,
		DispatchSubmission,
		validatedView.digest,
		review,
	)
	if err != nil || !bytes.Equal(wantConfirmation[:], confirmation[:]) {
		return SubmissionMaterial{}, classified(ErrConsent, StageDispatch, ReasonConfirmation)
	}
	if stored.lifecycle != AttemptUploadStarted || stored.blocked != "" {
		return SubmissionMaterial{}, classified(ErrConsent, StageDispatch, ReasonTransition)
	}
	candidate, err := s.readCandidateUnlocked(ctx, stored, StageDispatch)
	if err != nil {
		return SubmissionMaterial{}, err
	}
	record, err := publication.DecodeSnapshot(stored.core.SnapshotRecord)
	if err != nil || !uploadedEntriesMatch(uploaded, record.Segments) {
		return SubmissionMaterial{}, classified(ErrConsent, StageDispatch, ReasonUploadIncomplete)
	}
	if err := s.preflightSidecars(); err != nil {
		return SubmissionMaterial{}, storageFailure(ctx, StageDispatch, err)
	}
	boundaryEvidence, err := encodeAttemptEvidence(
		attemptEvidenceWire{
			Version:           1,
			Role:              "submission",
			Scope:             string(view.Scope),
			ViewDigest:        bytes.Clone(validatedView.digest[:]),
			Origin:            bindingToWire(view.Origin),
			Context:           contextToWire(view.SuppliedContext),
			Head:              bytes.Clone(view.Head),
			AttemptedKey:      stored.core.SnapshotKey,
			AttemptedRecord:   bytes.Clone(stored.core.SnapshotRecord),
			PredecessorRecord: bytes.Clone(stored.core.PredecessorRecord),
			Outcome:           string(OutcomeUnresolved),
		},
	)
	if err != nil || uint64(len(boundaryEvidence)) > s.attemptLimits.EventBytes {
		return SubmissionMaterial{}, classified(ErrLimit, StageDispatch, ReasonCapacity)
	}
	var nextMutation uint64
	err = s.withTx(ctx, StageDispatch, func(tx *sql.Tx) error {
		fresh, err := s.loadStoredAttempt(ctx, tx, id, StageDispatch)
		if err != nil {
			return err
		}
		state, err := s.readState(ctx, tx, StageDispatch)
		if err != nil {
			return err
		}
		freshToken, err := s.currentToken(ctx, tx, state, StageDispatch)
		if err != nil || !bytes.Equal(freshToken[:], expectedToken[:]) {
			return classified(ErrConsent, StageDispatch, ReasonStale)
		}
		if fresh.lifecycle != AttemptUploadStarted || fresh.blocked != "" {
			return classified(ErrConsent, StageDispatch, ReasonTransition)
		}
		nextMutation, err = s.updateAttemptTx(
			ctx,
			tx,
			fresh,
			AttemptMayHaveSubmitted,
			OutcomeUnresolved,
			"",
			"",
			nil,
			nil,
			"may-have-submitted",
			boundaryEvidence,
			nil,
			StageDispatch,
		)
		return err
	})
	if err != nil {
		return SubmissionMaterial{}, err
	}
	s.attemptMutationRevision = nextMutation
	material := SubmissionMaterial{
		AttemptID:             id,
		SnapshotCollection:    publication.SnapshotNSID,
		SnapshotKey:           stored.core.SnapshotKey,
		SnapshotRecord:        bytes.Clone(candidate.SnapshotRecord),
		ExpectedSnapshotCID:   bytes.Clone(stored.core.SnapshotCID),
		SnapshotCreateOnly:    true,
		HeadCollection:        publication.HeadNSID,
		HeadKey:               publication.HeadRKeySelf,
		HeadRecord:            bytes.Clone(candidate.HeadRecord),
		HeadCreate:            stored.core.Kind == string(AttemptGenesis),
		ExpectedContext:       cloneContext(view.SuppliedContext),
		RequiresAtomicBatch:   true,
		RequiresCreateExclude: true,
		RequiresPolicyCheck:   s.binding.Backend == BackendSpaces,
		PayloadForm:           PayloadForm(record.PayloadForm()),
	}
	for _, segment := range record.Segments {
		if segment.Form != publication.SegmentFormEntries {
			continue
		}
		for _, entry := range segment.Entries {
			material.Entries = append(material.Entries, PayloadEntryReference{
				Path: entry.Path, CID: bytes.Clone(entry.Blob.CID), Size: entry.Size,
			})
		}
	}
	if len(stored.core.PredecessorCID) > 0 {
		material.ExpectedPredecessor = &RecordReference{
			Key:      stored.core.PredecessorKey,
			CID:      bytes.Clone(stored.core.PredecessorCID),
			Sequence: stored.core.CapturedFloor.Sequence,
		}
	}
	return material, nil
}

func (s *Store) validateDispatchReview(
	_ context.Context,
	_ queryer,
	stored storedAttempt,
	kind DispatchKind,
	input SuppliedRepositoryView,
	review LocalReviewContext,
	state stateSnapshot,
	stage Stage,
) error {
	if kind != DispatchUpload && kind != DispatchSubmission {
		return classified(ErrInvalid, stage, ReasonMode)
	}
	if stored.blocked != "" {
		return classified(ErrContinuity, stage, ReasonFloorReplaced)
	}
	if stored.lifecycle == AttemptMayHaveSubmitted || stored.lifecycle == AttemptRetiredSuccess ||
		stored.lifecycle == AttemptRetiredAbandoned {
		return classified(ErrConsent, stage, ReasonTransition)
	}
	if kind == DispatchSubmission && stored.lifecycle != AttemptUploadStarted {
		return classified(ErrConsent, stage, ReasonTransition)
	}
	if kind == DispatchUpload && stored.lifecycle != AttemptPrepared && stored.lifecycle != AttemptUploadStarted {
		return classified(ErrConsent, stage, ReasonTransition)
	}
	if !reviewMatches(stored.core.Review, review) {
		return classified(ErrConsent, stage, ReasonStale)
	}
	if state.revision != stored.core.CapturedRevision || state.generation != stored.core.CapturedGeneration ||
		!sameCapturedFloor(stored.core.CapturedFloor, state.floor) {
		return classified(ErrContinuity, stage, ReasonStale)
	}
	view, err := validateSuppliedRepositoryView(input, s.binding, s.limits, false)
	if err != nil {
		return err
	}
	initialContext, err := contextFromWire(stored.core.InitialContext)
	if err != nil {
		return classified(ErrSchema, stage, ReasonCorrupt)
	}
	if !samePolicy(initialContext.Policy, input.SuppliedContext.Policy) {
		return classified(ErrContinuity, stage, ReasonContext)
	}
	if stored.core.Kind == string(AttemptGenesis) {
		if !view.empty {
			return classified(ErrContinuity, stage, ReasonFork)
		}
	} else {
		floor, err := floorFromWire(*stored.core.CapturedFloor)
		if err != nil {
			return classified(ErrSchema, stage, ReasonCorrupt)
		}
		predecessor, ok := view.byCID[string(floor.RecordCID)]
		if !ok || !bytes.Equal(predecessor.raw, stored.core.PredecessorRecord) ||
			view.head.PublicationSeq != floor.Sequence ||
			!bytes.Equal(view.head.SnapshotCID, floor.RecordCID) {
			return classified(ErrContinuity, stage, ReasonMissingLineage)
		}
		if _, exists := view.byKey[stored.core.SnapshotKey]; exists {
			return classified(ErrContinuity, stage, ReasonFork)
		}
	}
	return nil
}

func (s *Store) readCandidateUnlocked(
	ctx context.Context,
	stored storedAttempt,
	stage Stage,
) (CandidateMaterial, error) {
	segments, err := segmentSummariesFromWire(stored.core.Segments)
	if err != nil {
		return CandidateMaterial{}, classified(ErrSchema, stage, ReasonCorrupt)
	}
	record, err := publication.DecodeSnapshot(stored.core.SnapshotRecord)
	if err != nil {
		return CandidateMaterial{}, classified(ErrSchema, stage, ReasonCorrupt)
	}
	if !sameSegmentSummaries(summariesOfRecord(record.Segments), segments) {
		return CandidateMaterial{}, classified(ErrSchema, stage, ReasonCorrupt)
	}
	packed := 0
	for _, summary := range segments {
		if summary.Form == PayloadFormPacked {
			packed++
		}
	}
	if packed > 0 {
		var references, retained int
		if err := s.db.QueryRowContext(
			ctx,
			"SELECT (SELECT COUNT(*) FROM attempt_payload_refs WHERE attempt_id=?),(SELECT COUNT(*) FROM retained_publications WHERE attempt_id=?)",
			stored.core.AttemptID,
			stored.core.AttemptID,
		).Scan(&references, &retained); err != nil {
			return CandidateMaterial{}, classified(ErrSchema, stage, ReasonCorrupt)
		}
		if references == 0 && retained != 1 {
			return CandidateMaterial{}, classified(ErrStorage, stage, ReasonCandidateMissing)
		}
	}
	if err := s.openPayloadDirectoryForRead(); err != nil {
		return CandidateMaterial{}, classifyCandidateDirectory(err, stage)
	}
	recordSegments := make(map[string]publication.SnapshotSegment, len(record.Segments))
	for _, segment := range record.Segments {
		recordSegments[segment.Target.ID] = segment
	}
	payloads := make([][]byte, len(segments))
	entries := make([]publication.PayloadEntry, 0)
	for index, summary := range segments {
		switch summary.Form {
		case PayloadFormPacked:
			name, nameErr := payloadBasenameFromCID(summary.BlobCID)
			if nameErr != nil || !validPayloadBasename(name) {
				return CandidateMaterial{}, classified(ErrSchema, stage, ReasonCorrupt)
			}
			blob := publication.BlobReference{
				CID: bytes.Clone(summary.BlobCID), Size: summary.BlobSize,
				MIMEType: publication.SnapshotBlobMIMEType,
			}
			payload, readErr := s.inspectPayloadFile(name, nil, blob)
			if readErr != nil {
				return CandidateMaterial{}, classifyCandidateRead(readErr, stage)
			}
			payloads[index] = payload
		case PayloadFormFileSet:
			segment := recordSegments[summary.TargetID]
			if len(segment.Entries) != len(summary.Entries) {
				return CandidateMaterial{}, classified(ErrSchema, stage, ReasonCorrupt)
			}
			for entryIndex, reference := range summary.Entries {
				name, nameErr := payloadBasenameFromCID(reference.CID)
				if nameErr != nil || !validPayloadBasename(name) {
					return CandidateMaterial{}, classified(ErrSchema, stage, ReasonCorrupt)
				}
				blob := publication.BlobReference{
					CID: bytes.Clone(reference.CID), Size: reference.Size,
					MIMEType: publication.SnapshotBlobMIMEType,
				}
				content, readErr := s.inspectCustodyObject(name, nil, blob, PayloadFormFileSet)
				if readErr != nil {
					return CandidateMaterial{}, classifyCandidateRead(readErr, stage)
				}
				entries = append(entries, publication.PayloadEntry{
					Path: reference.Path, Mode: segment.Entries[entryIndex].Mode,
					Size: reference.Size, Content: content,
				})
			}
		case PayloadFormSettings:
		default:
			return CandidateMaterial{}, classified(ErrSchema, stage, ReasonCorrupt)
		}
	}
	var id [16]byte
	copy(id[:], stored.core.AttemptID)
	return CandidateMaterial{
		AttemptID:      id,
		SnapshotKey:    stored.core.SnapshotKey,
		SnapshotRecord: bytes.Clone(stored.core.SnapshotRecord),
		HeadRecord:     bytes.Clone(stored.core.HeadRecord),
		Segments:       segments,
		Payloads:       payloads,
		Entries:        entries,
	}, nil
}

type custodyOperations struct {
	openTemp func(int, uint32) (int, error)
	write    func(int, []byte) (int, error)
	sync     func(int) error
	link     func(int, int, string) error
}

func defaultCustodyOperations() custodyOperations {
	return custodyOperations{
		openTemp: func(directoryFD int, mode uint32) (int, error) {
			return unix.Openat(directoryFD, ".", unix.O_TMPFILE|unix.O_RDWR|unix.O_CLOEXEC, mode)
		},
		write: unix.Write,
		sync:  unix.Fsync,
		link: func(fd, directoryFD int, name string) error {
			return unix.Linkat(
				unix.AT_FDCWD,
				fmt.Sprintf("/proc/self/fd/%d", fd),
				directoryFD,
				name,
				unix.AT_SYMLINK_FOLLOW,
			)
		},
	}
}

func (s *Store) openPayloadDirectoryForRead() error {
	if s.payloadFD >= 0 {
		return s.validatePinnedPayloadDirectory()
	}
	fd, err := unix.Openat(
		s.db.RootFD(),
		payloadDirectoryName,
		unix.O_RDONLY|unix.O_DIRECTORY|unix.O_CLOEXEC|unix.O_NOFOLLOW|unix.O_NONBLOCK,
		0,
	)
	if err != nil {
		return err
	}
	var stat unix.Stat_t
	if err := unix.Fstat(
		fd,
		&stat,
	); err != nil || stat.Mode&unix.S_IFMT != unix.S_IFDIR || stat.Uid != uint32(os.Geteuid()) || stat.Mode&0o777 != 0o700 ||
		stat.Mode&0o7000 != 0 {
		_ = unix.Close(fd)
		return errors.New("unsafe payload directory")
	}
	s.payloadFD = fd
	return nil
}

func (s *Store) ensurePayloadDirectory() error {
	if s.payloadFD >= 0 {
		return s.validatePinnedPayloadDirectory()
	}
	created := false
	if err := unix.Mkdirat(s.db.RootFD(), payloadDirectoryName, 0o700); err == nil {
		created = true
	} else if !errors.Is(err, unix.EEXIST) {
		return err
	}
	fd, err := unix.Openat(
		s.db.RootFD(),
		payloadDirectoryName,
		unix.O_RDONLY|unix.O_DIRECTORY|unix.O_CLOEXEC|unix.O_NOFOLLOW|unix.O_NONBLOCK,
		0,
	)
	if err != nil {
		return err
	}
	var stat unix.Stat_t
	if err := unix.Fstat(
		fd,
		&stat,
	); err != nil || stat.Mode&unix.S_IFMT != unix.S_IFDIR || stat.Uid != uint32(os.Geteuid()) ||
		stat.Mode&0o7000 != 0 {
		_ = unix.Close(fd)
		return errors.New("unsafe payload directory")
	}
	if created {
		if err := unix.Fchmod(fd, 0o700); err != nil {
			_ = unix.Close(fd)
			return err
		}
	} else if stat.Mode&0o777 != 0o700 || stat.Mode&0o7000 != 0 {
		_ = unix.Close(fd)
		return errors.New("unsafe payload directory")
	}
	if err := s.syncCustodyFD(s.db.RootFD()); err != nil {
		_ = unix.Close(fd)
		return err
	}
	s.payloadFD = fd
	return nil
}

func (s *Store) validatePinnedPayloadDirectory() error {
	var stat unix.Stat_t
	if err := unix.Fstat(
		s.payloadFD,
		&stat,
	); err != nil || stat.Mode&unix.S_IFMT != unix.S_IFDIR || stat.Uid != uint32(os.Geteuid()) || stat.Mode&0o777 != 0o700 ||
		stat.Mode&0o7000 != 0 {
		return errors.New("unsafe payload directory")
	}
	var named unix.Stat_t
	if err := unix.Fstatat(s.db.RootFD(), payloadDirectoryName, &named, unix.AT_SYMLINK_NOFOLLOW); err != nil {
		return err
	}
	if named.Dev != stat.Dev || named.Ino != stat.Ino {
		return errors.New("changed payload directory")
	}
	return nil
}

func (s *Store) inspectPayloadFile(name string, expected []byte, blob publication.BlobReference) ([]byte, error) {
	return s.inspectCustodyObject(name, expected, blob, PayloadFormPacked)
}

func (s *Store) inspectCustodyObject(
	name string,
	expected []byte,
	blob publication.BlobReference,
	form PayloadForm,
) ([]byte, error) {
	if !validPayloadBasename(name) {
		return nil, errors.New("invalid payload name")
	}
	fd, err := unix.Openat(s.payloadFD, name, unix.O_RDONLY|unix.O_CLOEXEC|unix.O_NOFOLLOW|unix.O_NONBLOCK, 0)
	if err != nil {
		return nil, err
	}
	data, readErr := readCustodyPayloadFD(fd, blob, form)
	closeErr := unix.Close(fd)
	if readErr != nil {
		return nil, readErr
	}
	if closeErr != nil {
		return nil, closeErr
	}
	if expected != nil && !bytes.Equal(data, expected) {
		return nil, errors.New("payload mismatch")
	}
	return data, nil
}

func (s *Store) writeAnonymousPayload(
	ctx context.Context,
	payload []byte,
	blob publication.BlobReference,
	name string,
	form PayloadForm,
) (result error) {
	fd, err := s.custodyOps.openTemp(s.payloadFD, 0o600)
	if err != nil {
		return err
	}
	defer func() {
		if closeErr := unix.Close(fd); result == nil && closeErr != nil {
			result = closeErr
		}
	}()
	if err := unix.Fchmod(fd, 0o600); err != nil {
		return err
	}
	for offset := 0; offset < len(payload); {
		if err := ctx.Err(); err != nil {
			return err
		}
		end := min(offset+64*1024, len(payload))
		written, err := s.custodyOps.write(fd, payload[offset:end])
		if err != nil {
			if errors.Is(err, unix.EINTR) {
				continue
			}
			return err
		}
		if written <= 0 {
			return io.ErrShortWrite
		}
		offset += written
	}
	if err := s.syncCustodyFD(fd); err != nil {
		return err
	}
	if err := s.custodyOps.link(fd, s.payloadFD, name); err != nil {
		return err
	}
	if err := s.syncCustodyFD(s.payloadFD); err != nil {
		return err
	}
	if err := s.syncCustodyFD(s.db.RootFD()); err != nil {
		return err
	}
	if _, err := readCustodyPayloadFD(fd, blob, form); err != nil {
		return err
	}
	return nil
}

func (s *Store) syncPayloadOwnership(
	name string,
	blob publication.BlobReference,
	form PayloadForm,
) (result []byte, resultErr error) {
	if !validPayloadBasename(name) {
		return nil, errors.New("invalid payload name")
	}
	fd, err := unix.Openat(s.payloadFD, name, unix.O_RDONLY|unix.O_CLOEXEC|unix.O_NOFOLLOW|unix.O_NONBLOCK, 0)
	if err != nil {
		return nil, err
	}
	defer func() {
		if closeErr := unix.Close(fd); resultErr == nil && closeErr != nil {
			resultErr = closeErr
		}
	}()
	data, err := readCustodyPayloadFD(fd, blob, form)
	if err != nil {
		return nil, err
	}
	if err := s.syncCustodyFD(fd); err != nil {
		return nil, err
	}
	if err := s.syncCustodyFD(s.payloadFD); err != nil {
		return nil, err
	}
	if err := s.syncCustodyFD(s.db.RootFD()); err != nil {
		return nil, err
	}
	return data, nil
}

func (s *Store) syncCustodyFD(fd int) error {
	if s.custodyOps.sync != nil {
		return s.custodyOps.sync(fd)
	}
	return unix.Fsync(fd)
}

func (s *Store) inventoryPayloads() (map[string]uint64, uint64, error) {
	if err := s.ensurePayloadDirectory(); err != nil {
		return nil, 0, err
	}
	dup, err := unix.Openat(
		s.db.RootFD(),
		payloadDirectoryName,
		unix.O_RDONLY|unix.O_DIRECTORY|unix.O_CLOEXEC|unix.O_NOFOLLOW|unix.O_NONBLOCK,
		0,
	)
	if err != nil {
		return nil, 0, err
	}
	var named, pinned unix.Stat_t
	if unix.Fstat(dup, &named) != nil || unix.Fstat(s.payloadFD, &pinned) != nil || named.Dev != pinned.Dev ||
		named.Ino != pinned.Ino {
		_ = unix.Close(dup)
		return nil, 0, errors.New("changed payload directory")
	}
	file := os.NewFile(uintptr(dup), payloadDirectoryName)
	names, err := file.Readdirnames(int(s.attemptLimits.ManagedObjects) + 1)
	closeErr := file.Close()
	if err != nil && !errors.Is(err, io.EOF) {
		return nil, 0, err
	}
	if closeErr != nil {
		return nil, 0, closeErr
	}
	if uint32(len(names)) > s.attemptLimits.ManagedObjects {
		return nil, 0, errors.New("payload inventory capacity")
	}
	objects := make(map[string]uint64, len(names))
	var total uint64
	for _, name := range names {
		if !validPayloadBasename(name) {
			return nil, 0, errors.New("unknown payload object")
		}
		fd, err := unix.Openat(s.payloadFD, name, unix.O_RDONLY|unix.O_CLOEXEC|unix.O_NOFOLLOW|unix.O_NONBLOCK, 0)
		if err != nil {
			return nil, 0, err
		}
		var stat unix.Stat_t
		statErr := unix.Fstat(fd, &stat)
		closeErr := unix.Close(fd)
		if statErr != nil || closeErr != nil || !ownedPayloadStatSafe(stat) ||
			uint64(stat.Size) > publication.MaxBlobBytes {
			return nil, 0, errors.New("unsafe payload object")
		}
		size := uint64(stat.Size)
		objects[name] = size
		if ^uint64(0)-total < size {
			return nil, 0, errors.New("payload inventory overflow")
		}
		total += size
	}
	return objects, total, nil
}

func (s *Store) checkPayloadCapacityWithQueryer(
	ctx context.Context,
	q queryer,
	name string,
	size uint64,
	createDirectory bool,
) error {
	return s.checkPayloadBatchCapacity(ctx, q, map[string]uint64{name: size}, createDirectory)
}

func (s *Store) checkPayloadBatchCapacity(
	ctx context.Context,
	q queryer,
	batch map[string]uint64,
	createDirectory bool,
) error {
	if s.payloadFD < 0 && !createDirectory {
		fd, openErr := unix.Openat(
			s.db.RootFD(),
			payloadDirectoryName,
			unix.O_RDONLY|unix.O_DIRECTORY|unix.O_CLOEXEC|unix.O_NOFOLLOW|unix.O_NONBLOCK,
			0,
		)
		if errors.Is(openErr, unix.ENOENT) {
			var catalogued any
			if err := q.QueryRowContext(ctx, "SELECT COUNT(*) FROM payload_objects").Scan(&catalogued); err != nil {
				return err
			}
			count, ok := rawInt64(catalogued)
			var total uint64
			for _, size := range batch {
				if ^uint64(0)-total < size {
					return errors.New("payload inventory overflow")
				}
				total += size
			}
			if !ok || count != 0 || total > s.attemptLimits.CustodyBytes ||
				uint64(len(batch)) > uint64(s.attemptLimits.ManagedObjects) {
				return errors.New("payload inventory")
			}
			return nil
		}
		if openErr != nil {
			return openErr
		}
		var stat unix.Stat_t
		if err := unix.Fstat(
			fd,
			&stat,
		); err != nil || stat.Mode&unix.S_IFMT != unix.S_IFDIR || stat.Uid != uint32(os.Geteuid()) || stat.Mode&0o777 != 0o700 ||
			stat.Mode&0o7000 != 0 {
			_ = unix.Close(fd)
			return errors.New("unsafe payload directory")
		}
		s.payloadFD = fd
	}
	objects, total, err := s.inventoryPayloads()
	if err != nil {
		return err
	}
	registered := map[string]uint64{}
	rows, err := q.QueryContext(ctx, "SELECT blob_cid,basename,size FROM payload_objects")
	if err != nil {
		return err
	}
	for rows.Next() {
		var cidValue any
		var basename string
		var stored any
		if err := rows.Scan(&cidValue, &basename, &stored); err != nil {
			_ = rows.Close()
			return err
		}
		blobCID, cidOK := rawBytes(cidValue)
		storedSize, ok := rawInt64(stored)
		wantedName, nameErr := payloadBasenameFromCID(blobCID)
		if !cidOK || !ok || storedSize <= 0 || !validPayloadBasename(basename) || nameErr != nil ||
			wantedName != basename {
			_ = rows.Close()
			return errStoredValue
		}
		registered[basename] = uint64(storedSize)
	}
	if err := rows.Err(); err != nil {
		_ = rows.Close()
		return err
	}
	if err := rows.Close(); err != nil {
		return err
	}
	for basename, cataloguedSize := range registered {
		actualSize, exists := objects[basename]
		if !exists {
			if ^uint64(0)-total < cataloguedSize {
				return errors.New("payload inventory overflow")
			}
			total += cataloguedSize
			objects[basename] = cataloguedSize
		} else if actualSize != cataloguedSize {
			return errStoredValue
		}
	}
	if uint32(len(objects)) > s.attemptLimits.ManagedObjects || total > s.attemptLimits.CustodyBytes {
		return errors.New("payload capacity")
	}
	for _, name := range slices.Sorted(maps.Keys(batch)) {
		size := batch[name]
		if existingSize, exists := objects[name]; exists {
			if existingSize != size {
				return errStoredValue
			}
			continue
		}
		if uint32(len(objects)) >= s.attemptLimits.ManagedObjects || size > s.attemptLimits.CustodyBytes ||
			total > s.attemptLimits.CustodyBytes-size {
			return errors.New("payload capacity")
		}
		objects[name] = size
		total += size
	}
	return nil
}

type stagedPayload struct {
	path string
	name string
	blob publication.BlobReference
}

func (s *Store) persistCandidatePayloads(
	ctx context.Context,
	candidate validatedCandidate,
) ([]stagedPayload, error) {
	staged := make([]stagedPayload, 0)
	for _, segment := range candidate.segments {
		for _, entry := range segment.entries {
			reference := publication.BlobReference{
				CID:      bytes.Clone(entry.blob.CID),
				Size:     entry.blob.Size,
				MIMEType: entry.blob.MIMEType,
			}
			name, _, err := s.persistPayloadObject(
				ctx,
				s.db,
				entry.content,
				reference,
				payloadBasename(entry.content),
				PayloadFormFileSet,
			)
			if err != nil {
				return nil, err
			}
			staged = append(staged, stagedPayload{path: entry.path, name: name, blob: reference})
		}
		if len(segment.payload) == 0 {
			continue
		}
		name, _, err := s.persistPayload(
			ctx,
			s.db,
			segment.payload,
			segment.blob,
			payloadBasename(segment.payload),
		)
		if err != nil {
			return nil, err
		}
		staged = append(staged, stagedPayload{name: name, blob: segment.blob})
	}
	return staged, nil
}

func (s *Store) persistPayload(
	ctx context.Context,
	q queryer,
	payload []byte,
	blob publication.BlobReference,
	name string,
) (string, []byte, error) {
	return s.persistPayloadObject(ctx, q, payload, blob, name, PayloadFormPacked)
}

func (s *Store) persistPayloadObject(
	ctx context.Context,
	q queryer,
	payload []byte,
	blob publication.BlobReference,
	name string,
	form PayloadForm,
) (string, []byte, error) {
	if form == PayloadFormFileSet {
		if err := validateFileSetEntryForCustody(payload, blob, name); err != nil {
			return "", nil, err
		}
	} else if err := validatePayloadForCustody(payload, blob, name); err != nil {
		return "", nil, err
	}
	if err := s.ensurePayloadDirectory(); err != nil {
		return "", nil, err
	}
	var cataloguedName string
	var cataloguedSize any
	err := q.QueryRowContext(ctx, "SELECT basename,size FROM payload_objects WHERE blob_cid=?", blob.CID).
		Scan(&cataloguedName, &cataloguedSize)
	if err == nil {
		size, ok := rawInt64(cataloguedSize)
		if !ok || size <= 0 || uint64(size) != blob.Size || cataloguedName != name {
			return "", nil, errStoredValue
		}
		if _, err := s.syncPayloadOwnership(name, blob, form); err != nil {
			return "", nil, err
		}
		return name, nil, nil
	}
	if !errors.Is(err, sql.ErrNoRows) {
		return "", nil, err
	}
	if err := s.checkPayloadBatchCapacity(ctx, q, map[string]uint64{name: blob.Size}, true); err != nil {
		return "", nil, err
	}
	var existing unix.Stat_t
	if err := unix.Fstatat(s.payloadFD, name, &existing, unix.AT_SYMLINK_NOFOLLOW); err == nil {
		if _, err := s.syncPayloadOwnership(name, blob, form); err != nil {
			return "", nil, err
		}
		return name, nil, nil
	} else if !errors.Is(err, unix.ENOENT) {
		return "", nil, err
	}
	if err := s.writeAnonymousPayload(ctx, payload, blob, name, form); err != nil {
		return "", nil, err
	}
	data, err := s.syncPayloadOwnership(name, blob, form)
	if err != nil {
		return "", nil, err
	}
	return name, data, nil
}

type FirstConflictEvidence struct {
	AttemptID    [16]byte
	ID           [32]byte
	Evidence     []byte
	Head         []byte
	HeadKey      string
	HeadRecord   []byte
	HeadSequence uint64
}

type firstConflictRecord struct {
	Body   []byte
	ID     [32]byte
	Digest []byte
}

func makeFirstConflictRecord(
	attempt storedAttempt,
	proofBytes []byte,
	ordinal uint32,
	mutationRevision uint64,
	stateDigest [32]byte,
	blocked string,
) (firstConflictRecord, error) {
	var proof attemptEvidenceWire
	if len(proofBytes) == 0 || strictJSON(proofBytes, &proof) != nil || proof.Version != 1 || proof.Role != "outcome" ||
		proof.Outcome != string(OutcomeLostFence) ||
		ordinal == 0 ||
		mutationRevision == 0 ||
		len(stateDigest) != 32 ||
		(blocked != "" && blocked != "blocked-floor-replaced") {
		return firstConflictRecord{}, errors.New("first conflict")
	}
	coreDigest := makeAttemptCoreDigest(attempt.coreBytes)
	wire := firstConflictWire{
		Version:          1,
		AttemptID:        bytes.Clone(attempt.core.AttemptID),
		CoreDigest:       bytes.Clone(coreDigest[:]),
		EventOrdinal:     ordinal,
		MutationRevision: mutationRevision,
		EventStateDigest: bytes.Clone(stateDigest[:]),
		Blocked:          blocked,
		Proof:            proof,
	}
	body, err := canonicalJSON(wire)
	if err != nil {
		return firstConflictRecord{}, err
	}
	id := domainHash("systems.lamb.dottie.publication-attempt-first-conflict.v1", body)
	digest := domainHash("systems.lamb.dottie.publication-attempt-evidence.v1", body)
	return firstConflictRecord{Body: body, ID: id, Digest: bytes.Clone(digest[:])}, nil
}

func (s *Store) validateFirstConflict(
	attempt storedAttempt,
	body, digest, eventBody []byte,
) (FirstConflictEvidence, error) {
	var wire firstConflictWire
	if len(body) == 0 || len(body) > int(s.attemptLimits.EvidenceSlotBytes) || strictJSON(body, &wire) != nil ||
		wire.Version != 1 {
		return FirstConflictEvidence{}, errors.New("first conflict envelope")
	}
	canonical, err := canonicalJSON(wire)
	if err != nil || !bytes.Equal(canonical, body) {
		return FirstConflictEvidence{}, errors.New("first conflict canonical")
	}
	id := domainHash("systems.lamb.dottie.publication-attempt-first-conflict.v1", body)
	rowDigest := domainHash("systems.lamb.dottie.publication-attempt-evidence.v1", body)
	coreDigest := makeAttemptCoreDigest(attempt.coreBytes)
	if len(digest) != 32 || !bytes.Equal(rowDigest[:], digest) || len(wire.AttemptID) != 16 ||
		!bytes.Equal(wire.AttemptID, attempt.core.AttemptID) ||
		len(wire.CoreDigest) != 32 ||
		!bytes.Equal(wire.CoreDigest, coreDigest[:]) ||
		wire.EventOrdinal == 0 ||
		wire.MutationRevision <= attempt.createdOrder ||
		wire.MutationRevision > attempt.mutationRevision ||
		wire.MutationRevision > math.MaxInt64 ||
		len(wire.EventStateDigest) != 32 ||
		(wire.Blocked != "" && wire.Blocked != "blocked-floor-replaced") ||
		attempt.outcome != OutcomeLostFence {
		return FirstConflictEvidence{}, errors.New("first conflict binding")
	}
	var event attemptEventWire
	if strictJSON(eventBody, &event) != nil || event.Version != 1 || event.Kind != "outcome-lost-fence" ||
		event.Ordinal != wire.EventOrdinal ||
		len(event.Evidence) != 32 ||
		!bytes.Equal(event.Evidence, id[:]) ||
		!bytes.Equal(event.StateDigest, wire.EventStateDigest) {
		return FirstConflictEvidence{}, errors.New("first conflict event")
	}
	proofBytes, err := encodeAttemptEvidence(wire.Proof)
	if err != nil || wire.Proof.Version != 1 || wire.Proof.Role != "outcome" ||
		wire.Proof.Outcome != string(OutcomeLostFence) ||
		s.validateAttemptEvidenceWire(attempt, "outcome", wire.Proof) != nil {
		return FirstConflictEvidence{}, errors.New("first conflict proof")
	}
	expectedStateDigest, err := makeAttemptStateDigest(
		attempt.coreBytes,
		AttemptMayHaveSubmitted,
		OutcomeLostFence,
		wire.Blocked,
		wire.MutationRevision,
		proofBytes,
		nil,
	)
	if err != nil || !bytes.Equal(expectedStateDigest[:], wire.EventStateDigest) {
		return FirstConflictEvidence{}, errors.New("first conflict state")
	}
	if len(wire.Proof.Suffix) == 0 {
		return FirstConflictEvidence{}, errors.New("first conflict suffix")
	}
	last := wire.Proof.Suffix[len(wire.Proof.Suffix)-1]
	record, err := publication.DecodeSnapshot(last.Raw)
	if err != nil {
		return FirstConflictEvidence{}, errors.New("first conflict head record")
	}
	return FirstConflictEvidence{
		AttemptID:    attemptIDFromCore(attempt.core),
		ID:           id,
		Evidence:     bytes.Clone(body),
		Head:         bytes.Clone(wire.Proof.Head),
		HeadKey:      last.Key,
		HeadRecord:   bytes.Clone(last.Raw),
		HeadSequence: record.PublicationSeq,
	}, nil
}

func (s *Store) ReadFirstConflict(ctx context.Context, id [16]byte) (FirstConflictEvidence, bool, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if err := s.checkContext(ctx, StageHistory); err != nil {
		return FirstConflictEvidence{}, false, err
	}
	if err := s.requireReadback(StageHistory); err != nil {
		return FirstConflictEvidence{}, false, err
	}
	if _, err := s.readState(ctx, s.db, StageHistory); err != nil {
		return FirstConflictEvidence{}, false, err
	}
	attempt, err := s.loadStoredAttempt(ctx, s.db, id, StageHistory)
	if err != nil {
		return FirstConflictEvidence{}, false, err
	}
	var bodyValue any
	err = s.db.QueryRowContext(ctx, "SELECT body FROM attempt_evidence WHERE attempt_id=? AND role='first-conflict'", id[:]).
		Scan(&bodyValue)
	if errors.Is(err, sql.ErrNoRows) {
		return FirstConflictEvidence{}, false, nil
	}
	if err != nil {
		return FirstConflictEvidence{}, false, storageFailure(ctx, StageHistory, err)
	}
	body, ok := rawBytes(bodyValue)
	if !ok {
		return FirstConflictEvidence{}, false, classified(ErrSchema, StageHistory, ReasonCorrupt)
	}
	var digestValue, eventValue any
	if err := s.db.QueryRowContext(ctx, "SELECT digest FROM attempt_evidence WHERE attempt_id=? AND role='first-conflict'", id[:]).
		Scan(&digestValue); err != nil {
		return FirstConflictEvidence{}, false, storageFailure(ctx, StageHistory, err)
	}
	if err := s.db.QueryRowContext(ctx, "SELECT body FROM attempt_events WHERE attempt_id=? AND kind='outcome-lost-fence'", id[:]).
		Scan(&eventValue); err != nil {
		return FirstConflictEvidence{}, false, classified(ErrSchema, StageHistory, ReasonCorrupt)
	}
	digest, digestOK := rawBytes(digestValue)
	eventBody, eventOK := rawBytes(eventValue)
	if !digestOK || !eventOK {
		return FirstConflictEvidence{}, false, classified(ErrSchema, StageHistory, ReasonCorrupt)
	}
	result, err := s.validateFirstConflict(attempt, body, digest, eventBody)
	if err != nil {
		return FirstConflictEvidence{}, false, classified(ErrSchema, StageHistory, ReasonCorrupt)
	}
	return result, true, nil
}
