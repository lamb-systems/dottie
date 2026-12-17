package publicationstate

import (
	"bytes"
	"context"
	"crypto/sha256"
	"database/sql"
	"encoding/binary"
	"errors"
	"io"
	"math"

	"golang.org/x/sys/unix"

	"github.com/lamb-systems/dottie/internal/publication"
)

type storedAttempt struct {
	core             attemptCoreWire
	coreBytes        []byte
	lifecycle        AttemptLifecycle
	outcome          AttemptOutcome
	blocked          string
	stateDigest      []byte
	mutationRevision uint64
	createdOrder     uint64
	logicalBytes     uint64
	terminal         []byte
	retirement       []byte
}

func (s *Store) PrepareAttempt(
	ctx context.Context,
	candidate CandidateInput,
	view SuppliedRepositoryView,
	review LocalReviewContext,
) (AttemptProposal, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if err := s.checkContext(ctx, StageAttempt); err != nil {
		return AttemptProposal{}, err
	}
	if err := s.requireReadback(StageAttempt); err != nil {
		return AttemptProposal{}, err
	}
	if err := s.checkAttemptLifecycleMinimum(StageAttempt); err != nil {
		return AttemptProposal{}, err
	}
	state, err := s.readState(ctx, s.db, StageAttempt)
	if err != nil {
		return AttemptProposal{}, err
	}
	activeID, activeDigest, active, err := s.currentActiveAttempt(ctx, s.db, StageAttempt)
	if err != nil {
		return AttemptProposal{}, err
	}
	if active {
		return AttemptProposal{}, classified(ErrConsent, StageAttempt, ReasonActiveAttempt)
	}
	validated, err := s.validateAttemptInput(ctx, candidate, view, review, state, StageAttempt)
	if err != nil {
		return AttemptProposal{}, err
	}
	if err := s.checkFinalizationFeasibility(ctx, validated, state, StageAttempt); err != nil {
		return AttemptProposal{}, err
	}
	if err := s.checkAttemptAdmissionFeasibility(validated, StageAttempt); err != nil {
		return AttemptProposal{}, err
	}
	if err := s.checkAttemptAdmissionCapacity(ctx, s.db); err != nil {
		return AttemptProposal{}, err
	}
	if err := s.checkCandidatePayloadCapacity(ctx, validated, false); err != nil {
		return AttemptProposal{}, classified(ErrLimit, StageAttempt, ReasonCapacity)
	}
	if err := s.checkUnusedAttemptID(ctx, s.db, validated.id, StageAttempt); err != nil {
		return AttemptProposal{}, err
	}
	token, err := makeAttemptToken(
		s.databaseID,
		state,
		s.attemptMutationRevision,
		activeID,
		activeDigest,
		s.limits,
		s.attemptLimits,
	)
	if err != nil {
		return AttemptProposal{}, classified(ErrSchema, StageAttempt, ReasonCorrupt)
	}
	digest, err := candidateDigest(validated, state, review, s.databaseID)
	if err != nil {
		return AttemptProposal{}, classified(ErrInvalid, StageAttempt, ReasonRecordSet)
	}
	confirmation, err := makeCandidateConfirmation(
		s.databaseID,
		token,
		validated.id,
		digest,
		validated.view.digest,
		review,
	)
	if err != nil {
		return AttemptProposal{}, classified(ErrInvalid, StageAttempt, ReasonRecordSet)
	}
	_, coreBytes, err := s.makeAttemptCore(validated, state, review, confirmation)
	if err != nil {
		return AttemptProposal{}, classified(ErrInvalid, StageAttempt, ReasonRecordSet)
	}
	if uint64(len(coreBytes)) > s.attemptLimits.CoreBytes {
		return AttemptProposal{}, classified(ErrLimit, StageAttempt, ReasonCapacity)
	}
	nextMutation := s.attemptMutationRevision + 1
	if nextMutation > math.MaxInt64 {
		return AttemptProposal{}, classified(ErrLimit, StageAttempt, ReasonCapacity)
	}
	if err := s.checkAttemptCreatedEvent(coreBytes, validated.id, nextMutation, StageAttempt); err != nil {
		return AttemptProposal{}, err
	}
	return AttemptProposal{
		AttemptID:          validated.id,
		Kind:               validated.kind,
		StateToken:         token,
		CandidateDigest:    digest,
		Confirmation:       confirmation,
		CapturedFloor:      cloneFloorPointer(state.floor),
		CapturedGeneration: state.generation,
		CandidateRecordCID: bytes.Clone(validated.snapshotCID),
		CandidateSegments:  summariesOfRecord(validated.snapshot.Segments),
	}, nil
}

func (s *Store) CreateAttempt(
	ctx context.Context,
	expectedToken [32]byte,
	candidate CandidateInput,
	view SuppliedRepositoryView,
	review LocalReviewContext,
	confirmation [32]byte,
) (Attempt, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if err := s.checkContext(ctx, StageAttempt); err != nil {
		return Attempt{}, err
	}
	if err := s.requireReadback(StageAttempt); err != nil {
		return Attempt{}, err
	}
	if err := s.checkAttemptLifecycleMinimum(StageAttempt); err != nil {
		return Attempt{}, err
	}
	state, err := s.readState(ctx, s.db, StageAttempt)
	if err != nil {
		return Attempt{}, err
	}
	activeID, activeDigest, active, err := s.currentActiveAttempt(ctx, s.db, StageAttempt)
	if err != nil {
		return Attempt{}, err
	}
	if active {
		return Attempt{}, classified(ErrConsent, StageAttempt, ReasonActiveAttempt)
	}
	validated, err := s.validateAttemptInput(ctx, candidate, view, review, state, StageAttempt)
	if err != nil {
		return Attempt{}, err
	}
	if err := s.checkFinalizationFeasibility(ctx, validated, state, StageAttempt); err != nil {
		return Attempt{}, err
	}
	if err := s.checkAttemptAdmissionFeasibility(validated, StageAttempt); err != nil {
		return Attempt{}, err
	}
	if err := s.checkAttemptAdmissionCapacity(ctx, s.db); err != nil {
		return Attempt{}, err
	}
	if err := s.checkUnusedAttemptID(ctx, s.db, validated.id, StageAttempt); err != nil {
		return Attempt{}, err
	}
	token, err := makeAttemptToken(
		s.databaseID,
		state,
		s.attemptMutationRevision,
		activeID,
		activeDigest,
		s.limits,
		s.attemptLimits,
	)
	if err != nil {
		return Attempt{}, classified(ErrSchema, StageAttempt, ReasonCorrupt)
	}
	digest, err := candidateDigest(validated, state, review, s.databaseID)
	if err != nil {
		return Attempt{}, classified(ErrInvalid, StageAttempt, ReasonRecordSet)
	}
	wantConfirmation, err := makeCandidateConfirmation(
		s.databaseID,
		token,
		validated.id,
		digest,
		validated.view.digest,
		review,
	)
	if err != nil {
		return Attempt{}, classified(ErrInvalid, StageAttempt, ReasonRecordSet)
	}
	core, coreBytes, err := s.makeAttemptCore(validated, state, review, wantConfirmation)
	if err != nil {
		return Attempt{}, classified(ErrInvalid, StageAttempt, ReasonRecordSet)
	}
	if uint64(len(coreBytes)) > s.attemptLimits.CoreBytes {
		return Attempt{}, classified(ErrLimit, StageAttempt, ReasonCapacity)
	}
	nextMutation := s.attemptMutationRevision + 1
	if nextMutation > math.MaxInt64 {
		return Attempt{}, classified(ErrLimit, StageAttempt, ReasonCapacity)
	}
	if err := s.checkAttemptCreatedEvent(coreBytes, validated.id, nextMutation, StageAttempt); err != nil {
		return Attempt{}, err
	}
	if !bytes.Equal(expectedToken[:], token[:]) {
		return Attempt{}, classified(ErrConsent, StageAttempt, ReasonStale)
	}
	if !bytes.Equal(confirmation[:], wantConfirmation[:]) {
		return Attempt{}, classified(ErrConsent, StageAttempt, ReasonConfirmation)
	}
	if err := s.checkCandidatePayloadCapacity(ctx, validated, true); err != nil {
		return Attempt{}, classified(ErrLimit, StageAttempt, ReasonCapacity)
	}
	staged, err := s.persistCandidatePayloads(ctx, validated)
	if err != nil {
		if ctx.Err() != nil {
			return Attempt{}, canceled(StageCustody, ctx.Err())
		}
		return Attempt{}, classifyCandidateRead(err, StageCustody)
	}
	if err := s.preflightSidecars(); err != nil {
		return Attempt{}, storageFailure(ctx, StageAttempt, err)
	}
	var result Attempt
	err = s.withTx(ctx, StageAttempt, func(tx *sql.Tx) error {
		fresh, err := s.readState(ctx, tx, StageAttempt)
		if err != nil {
			return err
		}
		id, stateDigest, hasActive, err := s.currentActiveAttempt(ctx, tx, StageAttempt)
		if err != nil {
			return err
		}
		freshToken, err := makeAttemptToken(
			s.databaseID,
			fresh,
			s.attemptMutationRevision,
			id,
			stateDigest,
			s.limits,
			s.attemptLimits,
		)
		if err != nil {
			return classified(ErrConsent, StageAttempt, ReasonStale)
		}
		if hasActive || !bytes.Equal(expectedToken[:], freshToken[:]) {
			return classified(ErrConsent, StageAttempt, ReasonStale)
		}
		if err := s.checkAttemptAdmissionCapacity(ctx, tx); err != nil {
			return err
		}
		if err := s.checkUnusedAttemptID(ctx, tx, validated.id, StageAttempt); err != nil {
			return err
		}
		if err := s.checkAttemptAdmissionFeasibility(validated, StageAttempt); err != nil {
			return err
		}
		if err := s.checkAttemptCreatedEvent(coreBytes, validated.id, nextMutation, StageAttempt); err != nil {
			return err
		}
		for _, object := range staged {
			if _, err := tx.ExecContext(
				ctx,
				"INSERT INTO payload_objects(blob_cid,size,basename,logical_bytes) VALUES(?,?,?,?) ON CONFLICT(blob_cid) DO NOTHING",
				object.blob.CID,
				int64(object.blob.Size),
				object.name,
				int64(object.blob.Size),
			); err != nil {
				return classified(ErrStorage, StageAttempt, ReasonIO)
			}
			var existingName string
			var existingSize any
			if err := tx.QueryRowContext(ctx, "SELECT basename,size FROM payload_objects WHERE blob_cid=?", object.blob.CID).
				Scan(&existingName, &existingSize); err != nil {
				return storageFailure(ctx, StageAttempt, err)
			}
			size, ok := rawInt64(existingSize)
			if !ok || size <= 0 || uint64(size) != object.blob.Size || existingName != object.name {
				return classified(ErrSchema, StageAttempt, ReasonCorrupt)
			}
		}
		attemptDigest, err := makeAttemptStateDigest(
			coreBytes,
			AttemptPrepared,
			OutcomeNotSubmitted,
			"",
			nextMutation,
			nil,
			nil,
		)
		if err != nil {
			return classified(ErrInvalid, StageAttempt, ReasonRecordSet)
		}
		createdOrder := nextMutation
		logicalBytes := uint64(len(coreBytes))
		eventBody, eventDigest, err := makeAttemptEvent(validated.id, 1, "created", nil, nil, attemptDigest)
		if err != nil {
			return classified(ErrInvalid, StageAttempt, ReasonRecordSet)
		}
		logicalBytes += uint64(len(eventBody) + len(eventDigest))
		if _, err := tx.ExecContext(
			ctx,
			"INSERT INTO publication_attempts(attempt_id,core,lifecycle,outcome,blocked,state_digest,mutation_revision,created_order,logical_bytes,terminal_evidence,retirement_evidence) VALUES(?,?,?,?,?,?,?,?,?,?,?)",
			validated.id[:],
			coreBytes,
			string(AttemptPrepared),
			string(OutcomeNotSubmitted),
			"",
			attemptDigest[:],
			int64(nextMutation),
			int64(createdOrder),
			int64(logicalBytes),
			nil,
			nil,
		); err != nil {
			return classified(ErrStorage, StageAttempt, ReasonIO)
		}
		segments, err := segmentSummariesFromWire(core.Segments)
		if err != nil {
			return classified(ErrSchema, StageAttempt, ReasonCorrupt)
		}
		for ordinal, summary := range segments {
			if summary.Form != PayloadFormPacked {
				continue
			}
			if _, err := tx.ExecContext(
				ctx,
				"INSERT INTO attempt_payload_refs(attempt_id,ordinal,blob_cid) VALUES(?,?,?)",
				validated.id[:],
				int64(ordinal),
				summary.BlobCID,
			); err != nil {
				return classified(ErrStorage, StageAttempt, ReasonIO)
			}
		}
		if _, err := tx.ExecContext(
			ctx,
			"INSERT INTO active_publication_attempt(singleton,attempt_id) VALUES(1,?)",
			validated.id[:],
		); err != nil {
			return classified(ErrStorage, StageAttempt, ReasonIO)
		}
		if validated.kind == AttemptGenesis {
			if _, err := tx.ExecContext(
				ctx,
				"INSERT INTO pending_genesis(singleton,attempt_id,vault) VALUES(1,?,?)",
				validated.id[:],
				s.binding.Vault[:],
			); err != nil {
				return classified(ErrStorage, StageAttempt, ReasonIO)
			}
		}
		if _, err := tx.ExecContext(
			ctx,
			"INSERT INTO attempt_events(attempt_id,ordinal,kind,body,digest) VALUES(?,1,'created',?,?)",
			validated.id[:],
			eventBody,
			eventDigest,
		); err != nil {
			return classified(ErrStorage, StageAttempt, ReasonIO)
		}
		reservationBytes := s.attemptReservationSize()
		if reservationBytes > math.MaxInt64 || logicalBytes > math.MaxInt64 {
			return classified(ErrLimit, StageAttempt, ReasonCapacity)
		}
		if _, err := tx.ExecContext(
			ctx,
			"INSERT INTO attempt_reservations(attempt_id,metadata_bytes,accepted_bytes,accepted_records,accepted_events,retained_points) VALUES(?,?,?,?,?,?)",
			validated.id[:],
			int64(reservationBytes),
			int64(512<<10),
			2,
			1,
			1,
		); err != nil {
			return classified(ErrStorage, StageAttempt, ReasonIO)
		}
		if _, err := tx.ExecContext(
			ctx,
			"UPDATE store_meta SET value=? WHERE key='attempt_mutation_revision'",
			uint64Bytes(nextMutation),
		); err != nil {
			return classified(ErrStorage, StageAttempt, ReasonIO)
		}
		result = projectAttempt(core, AttemptPrepared, OutcomeNotSubmitted, "", nextMutation, AvailabilityAvailable)
		result.StateDigest = attemptDigest
		return nil
	})
	if err != nil {
		return Attempt{}, err
	}
	s.attemptMutationRevision = nextMutation
	return result, nil
}

func (s *Store) checkAttemptLifecycleMinimum(stage Stage) error {
	if s.attemptLimits.LifecycleEvents < 8 {
		return classified(ErrLimit, stage, ReasonCapacity)
	}
	return nil
}

func (s *Store) checkAttemptCreatedEvent(core []byte, id [16]byte, mutationRevision uint64, stage Stage) error {
	if err := s.checkAttemptLifecycleMinimum(stage); err != nil {
		return err
	}
	digest, err := makeAttemptStateDigest(core, AttemptPrepared, OutcomeNotSubmitted, "", mutationRevision, nil, nil)
	if err != nil {
		return classified(ErrSchema, stage, ReasonCorrupt)
	}
	body, eventDigest, err := makeAttemptEvent(id, 1, "created", nil, nil, digest)
	if err != nil {
		return classified(ErrSchema, stage, ReasonCorrupt)
	}
	if uint64(len(body)+len(eventDigest)) > s.attemptLimits.EventBytes {
		return classified(ErrLimit, stage, ReasonCapacity)
	}
	return nil
}

func (s *Store) checkCandidatePayloadCapacity(
	ctx context.Context,
	candidate validatedCandidate,
	createDirectory bool,
) error {
	batch := make(map[string]uint64)
	stage := func(content []byte) error {
		name := payloadBasename(content)
		size := uint64(len(content))
		if existing, ok := batch[name]; ok {
			if existing != size {
				return errStoredValue
			}
			return nil
		}
		batch[name] = size
		return nil
	}
	for _, segment := range candidate.segments {
		for _, entry := range segment.entries {
			if err := stage(entry.content); err != nil {
				return err
			}
		}
		if len(segment.payload) == 0 {
			continue
		}
		if err := stage(segment.payload); err != nil {
			return err
		}
	}
	if len(batch) == 0 {
		if !createDirectory {
			return nil
		}
		return s.ensurePayloadDirectory()
	}
	return s.checkPayloadBatchCapacity(ctx, s.db, batch, createDirectory)
}

func candidateDigest(
	candidate validatedCandidate,
	state stateSnapshot,
	review LocalReviewContext,
	databaseID [32]byte,
) ([32]byte, error) {
	hash := sha256.New()
	hash.Write([]byte("systems.lamb.dottie.publication-candidate.v1\x00"))
	var length [8]byte
	writePart := func(part []byte) {
		binary.BigEndian.PutUint64(length[:], uint64(len(part)))
		hash.Write(length[:])
		hash.Write(part)
	}
	var counters [16]byte
	binary.BigEndian.PutUint64(counters[:8], state.revision)
	binary.BigEndian.PutUint64(counters[8:], state.generation)
	writePart(databaseID[:])
	writePart(counters[:])
	if state.floor == nil {
		writePart(nil)
	} else {
		encoded, err := encodeFloor(*state.floor)
		if err != nil {
			return [32]byte{}, err
		}
		writePart(encoded)
	}
	writePart([]byte(candidate.key))
	writePart(candidate.snapshotRaw)
	writePart(candidate.headRaw)
	for _, segment := range candidate.segments {
		writePart(segment.payload)
	}
	writePart(candidate.view.digest[:])
	encodedReview, err := canonicalJSON(reviewToWire(review))
	if err != nil {
		return [32]byte{}, err
	}
	writePart(encodedReview)
	var digest [32]byte
	copy(digest[:], hash.Sum(nil))
	return digest, nil
}

func (s *Store) makeAttemptCore(
	candidate validatedCandidate,
	state stateSnapshot,
	review LocalReviewContext,
	confirmation [32]byte,
) (attemptCoreWire, []byte, error) {
	var floor *floorWire
	var predecessorRaw, predecessorCID []byte
	var predecessorKey string
	if state.floor != nil {
		wire := floorToWire(*state.floor)
		floor = &wire
		if candidate.predecessor != nil {
			predecessorRaw = bytes.Clone(candidate.predecessor.raw)
			predecessorCID = bytes.Clone(candidate.predecessor.ref.CID)
			predecessorKey = candidate.predecessor.ref.Key
		}
	}
	core := attemptCoreWire{
		Version:                 attemptCoreVersion(candidate.snapshot),
		AttemptID:               bytes.Clone(candidate.id[:]),
		DatabaseID:              bytes.Clone(s.databaseID[:]),
		Binding:                 bindingToWire(s.binding),
		Kind:                    string(candidate.kind),
		CapturedFloor:           floor,
		CapturedRevision:        state.revision,
		CapturedGeneration:      state.generation,
		PredecessorKey:          predecessorKey,
		PredecessorRecord:       predecessorRaw,
		PredecessorCID:          predecessorCID,
		SnapshotKey:             candidate.key,
		SnapshotRecord:          bytes.Clone(candidate.snapshotRaw),
		SnapshotCID:             bytes.Clone(candidate.snapshotCID),
		HeadRecord:              bytes.Clone(candidate.headRaw),
		HeadCID:                 bytes.Clone(candidate.headCID),
		Segments:                segmentSummariesToWire(summariesOfRecord(candidate.snapshot.Segments)),
		InitialContext:          contextToWire(candidate.view.input.SuppliedContext),
		InitialViewDigest:       bytes.Clone(candidate.view.digest[:]),
		Review:                  reviewToWire(review),
		CandidateConfirmation:   bytes.Clone(confirmation[:]),
		ReservedCompletionBytes: 512 << 10,
	}
	encoded, err := encodeAttemptCore(core)
	return core, encoded, err
}

func makeAttemptEvent(
	_ [16]byte,
	ordinal uint32,
	kind string,
	previousDigest, evidence []byte,
	stateDigest [32]byte,
) ([]byte, []byte, error) {
	wire := attemptEventWire{
		Version:        1,
		Ordinal:        ordinal,
		Kind:           kind,
		PreviousDigest: bytes.Clone(previousDigest),
		Evidence:       bytes.Clone(evidence),
		StateDigest:    bytes.Clone(stateDigest[:]),
	}
	body, err := encodeAttemptEvent(wire)
	if err != nil {
		return nil, nil, err
	}
	digest := domainHash("systems.lamb.dottie.publication-attempt-event.v1", body)
	return body, bytes.Clone(digest[:]), nil
}

func (s *Store) checkUnusedAttemptID(ctx context.Context, q queryer, id [16]byte, stage Stage) error {
	var count any
	if err := q.QueryRowContext(ctx, "SELECT COUNT(*) FROM publication_attempts WHERE attempt_id=?", id[:]).
		Scan(&count); err != nil {
		return storageFailure(ctx, stage, err)
	}
	value, ok := rawInt64(count)
	if !ok || value < 0 {
		return classified(ErrSchema, stage, ReasonCorrupt)
	}
	if value != 0 {
		return classified(ErrConsent, stage, ReasonStale)
	}
	return nil
}

func (s *Store) checkAttemptCompletionCapacity(
	ctx context.Context,
	q queryer,
	records []validatedRecord,
	eventLogicalBytes uint64,
	stage Stage,
) error {
	if ^uint64(0)-eventLogicalBytes < 512<<10 {
		return classified(ErrLimit, stage, ReasonCapacity)
	}
	if err := s.checkAcceptedCapacityWithReservation(
		ctx,
		q,
		records,
		eventLogicalBytes+(512<<10),
		nil,
		stage,
	); err != nil {
		return err
	}
	currentCount, err := queryInt64(ctx, q, "SELECT COUNT(*) FROM accepted_records")
	if err != nil {
		return queryReadError(ctx, stage, err)
	}
	reservedCount, err := queryInt64(ctx, q, "SELECT COALESCE(SUM(accepted_records),0) FROM attempt_reservations")
	if err != nil {
		return queryReadError(ctx, stage, err)
	}
	newRecords := map[string]bool{}
	for _, record := range records {
		var exists any
		if err := q.QueryRowContext(ctx, "SELECT EXISTS(SELECT 1 FROM accepted_records WHERE cid=?)", record.ref.CID).
			Scan(&exists); err != nil {
			return storageFailure(ctx, stage, err)
		}
		value, ok := rawInt64(exists)
		if !ok || value < 0 || value > 1 {
			return classified(ErrSchema, stage, ReasonCorrupt)
		}
		if value == 0 {
			newRecords[string(record.ref.CID)] = true
		}
	}
	if currentCount < 0 || reservedCount < 0 ||
		uint64(currentCount)+uint64(len(newRecords))+uint64(reservedCount)+2 > uint64(s.limits.AcceptedRecordCount) {
		return classified(ErrLimit, stage, ReasonCapacity)
	}
	return nil
}

func (s *Store) checkAttemptAdmissionCapacity(ctx context.Context, q queryer) error {
	var countValue, bytesValue any
	if err := q.QueryRowContext(ctx, "SELECT COUNT(*),COALESCE(SUM(logical_bytes),0) FROM publication_attempts").
		Scan(&countValue, &bytesValue); err != nil {
		return storageFailure(ctx, StageAttempt, err)
	}
	count, countOK := rawInt64(countValue)
	used, bytesOK := rawInt64(bytesValue)
	if !countOK || !bytesOK || count < 0 || used < 0 || uint64(count) >= uint64(s.attemptLimits.HistoricalAttempts) ||
		uint64(used) >= s.attemptLimits.MetadataBytes {
		return classified(ErrLimit, StageAttempt, ReasonCapacity)
	}
	var reservedValue any
	if err := q.QueryRowContext(ctx, "SELECT COALESCE(SUM(metadata_bytes),0) FROM attempt_reservations").
		Scan(&reservedValue); err != nil {
		return storageFailure(ctx, StageAttempt, err)
	}
	reserved, ok := rawInt64(reservedValue)
	if !ok || reserved < 0 {
		return classified(ErrSchema, StageAttempt, ReasonCorrupt)
	}
	metadataUsed, valid := checkedAttemptAdd(uint64(used), uint64(reserved))
	if valid {
		metadataUsed, valid = checkedAttemptAdd(metadataUsed, s.attemptReservationSize())
	}
	if !valid || metadataUsed > s.attemptLimits.MetadataBytes {
		return classified(ErrLimit, StageAttempt, ReasonCapacity)
	}
	var evidenceValue any
	if err := q.QueryRowContext(ctx, "SELECT COALESCE(SUM(length(body)+length(digest)),0) FROM attempt_evidence").
		Scan(&evidenceValue); err != nil {
		return storageFailure(ctx, StageAttempt, err)
	}
	evidenceUsed, ok := rawInt64(evidenceValue)
	if !ok || evidenceUsed < 0 {
		return classified(ErrSchema, StageAttempt, ReasonCorrupt)
	}
	evidenceReserved := 3 * (s.attemptLimits.EvidenceSlotBytes + 32)
	evidenceTotal, valid := checkedAttemptAdd(uint64(evidenceUsed), evidenceReserved)
	if !valid || evidenceTotal > s.attemptLimits.EvidenceBytes {
		return classified(ErrLimit, StageAttempt, ReasonCapacity)
	}
	var retainedValue any
	if err := q.QueryRowContext(ctx, "SELECT COUNT(*) FROM retained_publications").Scan(&retainedValue); err != nil {
		return storageFailure(ctx, StageAttempt, err)
	}
	retained, ok := rawInt64(retainedValue)
	if !ok || retained < 0 || uint64(retained) >= uint64(s.attemptLimits.RetainedPublications) {
		return classified(ErrLimit, StageAttempt, ReasonCapacity)
	}
	return nil
}

func (s *Store) currentActiveAttempt(ctx context.Context, q queryer, stage Stage) ([]byte, []byte, bool, error) {
	var idLengthValue, digestLengthValue any
	err := q.QueryRowContext(ctx, "SELECT length(publication_attempts.attempt_id),length(publication_attempts.state_digest) FROM active_publication_attempt JOIN publication_attempts USING(attempt_id) WHERE active_publication_attempt.singleton=1").
		Scan(&idLengthValue, &digestLengthValue)
	if errors.Is(err, sql.ErrNoRows) {
		return nil, nil, false, nil
	}
	if err != nil {
		return nil, nil, false, storageFailure(ctx, stage, err)
	}
	idLength, idLengthOK := rawInt64(idLengthValue)
	digestLength, digestLengthOK := rawInt64(digestLengthValue)
	if !idLengthOK || idLength != 16 || !digestLengthOK || digestLength != 32 {
		return nil, nil, false, classified(ErrSchema, stage, ReasonCorrupt)
	}
	var idValue, digestValue any
	if err := q.QueryRowContext(ctx, "SELECT publication_attempts.attempt_id,publication_attempts.state_digest FROM active_publication_attempt JOIN publication_attempts USING(attempt_id) WHERE active_publication_attempt.singleton=1").
		Scan(&idValue, &digestValue); err != nil {
		return nil, nil, false, storageFailure(ctx, stage, err)
	}
	id, idOK := rawBytes(idValue)
	digest, digestOK := rawBytes(digestValue)
	if !idOK || len(id) != 16 || !digestOK || len(digest) != 32 {
		return nil, nil, false, classified(ErrSchema, stage, ReasonCorrupt)
	}
	return bytes.Clone(id), bytes.Clone(digest), true, nil
}

func (s *Store) expandedPositionToken(
	ctx context.Context,
	q queryer,
	state stateSnapshot,
	stage Stage,
) ([32]byte, error) {
	mutation, err := s.reconcileAttemptMutationRevision(ctx, q, stage)
	if err != nil {
		return [32]byte{}, err
	}
	id, digest, active, err := s.currentActiveAttempt(ctx, q, stage)
	if err != nil {
		return [32]byte{}, err
	}
	if !active {
		id, digest = nil, nil
	}
	token, err := makeAttemptToken(s.databaseID, state, mutation, id, digest, s.limits, s.attemptLimits)
	if err != nil {
		return [32]byte{}, classified(ErrSchema, stage, ReasonCorrupt)
	}
	return token, nil
}

func (s *Store) currentToken(ctx context.Context, q queryer, state stateSnapshot, stage Stage) ([32]byte, error) {
	return s.expandedPositionToken(ctx, q, state, stage)
}

func (s *Store) ActiveAttempt(ctx context.Context) (Attempt, bool, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if err := s.checkContext(ctx, StageAttempt); err != nil {
		return Attempt{}, false, err
	}
	if _, err := s.readState(ctx, s.db, StageAttempt); err != nil {
		return Attempt{}, false, err
	}
	var idLengthValue any
	err := s.db.QueryRowContext(ctx, "SELECT length(attempt_id) FROM active_publication_attempt WHERE singleton=1").
		Scan(&idLengthValue)
	if errors.Is(err, sql.ErrNoRows) {
		return Attempt{}, false, nil
	}
	if err != nil {
		return Attempt{}, false, storageFailure(ctx, StageAttempt, err)
	}
	idLength, lengthOK := rawInt64(idLengthValue)
	if !lengthOK || idLength != 16 {
		return Attempt{}, false, classified(ErrSchema, StageAttempt, ReasonCorrupt)
	}
	var id any
	if err := s.db.QueryRowContext(ctx, "SELECT attempt_id FROM active_publication_attempt WHERE singleton=1").
		Scan(&id); err != nil {
		return Attempt{}, false, storageFailure(ctx, StageAttempt, err)
	}
	bytesID, ok := rawBytes(id)
	if !ok || len(bytesID) != 16 {
		return Attempt{}, false, classified(ErrSchema, StageAttempt, ReasonCorrupt)
	}
	var attemptID [16]byte
	copy(attemptID[:], bytesID)
	attempt, err := s.loadStoredAttempt(ctx, s.db, attemptID, StageAttempt)
	if err != nil {
		return Attempt{}, false, err
	}
	projected := projectAttempt(
		attempt.core,
		attempt.lifecycle,
		attempt.outcome,
		attempt.blocked,
		attempt.mutationRevision,
		AvailabilityUnchecked,
	)
	copy(projected.StateDigest[:], attempt.stateDigest)
	return projected, true, nil
}

func (s *Store) LoadAttempt(ctx context.Context, id [16]byte) (Attempt, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if err := s.checkContext(ctx, StageAttempt); err != nil {
		return Attempt{}, err
	}
	if _, err := s.readState(ctx, s.db, StageAttempt); err != nil {
		return Attempt{}, err
	}
	stored, err := s.loadStoredAttempt(ctx, s.db, id, StageAttempt)
	if err != nil {
		return Attempt{}, err
	}
	projected := projectAttempt(
		stored.core,
		stored.lifecycle,
		stored.outcome,
		stored.blocked,
		stored.mutationRevision,
		AvailabilityUnchecked,
	)
	copy(projected.StateDigest[:], stored.stateDigest)
	return projected, nil
}

func (s *Store) AttemptHistory(ctx context.Context, cursor [16]byte, limit uint32) (AttemptPage, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if err := s.checkContext(ctx, StageHistory); err != nil {
		return AttemptPage{}, err
	}
	if limit == 0 || limit > s.attemptLimits.HistoryPageEntries {
		return AttemptPage{}, classified(ErrInvalid, StageHistory, ReasonLimits)
	}
	if _, err := s.readState(ctx, s.db, StageHistory); err != nil {
		return AttemptPage{}, err
	}
	var afterOrder int64
	if !allZero(cursor[:]) {
		var value any
		if err := s.db.QueryRowContext(ctx, "SELECT created_order FROM publication_attempts WHERE attempt_id=?", cursor[:]).
			Scan(&value); err != nil {
			return AttemptPage{}, classified(ErrInvalid, StageHistory, ReasonRecordSet)
		}
		var ok bool
		afterOrder, ok = rawInt64(value)
		if !ok || afterOrder < 0 {
			return AttemptPage{}, classified(ErrSchema, StageHistory, ReasonCorrupt)
		}
	}
	rows, err := s.db.QueryContext(
		ctx,
		"SELECT substr(attempt_id,1,17),length(attempt_id),created_order FROM publication_attempts WHERE created_order>? ORDER BY created_order,attempt_id LIMIT ?",
		afterOrder,
		limit+1,
	)
	if err != nil {
		return AttemptPage{}, storageFailure(ctx, StageHistory, err)
	}
	defer rows.Close()
	page := AttemptPage{Attempts: make([]Attempt, 0, limit)}
	var pageBytes uint64
	for rows.Next() {
		var idValue, idLengthValue, orderValue any
		if err := rows.Scan(&idValue, &idLengthValue, &orderValue); err != nil {
			return AttemptPage{}, storageFailure(ctx, StageHistory, err)
		}
		id, idOK := rawBytes(idValue)
		idLength, idLengthOK := rawInt64(idLengthValue)
		order, orderOK := rawInt64(orderValue)
		if !idOK || !idLengthOK || idLength != 16 || len(id) != 16 || !orderOK || order < 0 {
			return AttemptPage{}, classified(ErrSchema, StageHistory, ReasonCorrupt)
		}
		if len(page.Attempts) >= int(limit) {
			page.HasMore = true
			break
		}
		var attemptID [16]byte
		copy(attemptID[:], id)
		stored, err := s.loadStoredAttempt(ctx, s.db, attemptID, StageHistory)
		if err != nil {
			return AttemptPage{}, err
		}
		attempt := projectAttempt(
			stored.core,
			stored.lifecycle,
			stored.outcome,
			stored.blocked,
			stored.mutationRevision,
			AvailabilityUnchecked,
		)
		copy(attempt.StateDigest[:], stored.stateDigest)
		encoded, err := canonicalJSON(attempt)
		if err != nil || uint64(len(encoded)) > s.attemptLimits.HistoryPageBytes {
			return AttemptPage{}, classified(ErrLimit, StageHistory, ReasonCapacity)
		}
		evidenceRows, err := s.db.QueryContext(
			ctx,
			"SELECT role,body FROM attempt_evidence WHERE attempt_id=? ORDER BY role",
			attemptID[:],
		)
		if err != nil {
			return AttemptPage{}, storageFailure(ctx, StageHistory, err)
		}
		entryEvidence := make([]AttemptEvidence, 0)
		entryBytes := uint64(len(encoded))
		for evidenceRows.Next() {
			var roleValue, bodyValue any
			if err := evidenceRows.Scan(&roleValue, &bodyValue); err != nil {
				_ = evidenceRows.Close()
				return AttemptPage{}, storageFailure(ctx, StageHistory, err)
			}
			role, roleOK := roleValue.(string)
			body, bodyOK := rawBytes(bodyValue)
			if !roleOK || !bodyOK {
				_ = evidenceRows.Close()
				return AttemptPage{}, classified(ErrSchema, StageHistory, ReasonCorrupt)
			}
			entryEvidence = append(
				entryEvidence,
				AttemptEvidence{AttemptID: attemptID, Role: role, Evidence: bytes.Clone(body)},
			)
			entryBytes += uint64(len(body) + 32)
		}
		if err := evidenceRows.Err(); err != nil {
			_ = evidenceRows.Close()
			return AttemptPage{}, storageFailure(ctx, StageHistory, err)
		}
		if err := evidenceRows.Close(); err != nil {
			return AttemptPage{}, storageFailure(ctx, StageHistory, err)
		}
		var dispatchLengthValue any
		if err := s.db.QueryRowContext(ctx, "SELECT length(body) FROM attempt_events WHERE attempt_id=? AND kind='may-have-submitted'", attemptID[:]).
			Scan(&dispatchLengthValue); err == nil {
			dispatchLength, ok := rawInt64(dispatchLengthValue)
			if !ok || dispatchLength <= 0 || uint64(dispatchLength) > s.attemptLimits.EventBytes {
				return AttemptPage{}, classified(ErrSchema, StageHistory, ReasonCorrupt)
			}
			var dispatchValue any
			if err := s.db.QueryRowContext(ctx, "SELECT body FROM attempt_events WHERE attempt_id=? AND kind='may-have-submitted'", attemptID[:]).
				Scan(&dispatchValue); err != nil {
				return AttemptPage{}, storageFailure(ctx, StageHistory, err)
			}
			dispatchBody, ok := rawBytes(dispatchValue)
			var event attemptEventWire
			if !ok || strictJSON(dispatchBody, &event) != nil || len(event.Evidence) == 0 {
				return AttemptPage{}, classified(ErrSchema, StageHistory, ReasonCorrupt)
			}
			entryEvidence = append(
				entryEvidence,
				AttemptEvidence{AttemptID: attemptID, Role: "submission", Evidence: bytes.Clone(event.Evidence)},
			)
			entryBytes += uint64(len(event.Evidence) + 32)
		} else if !errors.Is(
			err,
			sql.ErrNoRows,
		) {
			return AttemptPage{}, storageFailure(ctx, StageHistory, err)
		}
		if pageBytes+entryBytes > s.attemptLimits.HistoryPageBytes {
			if len(page.Attempts) == 0 {
				return AttemptPage{}, classified(ErrLimit, StageHistory, ReasonCapacity)
			}
			page.HasMore = true
			break
		}
		pageBytes += entryBytes
		page.Attempts = append(page.Attempts, attempt)
		page.Evidence = append(page.Evidence, entryEvidence...)
		page.NextID = attemptID
	}
	if err := rows.Err(); err != nil {
		return AttemptPage{}, storageFailure(ctx, StageHistory, err)
	}
	return page, nil
}

func (s *Store) ReadCandidate(ctx context.Context, id [16]byte) (CandidateMaterial, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if err := s.checkContext(ctx, StageCustody); err != nil {
		return CandidateMaterial{}, err
	}
	if _, err := s.readState(ctx, s.db, StageCustody); err != nil {
		return CandidateMaterial{}, err
	}
	stored, err := s.loadStoredAttempt(ctx, s.db, id, StageCustody)
	if err != nil {
		return CandidateMaterial{}, err
	}
	return s.readCandidateUnlocked(ctx, stored, StageCustody)
}

func classifyCandidateDirectory(err error, stage Stage) error {
	if errors.Is(err, unix.ENOENT) {
		return classified(ErrStorage, stage, ReasonCandidateMissing)
	}
	if errors.Is(err, unix.ELOOP) || errors.Is(err, unix.ENOTDIR) {
		return classified(ErrStorage, stage, ReasonCandidateUnsafe)
	}
	return classified(ErrStorage, stage, ReasonIO)
}

func classifyCandidateRead(err error, stage Stage) error {
	if errors.Is(err, unix.ENOENT) {
		return classified(ErrStorage, stage, ReasonCandidateMissing)
	}
	if errors.Is(err, errUnsafePayloadObject) || errors.Is(err, unix.ELOOP) {
		return classified(ErrStorage, stage, ReasonCandidateUnsafe)
	}
	if errors.Is(err, errCorruptPayloadObject) || errors.Is(err, io.ErrUnexpectedEOF) {
		return classified(ErrStorage, stage, ReasonCandidateCorrupt)
	}
	return classified(ErrStorage, stage, ReasonIO)
}

func projectAttempt(
	core attemptCoreWire,
	lifecycle AttemptLifecycle,
	outcome AttemptOutcome,
	blocked string,
	mutation uint64,
	availability AttemptAvailability,
) Attempt {
	var id [16]byte
	copy(id[:], core.AttemptID)
	var floor *Floor
	if core.CapturedFloor != nil {
		decoded, err := floorFromWire(*core.CapturedFloor)
		if err == nil {
			floor = &decoded
		}
	}
	snapshot, _ := publication.DecodeSnapshot(core.SnapshotRecord)
	return Attempt{
		ID:                 id,
		Kind:               AttemptKind(core.Kind),
		Lifecycle:          lifecycle,
		Outcome:            outcome,
		Blocked:            blocked,
		Sequence:           snapshot.PublicationSeq,
		SnapshotKey:        core.SnapshotKey,
		SnapshotRecordCID:  bytes.Clone(core.SnapshotCID),
		HeadRecordCID:      bytes.Clone(core.HeadCID),
		Segments:           summariesOfRecord(snapshot.Segments),
		CapturedFloor:      floor,
		CapturedRevision:   core.CapturedRevision,
		CapturedGeneration: core.CapturedGeneration,
		MutationRevision:   mutation,
		Availability:       availability,
	}
}

func rawNullableInt64(value any) (int64, bool) {
	if value == nil {
		return 0, true
	}
	return rawInt64(value)
}

func (s *Store) loadStoredAttempt(ctx context.Context, q queryer, id [16]byte, stage Stage) (storedAttempt, error) {
	var coreLengthValue, digestLengthValue, lifecycleLengthValue, outcomeLengthValue, blockedLengthValue, terminalLengthValue, retirementLengthValue any
	err := q.QueryRowContext(ctx, "SELECT length(core),length(state_digest),length(lifecycle),length(outcome),length(blocked),length(terminal_evidence),length(retirement_evidence) FROM publication_attempts WHERE attempt_id=?", id[:]).
		Scan(&coreLengthValue, &digestLengthValue, &lifecycleLengthValue, &outcomeLengthValue, &blockedLengthValue, &terminalLengthValue, &retirementLengthValue)
	if errors.Is(err, sql.ErrNoRows) {
		return storedAttempt{}, classified(ErrInvalid, stage, ReasonRecordSet)
	}
	if err != nil {
		return storedAttempt{}, storageFailure(ctx, stage, err)
	}
	coreLength, coreLengthOK := rawInt64(coreLengthValue)
	digestLength, digestLengthOK := rawInt64(digestLengthValue)
	lifecycleLength, lifecycleLengthOK := rawInt64(lifecycleLengthValue)
	outcomeLength, outcomeLengthOK := rawInt64(outcomeLengthValue)
	blockedLength, blockedLengthOK := rawInt64(blockedLengthValue)
	terminalLength, terminalLengthOK := rawNullableInt64(terminalLengthValue)
	retirementLength, retirementLengthOK := rawNullableInt64(retirementLengthValue)
	if !coreLengthOK || !digestLengthOK || !lifecycleLengthOK || !outcomeLengthOK || !blockedLengthOK ||
		!terminalLengthOK ||
		!retirementLengthOK ||
		coreLength <= 0 ||
		uint64(coreLength) > s.attemptLimits.CoreBytes ||
		digestLength != 32 ||
		lifecycleLength <= 0 ||
		lifecycleLength > 64 ||
		outcomeLength <= 0 ||
		outcomeLength > 64 ||
		blockedLength < 0 ||
		blockedLength > 64 ||
		terminalLength < 0 ||
		uint64(terminalLength) > s.attemptLimits.EvidenceSlotBytes ||
		retirementLength < 0 ||
		uint64(retirementLength) > s.attemptLimits.EvidenceSlotBytes {
		return storedAttempt{}, classified(ErrSchema, stage, ReasonCorrupt)
	}
	var coreValue, stateValue, lifecycleValue, outcomeValue, blockedValue, mutationValue, orderValue, logicalValue, terminalValue, retirementValue any
	err = q.QueryRowContext(ctx, "SELECT core,state_digest,lifecycle,outcome,blocked,mutation_revision,created_order,logical_bytes,terminal_evidence,retirement_evidence FROM publication_attempts WHERE attempt_id=?", id[:]).
		Scan(&coreValue, &stateValue, &lifecycleValue, &outcomeValue, &blockedValue, &mutationValue, &orderValue, &logicalValue, &terminalValue, &retirementValue)
	if err != nil {
		return storedAttempt{}, storageFailure(ctx, stage, err)
	}
	coreBytes, coreOK := rawBytes(coreValue)
	stateDigest, digestOK := rawBytes(stateValue)
	lifecycleText, lifecycleOK := lifecycleValue.(string)
	outcomeText, outcomeOK := outcomeValue.(string)
	blocked, blockedOK := blockedValue.(string)
	mutation, mutationOK := rawInt64(mutationValue)
	order, orderOK := rawInt64(orderValue)
	logicalBytes, logicalOK := rawInt64(logicalValue)
	terminal, terminalOK := rawNullableBytes(terminalValue)
	retirement, retirementOK := rawNullableBytes(retirementValue)
	if !coreOK || !digestOK || !lifecycleOK || !outcomeOK || !blockedOK || !mutationOK || !orderOK || !logicalOK ||
		!terminalOK ||
		!retirementOK ||
		len(stateDigest) != 32 ||
		mutation <= 0 ||
		order <= 0 ||
		mutation < order ||
		logicalBytes < 0 {
		return storedAttempt{}, classified(ErrSchema, stage, ReasonCorrupt)
	}
	core, err := decodeAttemptCore(coreBytes)
	if err != nil || !bytes.Equal(core.AttemptID, id[:]) || !bytes.Equal(core.DatabaseID, s.databaseID[:]) {
		return storedAttempt{}, classified(ErrSchema, stage, ReasonCorrupt)
	}
	lifecycle := AttemptLifecycle(lifecycleText)
	outcome := AttemptOutcome(outcomeText)
	if !validLifecycle(lifecycle) || !validOutcome(outcome) || (blocked != "" && blocked != "blocked-floor-replaced") ||
		((lifecycle == AttemptPrepared || lifecycle == AttemptUploadStarted) && outcome != OutcomeNotSubmitted) ||
		(lifecycle == AttemptRetiredSuccess && outcome != OutcomeCurrent) ||
		(lifecycle == AttemptRetiredAbandoned && outcome == OutcomeUnresolved) {
		return storedAttempt{}, classified(ErrSchema, stage, ReasonCorrupt)
	}
	calculated, err := makeAttemptStateDigest(
		coreBytes,
		lifecycle,
		outcome,
		blocked,
		uint64(mutation),
		terminal,
		retirement,
	)
	if err != nil || !bytes.Equal(calculated[:], stateDigest) {
		return storedAttempt{}, classified(ErrSchema, stage, ReasonCorrupt)
	}
	if err := validateStoredAttemptCore(core, s.binding, s.limits, s.attemptLimits, s.databaseID); err != nil {
		return storedAttempt{}, classified(ErrSchema, stage, ReasonCorrupt)
	}
	return storedAttempt{
		core:             core,
		coreBytes:        bytes.Clone(coreBytes),
		lifecycle:        lifecycle,
		outcome:          outcome,
		blocked:          blocked,
		stateDigest:      bytes.Clone(stateDigest),
		mutationRevision: uint64(mutation),
		createdOrder:     uint64(order),
		logicalBytes:     uint64(logicalBytes),
		terminal:         bytes.Clone(terminal),
		retirement:       bytes.Clone(retirement),
	}, nil
}

func (s *Store) reconcileAttemptMutationRevision(ctx context.Context, q queryer, stage Stage) (uint64, error) {
	value, err := readValueBounded(ctx, q, "attempt_mutation_revision", 8)
	if err != nil || len(value) != 8 {
		return 0, classified(ErrSchema, stage, ReasonCorrupt)
	}
	revision := binary.BigEndian.Uint64(value)
	if revision > math.MaxInt64 {
		return 0, classified(ErrSchema, stage, ReasonCorrupt)
	}
	return revision, nil
}
