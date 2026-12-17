package publicationstate

import (
	"bytes"
	"context"
	"database/sql"
	"errors"

	"github.com/lamb-systems/dottie/internal/publication"
)

func validateStoredAttemptCore(
	core attemptCoreWire,
	binding Binding,
	limits Limits,
	attemptLimits AttemptLimits,
	databaseID [32]byte,
) error {
	if !attemptCoreBelongsToStore(core, binding, databaseID) {
		return errors.New("core")
	}
	snapshot, err := publication.DecodeSnapshot(core.SnapshotRecord)
	if err != nil || snapshot.Vault != binding.Vault || snapshot.PublicationSeq >= ordinaryPublicationLimit ||
		!bytes.Equal(snapshot.PublicationID[:], core.AttemptID) {
		return errors.New("snapshot")
	}
	if err := checkAttemptCorePayload(core); err != nil {
		return err
	}
	if err := validateAttemptCorePayload(core, snapshot, attemptLimits); err != nil {
		return err
	}
	initialContext, err := contextFromWire(core.InitialContext)
	if err != nil || validateContext(initialContext, binding, limits) != nil {
		return errors.New("initial context")
	}
	if key, err := publication.SequenceKey(snapshot.PublicationSeq); err != nil || key != core.SnapshotKey {
		return errors.New("key")
	}
	snapshotCID, err := publication.RecordCID(core.SnapshotRecord)
	if err != nil || !bytes.Equal(snapshotCID, core.SnapshotCID) {
		return errors.New("snapshot cid")
	}
	head, err := publication.DecodeHead(core.HeadRecord)
	if err != nil || head.Vault != binding.Vault || !bytes.Equal(head.SnapshotCID, core.SnapshotCID) ||
		head.PublicationSeq != snapshot.PublicationSeq ||
		publication.VerifyHeadBinding(core.HeadRecord, core.SnapshotRecord, core.SnapshotKey) != nil {
		return errors.New("head")
	}
	headCID, err := publication.RecordCID(core.HeadRecord)
	if err != nil || !bytes.Equal(headCID, core.HeadCID) {
		return errors.New("head cid")
	}
	if core.Kind == string(AttemptGenesis) {
		if !genesisCoreIsBare(core, snapshot) {
			return errors.New("genesis")
		}
	} else if core.Kind == string(AttemptSuccessor) {
		if !successorCoreCarriesPredecessor(core) {
			return errors.New("successor")
		}
		floor, err := floorFromWire(*core.CapturedFloor)
		if err != nil || !capturedFloorMatchesCore(floor, core, snapshot, binding, databaseID) {
			return errors.New("predecessor")
		}
		if err := publication.VerifySuccessor(
			core.PredecessorRecord,
			core.SnapshotRecord,
			core.SnapshotKey,
		); err != nil {
			return errors.New("successor record")
		}
		predecessorCID, err := publication.RecordCID(core.PredecessorRecord)
		if err != nil || !bytes.Equal(predecessorCID, core.PredecessorCID) {
			return errors.New("predecessor cid")
		}
	} else {
		return errors.New("kind")
	}
	return nil
}

func validateAttemptCorePayload(
	core attemptCoreWire,
	snapshot publication.SnapshotRecord,
	attemptLimits AttemptLimits,
) error {
	if attemptCoreVersion(snapshot) != core.Version {
		return errors.New("payload form")
	}
	segments, err := segmentSummariesFromWire(core.Segments)
	if err != nil || !sameSegmentSummaries(segments, summariesOfRecord(snapshot.Segments)) {
		return errors.New("payload form")
	}
	for _, summary := range segments {
		if summary.BlobSize > publication.MaxBlobBytes {
			return errors.New("payload form")
		}
		if summary.Form == PayloadFormFileSet {
			if err := validateSegmentMaterialLimits(summary, attemptLimits); err != nil {
				return err
			}
		}
	}
	return nil
}

func (s *Store) checkAttemptGraph(ctx context.Context, q queryer, stage Stage) error {
	var activeCountValue, attemptsCountValue, metadataValue, evidenceValue, retainedValue, payloadValue any
	for query, destination := range map[string]*any{
		"SELECT COUNT(*) FROM active_publication_attempt":                           &activeCountValue,
		"SELECT COUNT(*) FROM publication_attempts":                                 &attemptsCountValue,
		"SELECT COALESCE(SUM(logical_bytes),0) FROM publication_attempts":           &metadataValue,
		"SELECT COALESCE(SUM(length(body)+length(digest)),0) FROM attempt_evidence": &evidenceValue,
		"SELECT COUNT(*) FROM retained_publications":                                &retainedValue,
		"SELECT COUNT(*) FROM payload_objects":                                      &payloadValue,
	} {
		if err := q.QueryRowContext(ctx, query).Scan(destination); err != nil {
			return storageFailure(ctx, stage, err)
		}
	}
	activeCount, activeOK := rawInt64(activeCountValue)
	attemptCount, attemptOK := rawInt64(attemptsCountValue)
	metadataBytes, metadataOK := rawInt64(metadataValue)
	evidenceBytes, evidenceOK := rawInt64(evidenceValue)
	retainedCount, retainedOK := rawInt64(retainedValue)
	payloadCount, payloadOK := rawInt64(payloadValue)
	if !activeOK || !attemptOK || !metadataOK || !evidenceOK || !retainedOK || !payloadOK || activeCount < 0 ||
		attemptCount < 0 ||
		metadataBytes < 0 ||
		evidenceBytes < 0 ||
		retainedCount < 0 ||
		payloadCount < 0 ||
		uint64(activeCount) > uint64(s.attemptLimits.ActiveAttempts) ||
		uint64(attemptCount) > uint64(s.attemptLimits.HistoricalAttempts) ||
		uint64(metadataBytes) > s.attemptLimits.MetadataBytes ||
		uint64(evidenceBytes) > s.attemptLimits.EvidenceBytes ||
		uint64(retainedCount) > uint64(s.attemptLimits.RetainedPublications) ||
		uint64(payloadCount) > uint64(s.attemptLimits.ManagedObjects) {
		return classified(ErrSchema, stage, ReasonCorrupt)
	}
	mutation, err := s.reconcileAttemptMutationRevision(ctx, q, stage)
	if err != nil {
		return err
	}
	catalogRows, err := q.QueryContext(
		ctx,
		"SELECT substr(blob_cid,1,129),length(blob_cid),size,substr(basename,1,73),length(basename),logical_bytes FROM payload_objects",
	)
	if err != nil {
		return storageFailure(ctx, stage, err)
	}
	var cataloguedBytes uint64
	for catalogRows.Next() {
		var cidValue, cidLengthValue, sizeValue, nameValue, nameLengthValue, logicalValue any
		if err := catalogRows.Scan(
			&cidValue,
			&cidLengthValue,
			&sizeValue,
			&nameValue,
			&nameLengthValue,
			&logicalValue,
		); err != nil {
			_ = catalogRows.Close()
			return storageFailure(ctx, stage, err)
		}
		blobCID, cidOK := rawBytes(cidValue)
		cidLength, cidLengthOK := rawInt64(cidLengthValue)
		size, sizeOK := rawInt64(sizeValue)
		name, nameOK := nameValue.(string)
		nameLength, nameLengthOK := rawInt64(nameLengthValue)
		logical, logicalOK := rawInt64(logicalValue)
		wantedName, nameErr := payloadBasenameFromCID(blobCID)
		if !cidOK || !cidLengthOK || cidLength <= 0 || cidLength > publication.MaxCIDBytes ||
			int64(len(blobCID)) != cidLength ||
			!sizeOK ||
			size <= 0 ||
			uint64(size) > publication.MaxBlobBytes ||
			!nameOK ||
			!nameLengthOK ||
			nameLength != 72 ||
			int64(len(name)) != nameLength ||
			!logicalOK ||
			logical != size ||
			nameErr != nil ||
			wantedName != name {
			_ = catalogRows.Close()
			return classified(ErrSchema, stage, ReasonCorrupt)
		}
		cataloguedBytes += uint64(size)
	}
	if err := catalogRows.Err(); err != nil {
		_ = catalogRows.Close()
		return storageFailure(ctx, stage, err)
	}
	if err := catalogRows.Close(); err != nil {
		return storageFailure(ctx, stage, err)
	}
	if cataloguedBytes > s.attemptLimits.CustodyBytes {
		return classified(ErrSchema, stage, ReasonCorrupt)
	}
	rows, err := q.QueryContext(
		ctx,
		"SELECT substr(attempt_id,1,17),length(attempt_id) FROM publication_attempts ORDER BY created_order,attempt_id",
	)
	if err != nil {
		return storageFailure(ctx, stage, err)
	}
	attempts := make(map[[16]byte]storedAttempt)
	for rows.Next() {
		var idValue, idLengthValue any
		if err := rows.Scan(&idValue, &idLengthValue); err != nil {
			_ = rows.Close()
			return storageFailure(ctx, stage, err)
		}
		idBytes, valid := rawBytes(idValue)
		idLength, lengthValid := rawInt64(idLengthValue)
		if !valid || !lengthValid || idLength != 16 || len(idBytes) != 16 {
			_ = rows.Close()
			return classified(ErrSchema, stage, ReasonCorrupt)
		}
		var id [16]byte
		copy(id[:], idBytes)
		stored, err := s.loadStoredAttempt(ctx, q, id, stage)
		if err != nil || uint64(len(stored.coreBytes)) > s.attemptLimits.CoreBytes ||
			stored.mutationRevision > mutation {
			_ = rows.Close()
			if err != nil {
				return err
			}
			return classified(ErrSchema, stage, ReasonCorrupt)
		}
		if err := s.validateAttemptJournal(ctx, q, stored, stage); err != nil {
			_ = rows.Close()
			return err
		}
		attempts[id] = stored
	}
	if err := rows.Err(); err != nil {
		_ = rows.Close()
		return storageFailure(ctx, stage, err)
	}
	if err := rows.Close(); err != nil {
		return storageFailure(ctx, stage, err)
	}
	var activeIDValue, activeIDLengthValue any
	activeErr := q.QueryRowContext(ctx, "SELECT substr(attempt_id,1,17),length(attempt_id) FROM active_publication_attempt WHERE singleton=1").
		Scan(&activeIDValue, &activeIDLengthValue)
	var activeID [16]byte
	if activeCount == 0 {
		if !errors.Is(activeErr, sql.ErrNoRows) {
			return classified(ErrSchema, stage, ReasonCorrupt)
		}
	} else {
		if activeErr != nil {
			return classified(ErrSchema, stage, ReasonCorrupt)
		}
		idBytes, ok := rawBytes(activeIDValue)
		idLength, lengthOK := rawInt64(activeIDLengthValue)
		if !ok || !lengthOK || idLength != 16 || len(idBytes) != 16 {
			return classified(ErrSchema, stage, ReasonCorrupt)
		}
		copy(activeID[:], idBytes)
	}
	var nonretired int
	for id, attempt := range attempts {
		var refCount, reservationCount, retainedRows int64
		if err := q.QueryRowContext(ctx, "SELECT COUNT(*) FROM attempt_payload_refs WHERE attempt_id=?", id[:]).
			Scan(&refCount); err != nil {
			return storageFailure(ctx, stage, err)
		}
		if err := q.QueryRowContext(ctx, "SELECT COUNT(*) FROM attempt_reservations WHERE attempt_id=?", id[:]).
			Scan(&reservationCount); err != nil {
			return storageFailure(ctx, stage, err)
		}
		if err := q.QueryRowContext(ctx, "SELECT COUNT(*) FROM retained_publications WHERE attempt_id=?", id[:]).
			Scan(&retainedRows); err != nil {
			return storageFailure(ctx, stage, err)
		}
		active := attempt.lifecycle != AttemptRetiredAbandoned && attempt.lifecycle != AttemptRetiredSuccess
		if active {
			nonretired++
			segments, err := segmentSummariesFromWire(attempt.core.Segments)
			if err != nil {
				return classified(ErrSchema, stage, ReasonCorrupt)
			}
			wantedRefCount := int64(0)
			for _, summary := range segments {
				if summary.Form == PayloadFormPacked {
					wantedRefCount++
				}
			}
			if activeCount != 1 || id != activeID || refCount != wantedRefCount || reservationCount != 1 ||
				retainedRows != 0 {
				return classified(ErrSchema, stage, ReasonCorrupt)
			}
			if err := s.validateAttemptPayloadReference(ctx, q, attempt, stage); err != nil {
				return err
			}
		} else if refCount != 0 || reservationCount != 0 {
			return classified(ErrSchema, stage, ReasonCorrupt)
		}
		if attempt.lifecycle == AttemptRetiredSuccess {
			if attempt.outcome != OutcomeCurrent || retainedRows != 1 {
				return classified(ErrSchema, stage, ReasonCorrupt)
			}
			if err := s.validateRetainedPublication(ctx, q, attempt, stage); err != nil {
				return err
			}
		} else if retainedRows != 0 {
			return classified(ErrSchema, stage, ReasonCorrupt)
		}
	}
	if nonretired != int(activeCount) {
		return classified(ErrSchema, stage, ReasonCorrupt)
	}
	reservationRows, err := q.QueryContext(
		ctx,
		"SELECT substr(attempt_id,1,17),length(attempt_id),metadata_bytes,accepted_bytes,accepted_records,accepted_events,retained_points FROM attempt_reservations",
	)
	if err != nil {
		return storageFailure(ctx, stage, err)
	}
	reservationCount := 0
	for reservationRows.Next() {
		var idValue, idLengthValue, metadataValue, acceptedBytesValue, acceptedRecordsValue, acceptedEventsValue, retainedValue any
		if err := reservationRows.Scan(
			&idValue,
			&idLengthValue,
			&metadataValue,
			&acceptedBytesValue,
			&acceptedRecordsValue,
			&acceptedEventsValue,
			&retainedValue,
		); err != nil {
			_ = reservationRows.Close()
			return storageFailure(ctx, stage, err)
		}
		id, idOK := rawBytes(idValue)
		idLength, idLengthOK := rawInt64(idLengthValue)
		metadata, metadataOK := rawInt64(metadataValue)
		acceptedBytes, acceptedBytesOK := rawInt64(acceptedBytesValue)
		acceptedRecords, acceptedRecordsOK := rawInt64(acceptedRecordsValue)
		acceptedEvents, acceptedEventsOK := rawInt64(acceptedEventsValue)
		retained, retainedOK := rawInt64(retainedValue)
		activeAttempt, activeExists := attempts[activeID]
		wantAcceptedBytes, wantAcceptedRecords, wantAcceptedEvents, wantRetained := int64(
			512<<10,
		), int64(
			2,
		), int64(
			1,
		), int64(
			1,
		)
		if activeExists && activeAttempt.blocked == "blocked-floor-replaced" {
			wantAcceptedBytes, wantAcceptedRecords, wantAcceptedEvents, wantRetained = 0, 0, 0, 0
		}
		if !idOK || !idLengthOK || idLength != 16 || len(id) != 16 || !metadataOK || !acceptedBytesOK ||
			!acceptedRecordsOK ||
			!acceptedEventsOK ||
			!retainedOK ||
			metadata < 0 ||
			acceptedBytes < 0 ||
			acceptedRecords < 0 ||
			acceptedEvents < 0 ||
			retained < 0 ||
			activeCount != 1 ||
			!bytes.Equal(id, activeID[:]) ||
			uint64(metadata) != s.attemptReservationSize() ||
			acceptedBytes != wantAcceptedBytes ||
			acceptedRecords != wantAcceptedRecords ||
			acceptedEvents != wantAcceptedEvents ||
			retained != wantRetained {
			_ = reservationRows.Close()
			return classified(ErrSchema, stage, ReasonCorrupt)
		}
		reservationCount++
	}
	if err := reservationRows.Err(); err != nil {
		_ = reservationRows.Close()
		return storageFailure(ctx, stage, err)
	}
	if err := reservationRows.Close(); err != nil {
		return storageFailure(ctx, stage, err)
	}
	if reservationCount != int(activeCount) {
		return classified(ErrSchema, stage, ReasonCorrupt)
	}
	var pendingCount int64
	if err := q.QueryRowContext(ctx, "SELECT COUNT(*) FROM pending_genesis").Scan(&pendingCount); err != nil {
		return storageFailure(ctx, stage, err)
	}
	if activeCount == 0 {
		if pendingCount != 0 {
			return classified(ErrSchema, stage, ReasonCorrupt)
		}
	} else {
		active := attempts[activeID]
		if active.core.Kind == string(AttemptGenesis) {
			var pendingIDValue, pendingIDLengthValue, vaultValue, vaultLengthValue any
			if pendingCount != 1 ||
				q.QueryRowContext(ctx, "SELECT substr(attempt_id,1,17),length(attempt_id),substr(vault,1,33),length(vault) FROM pending_genesis WHERE singleton=1").
					Scan(&pendingIDValue, &pendingIDLengthValue, &vaultValue, &vaultLengthValue) !=
					nil {
				return classified(ErrSchema, stage, ReasonCorrupt)
			}
			pendingID, idOK := rawBytes(pendingIDValue)
			pendingIDLength, pendingLengthOK := rawInt64(pendingIDLengthValue)
			vault, vaultOK := rawBytes(vaultValue)
			vaultLength, vaultLengthOK := rawInt64(vaultLengthValue)
			if !idOK || !pendingLengthOK || pendingIDLength != 16 || !bytes.Equal(pendingID, activeID[:]) || !vaultOK ||
				!vaultLengthOK ||
				vaultLength != 32 ||
				!bytes.Equal(vault, s.binding.Vault[:]) {
				return classified(ErrSchema, stage, ReasonCorrupt)
			}
		} else if pendingCount != 0 {
			return classified(ErrSchema, stage, ReasonCorrupt)
		}
	}
	var foreignRows *sql.Rows
	foreignRows, err = q.QueryContext(ctx, "PRAGMA foreign_key_check")
	if err != nil {
		return storageFailure(ctx, stage, err)
	}
	if foreignRows.Next() {
		_ = foreignRows.Close()
		return classified(ErrSchema, stage, ReasonCorrupt)
	}
	if err := foreignRows.Err(); err != nil {
		_ = foreignRows.Close()
		return storageFailure(ctx, stage, err)
	}
	if err := foreignRows.Close(); err != nil {
		return storageFailure(ctx, stage, err)
	}
	return nil
}

type attemptEventMeta struct {
	ordinal uint32
	kind    string
}

func (s *Store) validateAttemptJournal(ctx context.Context, q queryer, attempt storedAttempt, stage Stage) error {
	rows, err := q.QueryContext(
		ctx,
		"SELECT ordinal,substr(kind,1,65),length(kind),length(body),length(digest) FROM attempt_events WHERE attempt_id=? ORDER BY ordinal LIMIT ?",
		attempt.core.AttemptID,
		s.attemptLimits.LifecycleEvents+1,
	)
	if err != nil {
		return storageFailure(ctx, stage, err)
	}
	events := make([]attemptEventMeta, 0, s.attemptLimits.LifecycleEvents)
	var expectedOrdinal int64 = 1
	for rows.Next() {
		var ordinalValue, kindValue, kindLengthValue, bodyLengthValue, digestLengthValue any
		if err := rows.Scan(
			&ordinalValue,
			&kindValue,
			&kindLengthValue,
			&bodyLengthValue,
			&digestLengthValue,
		); err != nil {
			_ = rows.Close()
			return storageFailure(ctx, stage, err)
		}
		ordinal, ordinalOK := rawInt64(ordinalValue)
		kind, kindOK := kindValue.(string)
		kindLength, kindLengthOK := rawInt64(kindLengthValue)
		bodyLength, bodyLengthOK := rawInt64(bodyLengthValue)
		digestLength, digestLengthOK := rawInt64(digestLengthValue)
		if !ordinalOK || ordinal != expectedOrdinal || !kindOK || !kindLengthOK || kindLength <= 0 || kindLength > 64 ||
			!validAttemptEventKind(kind) ||
			!bodyLengthOK ||
			bodyLength <= 0 ||
			uint64(bodyLength) > s.attemptLimits.EventBytes ||
			!digestLengthOK ||
			digestLength != 32 ||
			uint32(len(events)) >= s.attemptLimits.LifecycleEvents {
			_ = rows.Close()
			return classified(ErrSchema, stage, ReasonCorrupt)
		}
		events = append(events, attemptEventMeta{ordinal: uint32(ordinal), kind: kind})
		expectedOrdinal++
	}
	if err := rows.Err(); err != nil {
		_ = rows.Close()
		return storageFailure(ctx, stage, err)
	}
	if err := rows.Close(); err != nil {
		return storageFailure(ctx, stage, err)
	}
	var previous []byte
	var eventBytes uint64
	kinds := make([]string, 0, len(events))
	for _, metadata := range events {
		var bodyValue, digestValue any
		if err := q.QueryRowContext(ctx, "SELECT body,digest FROM attempt_events WHERE attempt_id=? AND ordinal=?", attempt.core.AttemptID, metadata.ordinal).
			Scan(&bodyValue, &digestValue); err != nil {
			return storageFailure(ctx, stage, err)
		}
		body, bodyOK := rawBytes(bodyValue)
		digest, digestOK := rawBytes(digestValue)
		if !bodyOK || !digestOK || len(body) == 0 || uint64(len(body)) > s.attemptLimits.EventBytes ||
			len(digest) != 32 {
			return classified(ErrSchema, stage, ReasonCorrupt)
		}
		var wire attemptEventWire
		if strictJSON(body, &wire) != nil || wire.Version != 1 || wire.Ordinal != metadata.ordinal ||
			wire.Kind != metadata.kind ||
			!bytes.Equal(wire.PreviousDigest, previous) ||
			len(wire.StateDigest) != 32 {
			return classified(ErrSchema, stage, ReasonCorrupt)
		}
		if metadata.kind == "may-have-submitted" {
			var dispatchEvidence attemptEvidenceWire
			if len(wire.Evidence) == 0 || uint64(len(wire.Evidence)) > s.attemptLimits.EventBytes ||
				strictJSON(wire.Evidence, &dispatchEvidence) != nil ||
				dispatchEvidence.Version != 1 ||
				s.validateAttemptEvidenceWire(attempt, "submission", dispatchEvidence) != nil {
				return classified(ErrSchema, stage, ReasonCorrupt)
			}
		} else if metadata.kind == "outcome-lost-fence" {
			if len(wire.Evidence) != 32 {
				return classified(ErrSchema, stage, ReasonCorrupt)
			}
		} else if len(wire.Evidence) != 0 {
			return classified(ErrSchema, stage, ReasonCorrupt)
		}
		calculated := domainHash("systems.lamb.dottie.publication-attempt-event.v1", body)
		if !bytes.Equal(calculated[:], digest) {
			return classified(ErrSchema, stage, ReasonCorrupt)
		}
		eventBytes += uint64(len(body) + len(digest))
		previous = bytes.Clone(digest)
		kinds = append(kinds, metadata.kind)
	}
	if !attemptEventKindsWellOrdered(kinds) {
		return classified(ErrSchema, stage, ReasonCorrupt)
	}
	if attemptLifecycleImpliesUploadStarted(attempt, kinds) && countEventKind(kinds, "upload-started") != 1 {
		return classified(ErrSchema, stage, ReasonCorrupt)
	}
	if attempt.lifecycle == AttemptPrepared && countEventKind(kinds, "upload-started") != 0 {
		return classified(ErrSchema, stage, ReasonCorrupt)
	}
	if attemptLifecycleImpliesSubmission(attempt) && countEventKind(kinds, "may-have-submitted") != 1 {
		return classified(ErrSchema, stage, ReasonCorrupt)
	}
	if (attempt.lifecycle == AttemptRetiredSuccess) != (countEventKind(kinds, "retired-success") == 1) ||
		(attempt.lifecycle == AttemptRetiredAbandoned) != (countEventKind(kinds, "retired-abandoned") == 1) ||
		(attempt.blocked == "blocked-floor-replaced") != (countEventKind(kinds, "blocked-floor-replaced") == 1) {
		return classified(ErrSchema, stage, ReasonCorrupt)
	}
	if err := validateAttemptJournalProjection(kinds, attempt, stage); err != nil {
		return err
	}
	if attempt.core.CandidateConfirmation == nil {
		return classified(ErrSchema, stage, ReasonCorrupt)
	}
	if err := s.validateAttemptEvidenceRows(ctx, q, attempt, stage); err != nil {
		return err
	}
	var evidenceBytes any
	if err := q.QueryRowContext(ctx, "SELECT COALESCE(SUM(length(body)+length(digest)),0) FROM attempt_evidence WHERE attempt_id=?", attempt.core.AttemptID).
		Scan(&evidenceBytes); err != nil {
		return storageFailure(ctx, stage, err)
	}
	evidence, ok := rawInt64(evidenceBytes)
	if !ok || evidence < 0 || attempt.logicalBytes != uint64(len(attempt.coreBytes))+eventBytes+uint64(evidence) {
		return classified(ErrSchema, stage, ReasonCorrupt)
	}
	return nil
}

func countEventKind(kinds []string, target string) uint32 {
	var count uint32
	for _, kind := range kinds {
		if kind == target {
			count++
		}
	}
	return count
}

var attemptEventKinds = [...]string{
	"created",
	"upload-started",
	"may-have-submitted",
	"blocked-floor-replaced",
	"retired-success",
	"retired-abandoned",
	"outcome-observed-absent-unresolved",
	"outcome-observed-current",
	"outcome-committed-superseded",
	"outcome-lost-fence",
	"outcome-provider-rejected",
	"outcome-unresolved",
	"outcome-not-submitted",
}

func validAttemptEventKind(kind string) bool {
	for _, candidate := range attemptEventKinds {
		if kind == candidate {
			return true
		}
	}
	return false
}

type attemptEvidenceMeta struct {
	role string
}

func (s *Store) validateAttemptEvidenceRows(ctx context.Context, q queryer, attempt storedAttempt, stage Stage) error {
	rows, err := q.QueryContext(
		ctx,
		"SELECT substr(role,1,17),length(role),length(body),length(digest) FROM attempt_evidence WHERE attempt_id=? ORDER BY role LIMIT 4",
		attempt.core.AttemptID,
	)
	if err != nil {
		return storageFailure(ctx, stage, err)
	}
	metadata := make([]attemptEvidenceMeta, 0, 3)
	for rows.Next() {
		var roleValue, roleLengthValue, bodyLengthValue, digestLengthValue any
		if err := rows.Scan(&roleValue, &roleLengthValue, &bodyLengthValue, &digestLengthValue); err != nil {
			_ = rows.Close()
			return storageFailure(ctx, stage, err)
		}
		role, roleOK := roleValue.(string)
		roleLength, roleLengthOK := rawInt64(roleLengthValue)
		bodyLength, bodyLengthOK := rawInt64(bodyLengthValue)
		digestLength, digestLengthOK := rawInt64(digestLengthValue)
		if !roleOK || !roleLengthOK || roleLength <= 0 || roleLength > 16 ||
			(role != "outcome" && role != "retirement" && role != "first-conflict") ||
			!bodyLengthOK ||
			bodyLength <= 0 ||
			uint64(bodyLength) > s.attemptLimits.EvidenceSlotBytes ||
			!digestLengthOK ||
			digestLength != 32 ||
			len(metadata) >= 3 {
			_ = rows.Close()
			return classified(ErrSchema, stage, ReasonCorrupt)
		}
		metadata = append(metadata, attemptEvidenceMeta{role: role})
	}
	if err := rows.Err(); err != nil {
		_ = rows.Close()
		return storageFailure(ctx, stage, err)
	}
	if err := rows.Close(); err != nil {
		return storageFailure(ctx, stage, err)
	}
	roles := map[string][]byte{}
	wires := map[string]attemptEvidenceWire{}
	var firstConflictBody, firstConflictDigest []byte
	var total uint64
	for _, item := range metadata {
		var bodyValue, digestValue any
		if err := q.QueryRowContext(ctx, "SELECT body,digest FROM attempt_evidence WHERE attempt_id=? AND role=?", attempt.core.AttemptID, item.role).
			Scan(&bodyValue, &digestValue); err != nil {
			return storageFailure(ctx, stage, err)
		}
		body, bodyOK := rawBytes(bodyValue)
		digest, digestOK := rawBytes(digestValue)
		if !bodyOK || !digestOK || uint64(len(body)) > s.attemptLimits.EvidenceSlotBytes || len(digest) != 32 {
			return classified(ErrSchema, stage, ReasonCorrupt)
		}
		calculated := domainHash("systems.lamb.dottie.publication-attempt-evidence.v1", body)
		if !bytes.Equal(calculated[:], digest) {
			return classified(ErrSchema, stage, ReasonCorrupt)
		}
		roles[item.role] = bytes.Clone(body)
		if item.role == "first-conflict" {
			firstConflictBody = bytes.Clone(body)
			firstConflictDigest = bytes.Clone(digest)
		} else {
			var wire attemptEvidenceWire
			if strictJSON(body, &wire) != nil || wire.Version != 1 ||
				s.validateAttemptEvidenceWire(attempt, item.role, wire) != nil {
				return classified(ErrSchema, stage, ReasonCorrupt)
			}
			wires[item.role] = wire
		}
		total += uint64(len(body) + len(digest))
	}
	if total > s.attemptLimits.EvidenceBytes {
		return classified(ErrSchema, stage, ReasonCorrupt)
	}
	if outcome, exists := wires["outcome"]; exists {
		if AttemptOutcome(outcome.Outcome) != attempt.outcome {
			return classified(ErrSchema, stage, ReasonCorrupt)
		}
	}
	if terminalOutcome(attempt.outcome) {
		if _, exists := wires["outcome"]; !exists {
			return classified(ErrSchema, stage, ReasonCorrupt)
		}
	}
	var conflictEventBody any
	err = q.QueryRowContext(ctx, "SELECT body FROM attempt_events WHERE attempt_id=? AND kind='outcome-lost-fence'", attempt.core.AttemptID).
		Scan(&conflictEventBody)
	if errors.Is(err, sql.ErrNoRows) {
		if firstConflictBody != nil || attempt.outcome == OutcomeLostFence {
			return classified(ErrSchema, stage, ReasonCorrupt)
		}
	} else if err != nil {
		return storageFailure(ctx, stage, err)
	} else {
		if firstConflictBody == nil || attempt.outcome != OutcomeLostFence {
			return classified(ErrSchema, stage, ReasonCorrupt)
		}
		eventBody, ok := rawBytes(conflictEventBody)
		if !ok {
			return classified(ErrSchema, stage, ReasonCorrupt)
		}
		if _, err := s.validateFirstConflict(attempt, firstConflictBody, firstConflictDigest, eventBody); err != nil {
			return classified(ErrSchema, stage, ReasonCorrupt)
		}
	}
	if len(attempt.terminal) > 0 {
		found := false
		for _, body := range roles {
			if bytes.Equal(body, attempt.terminal) {
				found = true
			}
		}
		if !found {
			return classified(ErrSchema, stage, ReasonCorrupt)
		}
	}
	if len(attempt.retirement) > 0 && !bytes.Equal(roles["retirement"], attempt.retirement) {
		return classified(ErrSchema, stage, ReasonCorrupt)
	}
	if attempt.lifecycle == AttemptRetiredAbandoned && len(attempt.retirement) == 0 {
		return classified(ErrSchema, stage, ReasonCorrupt)
	}
	if attempt.lifecycle != AttemptRetiredAbandoned && len(attempt.retirement) != 0 {
		return classified(ErrSchema, stage, ReasonCorrupt)
	}
	return nil
}

func (s *Store) validateAttemptPayloadReference(
	ctx context.Context,
	q queryer,
	attempt storedAttempt,
	stage Stage,
) error {
	segments, err := segmentSummariesFromWire(attempt.core.Segments)
	if err != nil {
		return classified(ErrSchema, stage, ReasonCorrupt)
	}
	cache := make(fileSetCatalogCache)
	for _, summary := range segments {
		if err := s.checkSegmentCatalog(ctx, q, summary, stage, cache); err != nil {
			return err
		}
	}
	return nil
}

type retainedPublicationRow struct {
	recordCID []byte
	sequence  int64
	revision  int64
	segments  []SegmentSummary
}

func (s *Store) validateRetainedPublication(ctx context.Context, q queryer, attempt storedAttempt, stage Stage) error {
	row, err := s.readRetainedPublication(ctx, q, attempt, stage)
	if err != nil {
		return err
	}
	snapshot, err := publication.DecodeSnapshot(attempt.core.SnapshotRecord)
	if err != nil || !bytes.Equal(row.recordCID, attempt.core.SnapshotCID) ||
		row.sequence < 0 || uint64(row.sequence) != snapshot.PublicationSeq || row.revision <= 0 {
		return classified(ErrSchema, stage, ReasonCorrupt)
	}
	acceptedFloor, digest, err := s.readRetainedAcceptedEvent(ctx, q, row.revision, stage)
	if err != nil {
		return err
	}
	if !retainedFloorMatchesAttempt(acceptedFloor, digest, row, attempt, snapshot, s.binding) {
		return classified(ErrSchema, stage, ReasonCorrupt)
	}
	cache := make(fileSetCatalogCache)
	for _, summary := range row.segments {
		if err := s.checkSegmentCatalog(ctx, q, summary, stage, cache); err != nil {
			return err
		}
	}
	var acceptedRecord any
	if err := q.QueryRowContext(ctx, "SELECT raw FROM accepted_records WHERE cid=?", attempt.core.SnapshotCID).
		Scan(&acceptedRecord); err != nil {
		return classified(ErrSchema, stage, ReasonCorrupt)
	}
	raw, rawOK := rawBytes(acceptedRecord)
	if !rawOK || !bytes.Equal(raw, attempt.core.SnapshotRecord) {
		return classified(ErrSchema, stage, ReasonCorrupt)
	}
	return nil
}

func (s *Store) readRetainedPublication(
	ctx context.Context,
	q queryer,
	attempt storedAttempt,
	stage Stage,
) (retainedPublicationRow, error) {
	var recordValue, recordLengthValue any
	var segmentsTypeValue, segmentsLengthValue, segmentsValue any
	var seqValue, revisionValue any
	if err := q.QueryRowContext(ctx, "SELECT substr(record_cid,1,129),length(record_cid),typeof(segments),length(CAST(segments AS BLOB)),substr(CAST(segments AS BLOB),1,2097153),sequence,accepted_revision FROM retained_publications WHERE attempt_id=?", attempt.core.AttemptID).
		Scan(&recordValue, &recordLengthValue, &segmentsTypeValue, &segmentsLengthValue, &segmentsValue, &seqValue, &revisionValue); err != nil {
		return retainedPublicationRow{}, classified(ErrSchema, stage, ReasonCorrupt)
	}
	record, recordOK := rawBytes(recordValue)
	recordLength, recordLengthOK := rawInt64(recordLengthValue)
	segmentsType, segmentsTypeOK := segmentsTypeValue.(string)
	segmentsLength, segmentsLengthOK := rawInt64(segmentsLengthValue)
	segmentsRaw, segmentsOK := rawBytes(segmentsValue)
	seq, seqOK := rawInt64(seqValue)
	revision, revisionOK := rawInt64(revisionValue)
	if !recordOK || !recordLengthOK || recordLength <= 0 || recordLength > publication.MaxCIDBytes ||
		int64(len(record)) != recordLength ||
		!segmentsTypeOK || segmentsType != cborTypeBlob || !segmentsLengthOK || segmentsLength < 1 ||
		segmentsLength > maxSegmentSummariesBytes || !segmentsOK || int64(len(segmentsRaw)) != segmentsLength ||
		!seqOK || seq < 0 || !revisionOK || revision <= 0 {
		return retainedPublicationRow{}, classified(ErrSchema, stage, ReasonCorrupt)
	}
	segments, err := decodeSegmentSummaries(segmentsRaw)
	if err != nil {
		return retainedPublicationRow{}, classified(ErrSchema, stage, ReasonCorrupt)
	}
	return retainedPublicationRow{
		recordCID: bytes.Clone(record),
		sequence:  seq,
		revision:  revision,
		segments:  segments,
	}, nil
}

func (s *Store) readRetainedAcceptedEvent(
	ctx context.Context,
	q queryer,
	revision int64,
	stage Stage,
) (Floor, []byte, error) {
	var modeValue, floorValue, eventDigestValue any
	if err := q.QueryRowContext(ctx, "SELECT mode,new_floor,digest FROM accepted_events WHERE revision=?", revision).
		Scan(&modeValue, &floorValue, &eventDigestValue); err != nil {
		return Floor{}, nil, classified(ErrSchema, stage, ReasonCorrupt)
	}
	mode, modeOK := modeValue.(string)
	floorBytes, floorOK := rawBytes(floorValue)
	digest, digestOK := rawBytes(eventDigestValue)
	acceptedFloor, floorErr := decodeFloor(floorBytes)
	if !modeOK || (mode != string(ModeFirstUse) && mode != string(ModeAdvance)) || !floorOK || !digestOK ||
		len(digest) != 32 || floorErr != nil {
		return Floor{}, nil, classified(ErrSchema, stage, ReasonCorrupt)
	}
	return acceptedFloor, digest, nil
}

func genesisCoreIsBare(core attemptCoreWire, snapshot publication.SnapshotRecord) bool {
	if snapshot.PublicationSeq != 0 || core.CapturedFloor != nil {
		return false
	}
	if core.CapturedRevision != 0 || core.CapturedGeneration != 0 {
		return false
	}
	return len(core.PredecessorRecord) == 0 && len(core.PredecessorCID) == 0 && core.PredecessorKey == ""
}

func successorCoreCarriesPredecessor(core attemptCoreWire) bool {
	return core.CapturedFloor != nil && len(core.PredecessorRecord) != 0 &&
		len(core.PredecessorCID) != 0 && core.PredecessorKey != ""
}

func capturedFloorMatchesCore(
	floor Floor,
	core attemptCoreWire,
	snapshot publication.SnapshotRecord,
	binding Binding,
	databaseID [32]byte,
) bool {
	if !sameBinding(floor.Binding, binding) || floor.DatabaseID != databaseID {
		return false
	}
	if floor.Revision != core.CapturedRevision || floor.Generation != core.CapturedGeneration {
		return false
	}
	if floor.Sequence+1 != snapshot.PublicationSeq {
		return false
	}
	return bytes.Equal(floor.RecordCID, core.PredecessorCID) && floor.SnapshotKey == core.PredecessorKey
}

func retainedFloorMatchesAttempt(
	floor Floor,
	digest []byte,
	row retainedPublicationRow,
	attempt storedAttempt,
	snapshot publication.SnapshotRecord,
	binding Binding,
) bool {
	if floor.Revision != uint64(row.revision) || floor.Sequence != snapshot.PublicationSeq {
		return false
	}
	if !bytes.Equal(floor.RecordCID, attempt.core.SnapshotCID) ||
		!bytes.Equal(floor.AcceptedEventDigest[:], digest) {
		return false
	}
	if !sameBinding(floor.Binding, binding) {
		return false
	}
	return sameSegmentSummaries(row.segments, summariesOfRecord(snapshot.Segments)) &&
		sameSegmentSummaries(floor.Segments, row.segments)
}

func attemptLifecycleImpliesUploadStarted(attempt storedAttempt, kinds []string) bool {
	switch attempt.lifecycle {
	case AttemptUploadStarted, AttemptMayHaveSubmitted, AttemptRetiredSuccess:
		return true
	case AttemptRetiredAbandoned:
		return countEventKind(kinds, "may-have-submitted") == 1
	case AttemptPrepared:
		return false
	}
	return false
}

func attemptLifecycleImpliesSubmission(attempt storedAttempt) bool {
	switch attempt.lifecycle {
	case AttemptMayHaveSubmitted, AttemptRetiredSuccess:
		return true
	case AttemptRetiredAbandoned:
		return attempt.outcome != OutcomeNotSubmitted
	case AttemptPrepared, AttemptUploadStarted:
		return false
	}
	return false
}

func attemptCoreBelongsToStore(core attemptCoreWire, binding Binding, databaseID [32]byte) bool {
	storedBinding, err := bindingFromWire(core.Binding)
	if err != nil || !sameBinding(storedBinding, binding) {
		return false
	}
	if len(core.AttemptID) != 16 || len(core.DatabaseID) != 32 ||
		!bytes.Equal(core.DatabaseID, databaseID[:]) {
		return false
	}
	if len(core.CandidateConfirmation) != 32 || core.ReservedCompletionBytes != 512<<10 {
		return false
	}
	return attemptReviewIdentityUsable(core.Review)
}

func attemptReviewIdentityUsable(review localReviewWire) bool {
	if len(review.SelectionDigest) != 32 || len(review.ApprovalDigest) != 32 {
		return false
	}
	if allZero(review.SelectionDigest) || allZero(review.ApprovalDigest) {
		return false
	}
	return review.SelectionRevision != 0 && review.ApprovalRevision != 0
}

func attemptEventKindsWellOrdered(kinds []string) bool {
	if len(kinds) == 0 || kinds[0] != "created" {
		return false
	}
	for _, kind := range []string{
		"created", "upload-started", "may-have-submitted", "blocked-floor-replaced",
		"retired-success", "retired-abandoned", "outcome-lost-fence",
	} {
		if countEventKind(kinds, kind) > 1 {
			return false
		}
	}
	return true
}
