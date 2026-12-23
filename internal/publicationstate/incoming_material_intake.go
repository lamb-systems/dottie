package publicationstate

import (
	"bytes"
	"context"
	"database/sql"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strconv"
	"unicode/utf8"

	"golang.org/x/sys/unix"

	"github.com/lamb-systems/dottie/internal/publication"
)

const StageAcceptMaterial Stage = "accept_material"

type materialEntry struct {
	content []byte
	blob    publication.BlobReference
}

type materialSegment struct {
	summary SegmentSummary
	blob    publication.BlobReference
	payload []byte
	entries []materialEntry
}

type materialAttachment struct {
	segments []materialSegment
}

func (m materialAttachment) summaries() []SegmentSummary {
	summaries := make([]SegmentSummary, 0, len(m.segments))
	for _, segment := range m.segments {
		summaries = append(summaries, segment.summary)
	}
	return summaries
}

func (s *Store) AcceptMaterial(
	ctx context.Context,
	mode Mode,
	expectedStateToken [32]byte,
	observation Observation,
	payload []byte,
	confirmation [32]byte,
) (Floor, error) {
	return s.AcceptMaterialInput(
		ctx,
		mode,
		expectedStateToken,
		observation,
		MaterialInput{Payload: payload},
		confirmation,
	)
}

func (s *Store) AcceptMaterialInput(
	ctx context.Context,
	mode Mode,
	expectedStateToken [32]byte,
	observation Observation,
	input MaterialInput,
	confirmation [32]byte,
) (Floor, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if err := s.checkContext(ctx, StageAcceptMaterial); err != nil {
		return zeroFloor(), err
	}
	if err := s.requireReadback(StageAcceptMaterial); err != nil {
		return zeroFloor(), err
	}
	if s.schemaVersion != 4 {
		return zeroFloor(), classified(ErrSchema, StageAcceptMaterial, ReasonRebuildRequired)
	}
	if !validMode(mode) {
		return zeroFloor(), classified(ErrInvalid, StageInput, ReasonMode)
	}
	validated, err := validateMaterialObservation(observation, s.binding, s.limits)
	if err != nil {
		return zeroFloor(), err
	}
	material, err := validateMaterialInput(input, validated, s.attemptLimits)
	if err != nil {
		return zeroFloor(), err
	}
	for _, segment := range material.segments {
		if segment.summary.Form != PayloadFormPacked {
			continue
		}
		if validatePayloadForCustody(segment.payload, segment.blob, payloadBasename(segment.payload)) != nil {
			return zeroFloor(), classified(ErrInvalid, StageAcceptMaterial, ReasonRecordSet)
		}
	}
	if err := s.preflightSidecars(); err != nil {
		return zeroFloor(), storageFailure(ctx, StageAcceptMaterial, err)
	}
	var accepted Floor
	var attemptMutationChanged bool
	err = s.withTx(ctx, StageAcceptMaterial, func(tx *sql.Tx) error {
		floor, changed, txErr := s.acceptTx(
			ctx,
			tx,
			StageAcceptMaterial,
			mode,
			expectedStateToken,
			validated,
			confirmation,
			&material,
		)
		if txErr != nil {
			return txErr
		}
		accepted = floor
		attemptMutationChanged = changed
		return nil
	})
	if err != nil {
		return zeroFloor(), err
	}
	if attemptMutationChanged {
		s.attemptMutationRevision++
	}
	return cloneFloor(accepted), nil
}

func (s *Store) acceptTx(
	ctx context.Context,
	tx *sql.Tx,
	stage Stage,
	mode Mode,
	expectedStateToken [32]byte,
	validated validatedObservation,
	confirmation [32]byte,
	material *materialAttachment,
) (Floor, bool, error) {
	var accepted Floor
	var attemptMutationChanged bool
	state, err := s.readState(ctx, tx, stage)
	if err != nil {
		return zeroFloor(), false, err
	}
	if !bytes.Equal(expectedStateToken[:], state.token[:]) {
		return zeroFloor(), false, classified(ErrConsent, stage, ReasonStale)
	}
	trace, err := s.resolveTrace(ctx, tx, validated, state.floor, stage)
	if err != nil {
		return zeroFloor(), false, err
	}
	proposal, err := s.proposal(mode, validated, state, trace, stage)
	if err != nil {
		return zeroFloor(), false, err
	}
	samePosition := false
	if mode == ModeAdvance && trace.reason == "" {
		if !allZero(confirmation[:]) {
			return zeroFloor(), false, classified(ErrConsent, stage, ReasonMode)
		}
		samePosition = trace.stop == "same"
	}
	if mode == ModeAdvance && trace.stop == "joined" && !allZero(confirmation[:]) {
		return zeroFloor(), false, classified(ErrConsent, stage, ReasonMode)
	}
	if mode != ModeAdvance && (allZero(confirmation[:]) || !bytes.Equal(confirmation[:], proposal.Confirmation[:])) {
		return zeroFloor(), false, classified(ErrConsent, stage, ReasonConfirmation)
	}
	if samePosition {
		accepted = cloneFloor(*state.floor)
	} else {
		if err := s.rejectActiveCandidate(ctx, tx, validated.candidate, stage); err != nil {
			return zeroFloor(), false, err
		}
		if mode == ModeReplaceFloor {
			changed, err := s.blockActiveAttemptTx(ctx, tx, stage)
			if err != nil {
				return zeroFloor(), false, err
			}
			attemptMutationChanged = changed
		}
		result, err := s.acceptFloorTx(ctx, tx, mode, state, validated, trace, stage, nil)
		if err != nil {
			return zeroFloor(), false, err
		}
		accepted = result
	}
	if material != nil {
		owner, ownerErr := s.acceptedMaterialOwner(ctx, tx, accepted, stage)
		if ownerErr == nil {
			if err := s.verifyOwnedMaterial(ctx, owner, validated.candidate.raw, *material, stage); err != nil {
				return zeroFloor(), false, err
			}
		} else if materialNotRetained(ownerErr) {
			if err := s.attachIncomingMaterialTx(ctx, tx, accepted, *material); err != nil {
				return zeroFloor(), false, err
			}
		} else {
			return zeroFloor(), false, ownerErr
		}
		fresh, err := s.readState(ctx, tx, stage)
		if err != nil {
			return zeroFloor(), false, err
		}
		if fresh.floor == nil || !sameAcceptedFloor(*fresh.floor, accepted) {
			return zeroFloor(), false, classified(ErrSchema, stage, ReasonCorrupt)
		}
		readback, readbackErr := s.acceptedMaterialOwner(ctx, tx, accepted, stage)
		if readbackErr != nil {
			return zeroFloor(), false, readbackErr
		}
		if err := s.verifyOwnedMaterial(ctx, readback, validated.candidate.raw, *material, stage); err != nil {
			return zeroFloor(), false, err
		}
	}
	return accepted, attemptMutationChanged, nil
}

func (s *Store) verifyOwnedMaterial(
	ctx context.Context,
	owner materialOwnership,
	expectedRecord []byte,
	material materialAttachment,
	stage Stage,
) error {
	if !bytes.Equal(owner.record, expectedRecord) || !sameSegmentSummaries(owner.segments, material.summaries()) {
		return classified(ErrSchema, stage, ReasonCorrupt)
	}
	if err := s.openPayloadDirectoryForRead(); err != nil {
		return classifyAcceptedMaterialDirectory(err, stage)
	}
	for _, segment := range material.segments {
		switch segment.summary.Form {
		case PayloadFormPacked:
			name, err := payloadBasenameFromCID(segment.blob.CID)
			if err != nil || !validPayloadBasename(name) {
				return classified(ErrSchema, stage, ReasonCorrupt)
			}
			if _, err := s.inspectPayloadFile(name, nil, segment.blob); err != nil {
				return classifyMaterialCustody(err)
			}
		case PayloadFormFileSet:
			seen := make(map[string]bool, len(segment.entries))
			for _, entry := range segment.entries {
				key := string(entry.blob.CID)
				if seen[key] {
					continue
				}
				seen[key] = true
				if err := s.checkContext(ctx, stage); err != nil {
					return err
				}
				name, err := payloadBasenameFromCID(entry.blob.CID)
				if err != nil || !validPayloadBasename(name) {
					return classified(ErrSchema, stage, ReasonCorrupt)
				}
				if _, err := s.inspectCustodyObject(name, nil, entry.blob, PayloadFormFileSet); err != nil {
					return classifyMaterialCustody(err)
				}
			}
		case PayloadFormSettings:
		default:
			return classified(ErrSchema, stage, ReasonCorrupt)
		}
	}
	return nil
}

func (s *Store) attachIncomingMaterialTx(
	ctx context.Context,
	tx *sql.Tx,
	floor Floor,
	material materialAttachment,
) error {
	objects := make(map[string]uint64)
	for _, segment := range material.segments {
		switch segment.summary.Form {
		case PayloadFormPacked:
			objects[payloadBasename(segment.payload)] = segment.blob.Size
		case PayloadFormFileSet:
			for _, entry := range segment.entries {
				name := payloadBasename(entry.content)
				if existing, present := objects[name]; present && existing != entry.blob.Size {
					return classified(ErrInvalid, StageAcceptMaterial, ReasonRecordSet)
				}
				objects[name] = entry.blob.Size
			}
		case PayloadFormSettings:
		}
	}
	if err := s.checkPayloadBatchCapacity(ctx, tx, objects, true); err != nil {
		return classified(ErrLimit, StageAcceptMaterial, ReasonCapacity)
	}
	for _, segment := range material.segments {
		switch segment.summary.Form {
		case PayloadFormPacked:
			name := payloadBasename(segment.payload)
			if _, _, err := s.persistPayload(ctx, tx, segment.payload, segment.blob, name); err != nil {
				return classifyMaterialCustody(err)
			}
			if err := cataloguePayload(ctx, tx, segment.blob, name); err != nil {
				return err
			}
		case PayloadFormFileSet:
			seen := make(map[string]bool, len(segment.entries))
			for _, entry := range segment.entries {
				key := string(entry.blob.CID)
				if seen[key] {
					continue
				}
				seen[key] = true
				name := payloadBasename(entry.content)
				if _, _, err := s.persistPayloadObject(
					ctx,
					tx,
					entry.content,
					entry.blob,
					name,
					PayloadFormFileSet,
				); err != nil {
					return classifyMaterialCustody(err)
				}
				if err := cataloguePayload(ctx, tx, entry.blob, name); err != nil {
					return err
				}
			}
		case PayloadFormSettings:
		default:
			return classified(ErrSchema, StageAcceptMaterial, ReasonCorrupt)
		}
	}
	encoded, err := encodeSegmentSummaries(material.summaries())
	if err != nil {
		return classified(ErrSchema, StageAcceptMaterial, ReasonCorrupt)
	}
	if _, err := tx.ExecContext(
		ctx,
		"INSERT INTO accepted_material_refs(accepted_revision,record_cid,segments) VALUES(?,?,?)",
		int64(floor.Revision),
		floor.RecordCID,
		encoded,
	); err != nil {
		return classified(ErrStorage, StageAcceptMaterial, ReasonIO)
	}
	return nil
}

func cataloguePayload(ctx context.Context, tx *sql.Tx, blob publication.BlobReference, name string) error {
	if _, err := tx.ExecContext(
		ctx,
		"INSERT INTO payload_objects(blob_cid,size,basename,logical_bytes) VALUES(?,?,?,?) ON CONFLICT(blob_cid) DO NOTHING",
		blob.CID,
		int64(blob.Size),
		name,
		int64(blob.Size),
	); err != nil {
		return classified(ErrStorage, StageAcceptMaterial, ReasonIO)
	}
	if err := requireCataloguedPayloadObject(ctx, tx, blob, name); err != nil {
		return err
	}
	return nil
}

func requireCataloguedPayloadObject(
	ctx context.Context,
	q queryer,
	blob publication.BlobReference,
	name string,
) error {
	var cataloguedName string
	var cataloguedSize any
	if err := q.QueryRowContext(ctx, "SELECT basename,size FROM payload_objects WHERE blob_cid=?", blob.CID).
		Scan(&cataloguedName, &cataloguedSize); err != nil {
		return storageFailure(ctx, StageAcceptMaterial, err)
	}
	size, ok := rawInt64(cataloguedSize)
	if !ok || size <= 0 || uint64(size) != blob.Size || cataloguedName != name {
		return classified(ErrSchema, StageAcceptMaterial, ReasonCorrupt)
	}
	return nil
}

func materialNotRetained(err error) bool {
	var stateError *Error
	return errors.As(err, &stateError) && stateError.Class() == ErrStorage &&
		stateError.Reason() == ReasonMaterialNotRetained
}

func classifyMaterialCustody(err error) error {
	if errors.Is(err, unix.ENOENT) {
		return classified(ErrStorage, StageAcceptMaterial, ReasonMaterialMissing)
	}
	if errors.Is(err, errUnsafePayloadObject) || errors.Is(err, unix.ELOOP) {
		return classified(ErrStorage, StageAcceptMaterial, ReasonMaterialUnsafe)
	}
	if errors.Is(err, errCorruptPayloadObject) || errors.Is(err, io.ErrUnexpectedEOF) {
		return classified(ErrStorage, StageAcceptMaterial, ReasonMaterialCorrupt)
	}
	return classified(ErrStorage, StageAcceptMaterial, ReasonIO)
}

const cborTypeBlob = "blob"

type incomingMaterialRef struct {
	revision  int64
	recordCID []byte
	segments  []SegmentSummary
}

func (s *Store) checkIncomingMaterialRefs(ctx context.Context, q queryer, stage Stage) error {
	if ctx == nil {
		return classified(ErrInvalid, stage, ReasonContext)
	}
	if err := s.checkContext(ctx, stage); err != nil {
		return err
	}
	var eventCountValue, refCountValue any
	if err := q.QueryRowContext(ctx, "SELECT (SELECT COUNT(*) FROM accepted_events),(SELECT COUNT(*) FROM accepted_material_refs)").
		Scan(&eventCountValue, &refCountValue); err != nil {
		return storageFailure(ctx, stage, err)
	}
	eventCount, eventCountOK := rawInt64(eventCountValue)
	refCount, refCountOK := rawInt64(refCountValue)
	if !eventCountOK || !refCountOK || eventCount < 0 || refCount < 0 || refCount > eventCount ||
		uint64(eventCount) > uint64(s.limits.AcceptedEventCount) {
		return classified(ErrSchema, stage, ReasonCorrupt)
	}
	rows, err := q.QueryContext(
		ctx,
		"SELECT typeof(accepted_revision),CASE WHEN typeof(accepted_revision)='integer' THEN accepted_revision END,typeof(record_cid),length(CAST(record_cid AS BLOB)),substr(CAST(record_cid AS BLOB),1,129),typeof(segments),length(CAST(segments AS BLOB)),substr(CAST(segments AS BLOB),1,2097153) FROM accepted_material_refs ORDER BY accepted_revision LIMIT ?",
		int64(s.limits.AcceptedEventCount)+1,
	)
	if err != nil {
		return storageFailure(ctx, stage, err)
	}
	refs := make([]incomingMaterialRef, 0, int(refCount))
	closed := false
	defer func() {
		if !closed {
			_ = rows.Close()
		}
	}()
	for rows.Next() {
		values, scanErr := scanRawValues(rows, 8)
		if scanErr != nil {
			return storageFailure(ctx, stage, scanErr)
		}
		revisionType, revisionTypeOK := values[0].(string)
		revision, revisionOK := rawInt64(values[1])
		recordType, recordTypeOK := values[2].(string)
		recordLength, recordLengthOK := rawInt64(values[3])
		recordCID, recordCIDOK := rawBytes(values[4])
		segmentsType, segmentsTypeOK := values[5].(string)
		segmentsLength, segmentsLengthOK := rawInt64(values[6])
		segmentsRaw, segmentsOK := rawBytes(values[7])
		if !revisionTypeOK || revisionType != "integer" || !revisionOK || revision < 1 ||
			uint64(revision) > publication.MaxSequence {
			return classified(ErrSchema, stage, ReasonCorrupt)
		}
		if !blobFieldWellFormed(blobField{
			typeText: recordType, typeOK: recordTypeOK,
			length: recordLength, lengthOK: recordLengthOK,
			raw: recordCID, rawOK: recordCIDOK, maximum: publication.MaxCIDBytes,
		}) {
			return classified(ErrSchema, stage, ReasonCorrupt)
		}
		if !blobFieldWellFormed(blobField{
			typeText: segmentsType, typeOK: segmentsTypeOK,
			length: segmentsLength, lengthOK: segmentsLengthOK,
			raw: segmentsRaw, rawOK: segmentsOK, maximum: maxSegmentSummariesBytes,
		}) {
			return classified(ErrSchema, stage, ReasonCorrupt)
		}
		segments, segmentsErr := decodeSegmentSummaries(segmentsRaw)
		if segmentsErr != nil {
			return classified(ErrSchema, stage, ReasonCorrupt)
		}
		ref := incomingMaterialRef{revision: revision, recordCID: bytes.Clone(recordCID), segments: segments}
		if len(refs) >= int(refCount) || len(refs) >= int(s.limits.AcceptedEventCount) {
			return classified(ErrSchema, stage, ReasonCorrupt)
		}
		refs = append(refs, ref)
	}
	if err := rows.Err(); err != nil {
		return storageFailure(ctx, stage, err)
	}
	if err := rows.Close(); err != nil {
		return storageFailure(ctx, stage, err)
	}
	closed = true
	if len(refs) != int(refCount) {
		return classified(ErrSchema, stage, ReasonCorrupt)
	}
	cache := make(fileSetCatalogCache)
	for _, ref := range refs {
		if err := s.checkIncomingMaterialRef(ctx, q, ref, stage, cache); err != nil {
			return err
		}
	}
	return nil
}

func (s *Store) checkIncomingMaterialRef(
	ctx context.Context,
	q queryer,
	ref incomingMaterialRef,
	stage Stage,
	cache fileSetCatalogCache,
) error {
	retainedCount, err := queryInt64(
		ctx,
		q,
		"SELECT COUNT(*) FROM retained_publications WHERE accepted_revision=?",
		ref.revision,
	)
	if err != nil {
		return queryReadError(ctx, stage, err)
	}
	if retainedCount != 0 {
		return classified(ErrSchema, stage, ReasonCorrupt)
	}
	var floorTypeValue, floorLengthValue, floorValue, digestTypeValue, digestLengthValue, digestValue any
	err = q.QueryRowContext(ctx, "SELECT typeof(new_floor),length(CAST(new_floor AS BLOB)),substr(CAST(new_floor AS BLOB),1,65537),typeof(digest),length(CAST(digest AS BLOB)),substr(CAST(digest AS BLOB),1,33) FROM accepted_events WHERE revision=?", ref.revision).
		Scan(&floorTypeValue, &floorLengthValue, &floorValue, &digestTypeValue, &digestLengthValue, &digestValue)
	if errors.Is(err, sql.ErrNoRows) {
		return classified(ErrSchema, stage, ReasonCorrupt)
	}
	if err != nil {
		return storageFailure(ctx, stage, err)
	}
	floorType, floorTypeOK := floorTypeValue.(string)
	floorLength, floorLengthOK := rawInt64(floorLengthValue)
	floorRaw, floorOK := rawBytes(floorValue)
	digestType, digestTypeOK := digestTypeValue.(string)
	digestLength, digestLengthOK := rawInt64(digestLengthValue)
	digestRaw, digestOK := rawBytes(digestValue)
	if !blobFieldWellFormed(blobField{
		typeText: floorType, typeOK: floorTypeOK,
		length: floorLength, lengthOK: floorLengthOK,
		raw: floorRaw, rawOK: floorOK, maximum: 65536,
	}) {
		return classified(ErrSchema, stage, ReasonCorrupt)
	}
	if !blobFieldWellFormed(blobField{
		typeText: digestType, typeOK: digestTypeOK,
		length: digestLength, lengthOK: digestLengthOK,
		raw: digestRaw, rawOK: digestOK, maximum: 32,
	}) || digestLength != 32 {
		return classified(ErrSchema, stage, ReasonCorrupt)
	}
	floor, err := decodeFloor(floorRaw)
	if err != nil || validatePersistedFloor(floor, s.binding, s.databaseID, s.limits) != nil {
		return classified(ErrSchema, stage, ReasonCorrupt)
	}
	if floor.Revision != uint64(ref.revision) || !bytes.Equal(floor.RecordCID, ref.recordCID) ||
		!bytes.Equal(floor.AcceptedEventDigest[:], digestRaw) {
		return classified(ErrSchema, stage, ReasonCorrupt)
	}
	if !sameSegmentSummaries(floor.Segments, ref.segments) {
		return classified(ErrSchema, stage, ReasonCorrupt)
	}
	var cidTypeValue, cidLengthValue, cidValue, keyTypeValue, keyLengthValue, keyValue, sequenceTypeValue, sequenceValue, rawTypeValue, rawLengthValue, rawValue, logicalTypeValue, logicalValue any
	err = q.QueryRowContext(
		ctx,
		fmt.Sprintf(
			"SELECT typeof(cid),length(CAST(cid AS BLOB)),substr(CAST(cid AS BLOB),1,129),typeof(record_key),length(CAST(record_key AS BLOB)),substr(CAST(record_key AS BLOB),1,17),typeof(sequence),CASE WHEN typeof(sequence)='integer' THEN sequence END,typeof(raw),length(CAST(raw AS BLOB)),substr(CAST(raw AS BLOB),1,%d),typeof(logical_bytes),CASE WHEN typeof(logical_bytes)='integer' THEN logical_bytes END FROM accepted_records WHERE cid=?",
			publication.MaxFileSetRecordBytes+1,
		),
		ref.recordCID,
	).
		Scan(&cidTypeValue, &cidLengthValue, &cidValue, &keyTypeValue, &keyLengthValue, &keyValue, &sequenceTypeValue, &sequenceValue, &rawTypeValue, &rawLengthValue, &rawValue, &logicalTypeValue, &logicalValue)
	if errors.Is(err, sql.ErrNoRows) {
		return classified(ErrSchema, stage, ReasonCorrupt)
	}
	if err != nil {
		return storageFailure(ctx, stage, err)
	}
	cidType, cidTypeOK := cidTypeValue.(string)
	cidLength, cidLengthOK := rawInt64(cidLengthValue)
	cid, cidOK := rawBytes(cidValue)
	keyType, keyTypeOK := keyTypeValue.(string)
	keyLength, keyLengthOK := rawInt64(keyLengthValue)
	keyBytes, keyOK := rawBytes(keyValue)
	sequenceType, sequenceTypeOK := sequenceTypeValue.(string)
	sequence, sequenceOK := rawInt64(sequenceValue)
	recordRawType, recordRawTypeOK := rawTypeValue.(string)
	recordRawLength, recordRawLengthOK := rawInt64(rawLengthValue)
	recordRaw, recordRawOK := rawBytes(rawValue)
	logicalType, logicalTypeOK := logicalTypeValue.(string)
	logical, logicalOK := rawInt64(logicalValue)
	if !cidTypeOK || cidType != cborTypeBlob || !cidLengthOK || cidLength < 1 || cidLength > publication.MaxCIDBytes ||
		!cidOK ||
		int64(len(cid)) != cidLength {
		return classified(ErrSchema, stage, ReasonCorrupt)
	}
	if !keyTypeOK || keyType != "text" || !keyLengthOK || keyLength != publication.SequenceKeyLength || !keyOK ||
		int64(len(keyBytes)) != keyLength {
		return classified(ErrSchema, stage, ReasonCorrupt)
	}
	if !sequenceTypeOK || sequenceType != "integer" || !sequenceOK || sequence < 0 ||
		uint64(sequence) > publication.MaxSequence {
		return classified(ErrSchema, stage, ReasonCorrupt)
	}
	if !blobFieldWellFormed(blobField{
		typeText: recordRawType, typeOK: recordRawTypeOK,
		length: recordRawLength, lengthOK: recordRawLengthOK,
		raw: recordRaw, rawOK: recordRawOK, maximum: publication.MaxFileSetRecordBytes,
	}) {
		return classified(ErrSchema, stage, ReasonCorrupt)
	}
	if !logicalTypeOK || logicalType != "integer" || !logicalOK || logical < 0 {
		return classified(ErrSchema, stage, ReasonCorrupt)
	}
	stored := rawStoredRecord{
		key:      string(keyBytes),
		sequence: uint64(sequence),
		cid:      bytes.Clone(cid),
		raw:      bytes.Clone(recordRaw),
	}
	record, err := s.verifyStoredRecord(stored, stage)
	if err != nil || recordLogicalBytes(record) != uint64(logical) || !bytes.Equal(record.ref.CID, ref.recordCID) ||
		record.ref.Key != floor.SnapshotKey ||
		record.ref.Sequence != floor.Sequence {
		return classified(ErrSchema, stage, ReasonCorrupt)
	}
	snapshot, err := publication.DecodeSnapshot(record.raw)
	if err != nil || snapshot.Vault != floor.Binding.Vault || snapshot.PublicationSeq != floor.Sequence ||
		snapshot.PublicationID != floor.PublicationID ||
		!sameSegmentSummaries(summariesOfRecord(snapshot.Segments), ref.segments) {
		return classified(ErrSchema, stage, ReasonCorrupt)
	}
	if publication.VerifyHeadBinding(floor.Head, record.raw, floor.SnapshotKey) != nil {
		return classified(ErrSchema, stage, ReasonCorrupt)
	}
	for _, summary := range ref.segments {
		if err := s.checkSegmentCatalog(ctx, q, summary, stage, cache); err != nil {
			return err
		}
	}
	return nil
}

type payloadCatalogObject struct {
	cid  []byte
	size int64
	name string
}

type fileSetCatalogCache map[string]payloadCatalogObject

func (s *Store) readPayloadCatalogRow(
	ctx context.Context,
	q queryer,
	blobCID []byte,
	stage Stage,
) (payloadCatalogObject, error) {
	var cidTypeValue, cidLengthValue, cidValue, sizeTypeValue, sizeValue, nameTypeValue, nameLengthValue, nameValue, logicalTypeValue, logicalValue any
	err := q.QueryRowContext(ctx, "SELECT typeof(blob_cid),length(CAST(blob_cid AS BLOB)),substr(CAST(blob_cid AS BLOB),1,129),typeof(size),CASE WHEN typeof(size)='integer' THEN size END,typeof(basename),length(CAST(basename AS BLOB)),substr(CAST(basename AS BLOB),1,73),typeof(logical_bytes),CASE WHEN typeof(logical_bytes)='integer' THEN logical_bytes END FROM payload_objects WHERE blob_cid=?", blobCID).
		Scan(&cidTypeValue, &cidLengthValue, &cidValue, &sizeTypeValue, &sizeValue, &nameTypeValue, &nameLengthValue, &nameValue, &logicalTypeValue, &logicalValue)
	if errors.Is(err, sql.ErrNoRows) {
		return payloadCatalogObject{}, classified(ErrSchema, stage, ReasonCorrupt)
	}
	if err != nil {
		return payloadCatalogObject{}, storageFailure(ctx, stage, err)
	}
	cidType, cidTypeOK := cidTypeValue.(string)
	cidLength, cidLengthOK := rawInt64(cidLengthValue)
	cid, cidOK := rawBytes(cidValue)
	sizeType, sizeTypeOK := sizeTypeValue.(string)
	size, sizeOK := rawInt64(sizeValue)
	nameType, nameTypeOK := nameTypeValue.(string)
	nameLength, nameLengthOK := rawInt64(nameLengthValue)
	nameBytes, nameOK := rawBytes(nameValue)
	logicalType, logicalTypeOK := logicalTypeValue.(string)
	logical, logicalOK := rawInt64(logicalValue)
	if !cidTypeOK || cidType != cborTypeBlob || !cidLengthOK || cidLength < 1 ||
		cidLength > publication.MaxCIDBytes ||
		!cidOK ||
		int64(len(cid)) != cidLength {
		return payloadCatalogObject{}, classified(ErrSchema, stage, ReasonCorrupt)
	}
	if !sizeTypeOK || sizeType != "integer" || !sizeOK || size <= 0 || uint64(size) > publication.MaxBlobBytes {
		return payloadCatalogObject{}, classified(ErrSchema, stage, ReasonCorrupt)
	}
	if !nameTypeOK || nameType != "text" || !nameLengthOK || nameLength != int64(64+len(payloadSuffix)) || !nameOK ||
		int64(len(nameBytes)) != nameLength {
		return payloadCatalogObject{}, classified(ErrSchema, stage, ReasonCorrupt)
	}
	if !logicalTypeOK || logicalType != "integer" || !logicalOK || logical < 0 ||
		logical != size {
		return payloadCatalogObject{}, classified(ErrSchema, stage, ReasonCorrupt)
	}
	return payloadCatalogObject{cid: bytes.Clone(cid), size: size, name: string(nameBytes)}, nil
}

func (s *Store) checkIncomingFileSetCatalog(
	ctx context.Context,
	q queryer,
	entries []PayloadEntryReference,
	stage Stage,
	cache fileSetCatalogCache,
) error {
	if len(entries) == 0 || len(entries) > publication.MaxSnapshotEntries {
		return classified(ErrSchema, stage, ReasonCorrupt)
	}
	seen := cache
	for _, entry := range entries {
		key := fileSetCatalogKey(entry)
		if _, verified := seen[key]; verified {
			continue
		}
		object, err := s.readPayloadCatalogRow(ctx, q, entry.CID, stage)
		if err != nil {
			return err
		}
		if object.size != int64(entry.Size) || !bytes.Equal(object.cid, entry.CID) {
			return classified(ErrSchema, stage, ReasonCorrupt)
		}
		wantedName, nameErr := payloadBasenameFromCID(entry.CID)
		if nameErr != nil || !validPayloadBasename(object.name) || object.name != wantedName {
			return classified(ErrSchema, stage, ReasonCorrupt)
		}
		seen[key] = object
	}
	return nil
}

func fileSetCatalogKey(entry PayloadEntryReference) string {
	return string(entry.CID) + "\x00" + strconv.FormatUint(entry.Size, 10)
}

type blobField struct {
	typeText string
	typeOK   bool
	length   int64
	lengthOK bool
	raw      []byte
	rawOK    bool
	maximum  int64
}

func blobFieldWellFormed(field blobField) bool {
	if !field.typeOK || field.typeText != cborTypeBlob || !field.lengthOK || !field.rawOK {
		return false
	}
	if field.length < 1 || field.length > field.maximum {
		return false
	}
	return int64(len(field.raw)) == field.length
}

func (s *Store) ResolveAttempt(
	ctx context.Context,
	id [16]byte,
	expectedToken [32]byte,
	input SuppliedRepositoryView,
) (AttemptResolution, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if err := s.checkContext(ctx, StageResolve); err != nil {
		return AttemptResolution{}, err
	}
	if err := s.requireReadback(StageResolve); err != nil {
		return AttemptResolution{}, err
	}
	if _, err := s.readState(ctx, s.db, StageResolve); err != nil {
		return AttemptResolution{}, err
	}
	stored, err := s.loadStoredAttempt(ctx, s.db, id, StageResolve)
	if err != nil {
		return AttemptResolution{}, err
	}
	if !bytes.Equal(stored.stateDigest, expectedToken[:]) {
		return AttemptResolution{}, classified(ErrConsent, StageResolve, ReasonStale)
	}
	view, err := validateSuppliedRepositoryView(input, s.binding, s.limits, stored.core.Kind == string(AttemptGenesis))
	if err != nil {
		return AttemptResolution{}, err
	}
	if err := s.validateAttemptPolicy(stored.core, view.input.SuppliedContext, StageResolve); err != nil {
		return AttemptResolution{}, err
	}
	outcome, evidence, err := s.deriveAttemptOutcome(stored, view)
	if err != nil {
		return AttemptResolution{}, err
	}
	if err := preserveTerminalOutcome(stored, outcome, evidence); err != nil {
		return AttemptResolution{}, err
	}
	if stored.lifecycle == AttemptRetiredAbandoned || stored.lifecycle == AttemptRetiredSuccess {
		return AttemptResolution{}, classified(ErrConsent, StageResolve, ReasonTransition)
	}
	if !bytes.Equal(stored.terminal, evidence) || outcome != stored.outcome {
		if err := s.preflightSidecars(); err != nil {
			return AttemptResolution{}, storageFailure(ctx, StageResolve, err)
		}
		var nextMutation uint64
		var nextStateDigest [32]byte
		var resolvedAttempt Attempt
		err = s.withTx(ctx, StageResolve, func(tx *sql.Tx) error {
			fresh, err := s.loadStoredAttempt(ctx, tx, id, StageResolve)
			if err != nil {
				return err
			}
			if !bytes.Equal(fresh.stateDigest, expectedToken[:]) {
				return classified(ErrConsent, StageResolve, ReasonStale)
			}
			if err := s.validateAttemptPolicy(fresh.core, view.input.SuppliedContext, StageResolve); err != nil {
				return err
			}
			freshOutcome, freshEvidence, err := s.deriveAttemptOutcome(fresh, view)
			if err != nil {
				return err
			}
			if err := preserveTerminalOutcome(fresh, freshOutcome, freshEvidence); err != nil {
				return err
			}
			kind := ""
			if freshOutcome != fresh.outcome {
				kind = "outcome-" + string(freshOutcome)
			}
			freshRole := "outcome"
			if freshOutcome == OutcomeLostFence && !terminalOutcome(fresh.outcome) {
				nextMutation, err = s.updateAttemptTxWithFirstConflict(
					ctx,
					tx,
					fresh,
					fresh.lifecycle,
					freshOutcome,
					fresh.blocked,
					freshRole,
					freshEvidence,
					nil,
					kind,
					nil,
					freshEvidence,
					&nextStateDigest,
					StageResolve,
				)
			} else {
				nextMutation, err = s.updateAttemptTx(
					ctx,
					tx,
					fresh,
					fresh.lifecycle,
					freshOutcome,
					fresh.blocked,
					freshRole,
					freshEvidence,
					nil,
					kind,
					nil,
					&nextStateDigest,
					StageResolve,
				)
			}
			if err != nil {
				return err
			}
			resolvedAttempt = projectAttempt(
				fresh.core,
				fresh.lifecycle,
				freshOutcome,
				fresh.blocked,
				nextMutation,
				AvailabilityUnchecked,
			)
			resolvedAttempt.StateDigest = nextStateDigest
			return nil
		})
		if err != nil {
			return AttemptResolution{}, err
		}
		s.attemptMutationRevision = nextMutation
		attempt := resolvedAttempt
		return AttemptResolution{
			Attempt:    attempt,
			Outcome:    outcome,
			ViewDigest: view.digest,
			Evidence:   bytes.Clone(evidence),
		}, nil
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
	return AttemptResolution{
		Attempt:    attempt,
		Outcome:    outcome,
		ViewDigest: view.digest,
		Evidence:   bytes.Clone(evidence),
	}, nil
}

func (s *Store) deriveAttemptOutcome(
	stored storedAttempt,
	view validatedRepositoryView,
) (AttemptOutcome, []byte, error) {
	if stored.lifecycle != AttemptMayHaveSubmitted && stored.lifecycle != AttemptRetiredSuccess &&
		stored.lifecycle != AttemptRetiredAbandoned {
		return OutcomeNotSubmitted, nil, nil
	}
	if view.empty {
		if stored.core.Kind != string(AttemptGenesis) {
			return "", nil, classified(ErrContinuity, StageResolve, ReasonMissingLineage)
		}
		evidence, err := s.compactAttemptEvidence(stored, view, OutcomeAbsentUnresolved)
		return OutcomeAbsentUnresolved, evidence, err
	}
	observed, occupied := view.byKey[stored.core.SnapshotKey]
	if !occupied {
		if stored.core.Kind != string(AttemptSuccessor) || !absenceViewPreservesPredecessor(stored, view) {
			return "", nil, classified(ErrContinuity, StageResolve, ReasonMissingLineage)
		}
		evidence, err := s.compactAttemptEvidence(stored, view, OutcomeAbsentUnresolved)
		return OutcomeAbsentUnresolved, evidence, err
	}
	if bytes.Equal(observed.ref.CID, stored.core.SnapshotCID) && bytes.Equal(observed.raw, stored.core.SnapshotRecord) {
		if view.head.PublicationSeq == observed.ref.Sequence && bytes.Equal(view.head.SnapshotCID, observed.ref.CID) {
			evidence, err := s.compactAttemptEvidence(stored, view, OutcomeCurrent)
			return OutcomeCurrent, evidence, err
		}
		if view.head.PublicationSeq > observed.ref.Sequence {
			evidence, err := s.compactAttemptEvidence(stored, view, OutcomeSuperseded)
			return OutcomeSuperseded, evidence, err
		}
		return "", nil, classified(ErrInvalid, StageResolve, ReasonRecordSet)
	}
	if view.head.PublicationSeq < observed.ref.Sequence {
		return "", nil, classified(ErrInvalid, StageResolve, ReasonRecordSet)
	}
	if stored.core.Kind == string(AttemptSuccessor) {
		floor, err := floorFromWire(*stored.core.CapturedFloor)
		if err != nil {
			return "", nil, classified(ErrSchema, StageResolve, ReasonCorrupt)
		}
		predecessor, ok := view.byCID[string(floor.RecordCID)]
		if !ok || !bytes.Equal(predecessor.raw, stored.core.PredecessorRecord) ||
			observed.ref.Sequence != floor.Sequence+1 {
			return "", nil, classified(ErrContinuity, StageResolve, ReasonMissingLineage)
		}
	} else if observed.ref.Sequence != 0 {
		return "", nil, classified(ErrContinuity, StageResolve, ReasonMissingLineage)
	}
	evidence, err := s.compactAttemptEvidence(stored, view, OutcomeLostFence)
	return OutcomeLostFence, evidence, err
}

func absenceViewPreservesPredecessor(stored storedAttempt, view validatedRepositoryView) bool {
	if stored.core.CapturedFloor == nil {
		return false
	}
	floor, err := floorFromWire(*stored.core.CapturedFloor)
	if err != nil {
		return false
	}
	predecessor, ok := view.byCID[string(floor.RecordCID)]
	return ok && bytes.Equal(predecessor.raw, stored.core.PredecessorRecord) &&
		view.head.PublicationSeq == floor.Sequence &&
		bytes.Equal(view.head.SnapshotCID, floor.RecordCID)
}

func (s *Store) compactAttemptEvidence(
	stored storedAttempt,
	view validatedRepositoryView,
	outcome AttemptOutcome,
) ([]byte, error) {
	var attempted []byte
	var suffix []SnapshotBlock
	if record, ok := view.byKey[stored.core.SnapshotKey]; ok {
		attempted = bytes.Clone(record.raw)
		for _, block := range view.input.Snapshots {
			sequence, err := publication.ParseSequenceKey(block.Key)
			if err == nil && sequence >= record.ref.Sequence {
				suffix = append(suffix, SnapshotBlock{Key: block.Key, Raw: bytes.Clone(block.Raw)})
			}
		}
	}
	wire := attemptEvidenceWire{
		Version:           1,
		Role:              "outcome",
		Scope:             string(view.input.Scope),
		ViewDigest:        bytes.Clone(view.digest[:]),
		Origin:            bindingToWire(view.input.Origin),
		Context:           contextToWire(view.input.SuppliedContext),
		Head:              bytes.Clone(view.input.Head),
		AttemptedKey:      stored.core.SnapshotKey,
		AttemptedRecord:   attempted,
		PredecessorRecord: bytes.Clone(stored.core.PredecessorRecord),
		Suffix:            suffix,
		Outcome:           string(outcome),
	}
	encoded, err := encodeAttemptEvidence(wire)
	if err != nil || uint64(len(encoded)) > s.attemptLimits.EvidenceSlotBytes {
		return nil, classified(ErrLimit, StageResolve, ReasonCapacity)
	}
	return encoded, nil
}

func preserveTerminalOutcome(stored storedAttempt, next AttemptOutcome, evidence []byte) error {
	if !terminalOutcome(stored.outcome) {
		return nil
	}
	switch stored.outcome {
	case OutcomeCurrent:
		if next != OutcomeCurrent && next != OutcomeSuperseded {
			return classified(ErrContinuity, StageResolve, ReasonCorrupt)
		}
	case OutcomeSuperseded:
		if next != OutcomeSuperseded {
			return classified(ErrContinuity, StageResolve, ReasonCorrupt)
		}
	case OutcomeLostFence:
		if next != OutcomeLostFence {
			return classified(ErrContinuity, StageResolve, ReasonCorrupt)
		}
	case OutcomeRejected:
		if next != OutcomeRejected {
			return classified(ErrContinuity, StageResolve, ReasonCorrupt)
		}
	case OutcomeNotSubmitted, OutcomeUnresolved, OutcomeAbsentUnresolved:
		return nil
	}
	if !terminalEvidenceExtends(stored.terminal, evidence) {
		return classified(ErrContinuity, StageResolve, ReasonCorrupt)
	}
	return nil
}

func (s *Store) validateAttemptPolicy(core attemptCoreWire, context SuppliedContext, stage Stage) error {
	initial, err := contextFromWire(core.InitialContext)
	if err != nil {
		return classified(ErrSchema, stage, ReasonCorrupt)
	}
	if !samePolicy(initial.Policy, context.Policy) {
		return classified(ErrContinuity, stage, ReasonContext)
	}
	return nil
}

func (s *Store) validateAttemptEvidenceWire(
	attempt storedAttempt,
	databaseRole string,
	wire attemptEvidenceWire,
) error {
	if wire.AttemptedKey != attempt.core.SnapshotKey || !validAttemptEvidenceRole(databaseRole, wire.Role) {
		return errors.New("evidence role")
	}
	if len(wire.ViewDigest) == 0 {
		return validateViewlessAttemptEvidence(attempt, wire)
	}
	if len(wire.ViewDigest) != 32 {
		return errors.New("view digest")
	}
	origin, err := bindingFromWire(wire.Origin)
	expectedScope := ViewScopeWholeRepository
	if s.binding.Backend == BackendSpaces {
		expectedScope = ViewScopeDedicatedSpace
	}
	if err != nil || !sameBinding(origin, s.binding) || wire.Scope != string(expectedScope) {
		return errors.New("evidence origin")
	}
	context, err := contextFromWire(wire.Context)
	if err != nil || validateContext(context, s.binding, s.limits) != nil {
		return errors.New("evidence context")
	}
	if wire.Outcome != string(OutcomeNotSubmitted) {
		if err := s.validateAttemptPolicy(attempt.core, context, StageResolve); err != nil {
			return errors.New("evidence policy")
		}
	}
	if wire.Role == "submission" {
		if !bytes.Equal(wire.AttemptedRecord, attempt.core.SnapshotRecord) ||
			!bytes.Equal(wire.PredecessorRecord, attempt.core.PredecessorRecord) ||
			wire.Outcome != string(OutcomeUnresolved) ||
			len(wire.Suffix) != 0 {
			return errors.New("submission evidence")
		}
		if attempt.core.Kind == string(AttemptGenesis) {
			if len(wire.Head) != 0 {
				return errors.New("genesis submission head")
			}
			return nil
		}
		if attempt.core.CapturedFloor == nil {
			return errors.New("successor submission floor")
		}
		floor, err := floorFromWire(*attempt.core.CapturedFloor)
		if err != nil || !bytes.Equal(wire.Head, floor.Head) ||
			publication.VerifyHeadBinding(
				wire.Head,
				attempt.core.PredecessorRecord,
				attempt.core.PredecessorKey,
			) != nil {
			return errors.New("successor submission head")
		}
		return nil
	}
	outcome := AttemptOutcome(wire.Outcome)
	if !validOutcome(outcome) {
		return errors.New("outcome evidence")
	}
	if attempt.core.Kind == string(AttemptSuccessor) &&
		!bytes.Equal(wire.PredecessorRecord, attempt.core.PredecessorRecord) {
		return errors.New("evidence predecessor")
	}
	if attempt.core.Kind == string(AttemptGenesis) && len(wire.PredecessorRecord) != 0 {
		return errors.New("genesis evidence predecessor")
	}
	switch outcome {
	case OutcomeAbsentUnresolved:
		if len(wire.AttemptedRecord) != 0 || len(wire.Suffix) != 0 {
			return errors.New("absent evidence")
		}
		if len(wire.Head) == 0 {
			if attempt.core.Kind == string(AttemptGenesis) {
				return nil
			}
			return errors.New("missing successor head")
		}
		head, err := publication.DecodeHead(wire.Head)
		candidate, candidateErr := publication.DecodeSnapshot(attempt.core.SnapshotRecord)
		if err != nil || candidateErr != nil || head.PublicationSeq >= candidate.PublicationSeq {
			return errors.New("absent evidence sequence")
		}
		if attempt.core.Kind == string(AttemptSuccessor) {
			floor, err := floorFromWire(*attempt.core.CapturedFloor)
			if err != nil || head.PublicationSeq != floor.Sequence || !bytes.Equal(head.SnapshotCID, floor.RecordCID) ||
				!bytes.Equal(wire.Head, floor.Head) ||
				publication.VerifyHeadBinding(
					wire.Head,
					attempt.core.PredecessorRecord,
					attempt.core.PredecessorKey,
				) != nil {
				return errors.New("absent evidence predecessor")
			}
		} else {
			return errors.New("genesis absent view has head")
		}
	case OutcomeCurrent:
		if !bytes.Equal(wire.AttemptedRecord, attempt.core.SnapshotRecord) || len(wire.Suffix) != 1 ||
			!bytes.Equal(wire.AttemptedRecord, wire.Suffix[0].Raw) {
			return errors.New("current evidence")
		}
		if err := s.validateEvidenceHeadAndSuffix(attempt, wire, false); err != nil {
			return err
		}
		head, err := publication.DecodeHead(wire.Head)
		if err != nil || head.PublicationSeq != attemptSequence(attempt) ||
			!bytes.Equal(head.SnapshotCID, attempt.core.SnapshotCID) {
			return errors.New("current head")
		}
	case OutcomeSuperseded:
		if !bytes.Equal(wire.AttemptedRecord, attempt.core.SnapshotRecord) || len(wire.Suffix) < 2 ||
			!bytes.Equal(wire.AttemptedRecord, wire.Suffix[0].Raw) {
			return errors.New("superseded evidence")
		}
		if err := s.validateEvidenceHeadAndSuffix(attempt, wire, false); err != nil {
			return err
		}
		head, err := publication.DecodeHead(wire.Head)
		if err != nil || head.PublicationSeq <= attemptSequence(attempt) {
			return errors.New("superseded head")
		}
	case OutcomeLostFence:
		if len(wire.Suffix) == 0 || bytes.Equal(wire.AttemptedRecord, attempt.core.SnapshotRecord) ||
			!bytes.Equal(wire.AttemptedRecord, wire.Suffix[0].Raw) {
			return errors.New("lost fence evidence")
		}
		if err := s.validateEvidenceHeadAndSuffix(
			attempt,
			wire,
			attempt.core.Kind == string(AttemptSuccessor),
		); err != nil {
			return err
		}
		occupant, err := publication.DecodeSnapshot(wire.Suffix[0].Raw)
		if err != nil || occupant.PublicationSeq != attemptSequence(attempt) {
			return errors.New("lost fence occupant")
		}
		if attempt.core.Kind == string(AttemptSuccessor) {
			if err := publication.VerifySuccessor(
				attempt.core.PredecessorRecord,
				wire.Suffix[0].Raw,
				wire.Suffix[0].Key,
			); err != nil {
				return errors.New("lost fence predecessor")
			}
		}
	case OutcomeUnresolved:
		return errors.New("unresolved outcome evidence")
	case OutcomeRejected:
		return errors.New("rejection evidence with a view")
	case OutcomeNotSubmitted:
		if len(wire.AttemptedRecord) > 0 {
			if _, err := publication.DecodeSnapshot(
				wire.AttemptedRecord,
			); err != nil || len(wire.Suffix) == 0 ||
				!bytes.Equal(wire.AttemptedRecord, wire.Suffix[0].Raw) {
				return errors.New("never submitted evidence")
			}
			if err := s.validateEvidenceHeadAndSuffix(attempt, wire, false); err != nil {
				return err
			}
		} else if len(wire.Suffix) != 0 {
			return errors.New("never submitted evidence suffix")
		}
	}
	return nil
}

func validateViewlessAttemptEvidence(attempt storedAttempt, wire attemptEvidenceWire) error {
	switch wire.Role {
	case "retirement":
		if !bytes.Equal(wire.AttemptedRecord, attempt.core.SnapshotRecord) || len(wire.Suffix) != 0 {
			return errors.New("retirement evidence")
		}
		return nil
	case "outcome":
		if wire.Outcome != string(OutcomeRejected) || len(wire.AttemptedRecord) != 0 || len(wire.Suffix) != 0 ||
			len(wire.Head) != 0 {
			return errors.New("rejection evidence")
		}
		if attempt.core.Kind == string(AttemptSuccessor) &&
			!bytes.Equal(wire.PredecessorRecord, attempt.core.PredecessorRecord) {
			return errors.New("rejection predecessor")
		}
		if attempt.core.Kind == string(AttemptGenesis) && len(wire.PredecessorRecord) != 0 {
			return errors.New("rejection genesis predecessor")
		}
		return nil
	default:
		return errors.New("view digest")
	}
}

func (s *Store) validateEvidenceHeadAndSuffix(
	attempt storedAttempt,
	wire attemptEvidenceWire,
	predecessorLink bool,
) error {
	if len(wire.Head) == 0 || len(wire.Suffix) == 0 {
		return errors.New("evidence chain")
	}
	links := uint64(len(wire.Suffix) - 1)
	if predecessorLink {
		links++
	}
	if links > uint64(s.limits.MaxLineageLinks) {
		return errors.New("evidence lineage limit")
	}
	var previousRaw []byte
	var previousCID []byte
	var lastRecord publication.SnapshotRecord
	for index, block := range wire.Suffix {
		sequence, err := publication.ParseSequenceKey(block.Key)
		if err != nil {
			return errors.New("evidence key")
		}
		record, err := publication.DecodeSnapshot(block.Raw)
		if err != nil || record.PublicationSeq != sequence {
			return errors.New("evidence record")
		}
		cid, err := publication.RecordCID(block.Raw)
		if err != nil {
			return errors.New("evidence cid")
		}
		if index == 0 {
			if sequence != attemptSequence(attempt) {
				return errors.New("evidence first sequence")
			}
		} else {
			if err := publication.VerifySuccessor(previousRaw, block.Raw, block.Key); err != nil {
				return errors.New("evidence successor")
			}
		}
		previousRaw = block.Raw
		previousCID = cid
		lastRecord = record
	}
	head, err := publication.DecodeHead(wire.Head)
	if err != nil || head.PublicationSeq != lastRecord.PublicationSeq || !bytes.Equal(head.SnapshotCID, previousCID) ||
		publication.VerifyHeadBinding(wire.Head, previousRaw, wire.Suffix[len(wire.Suffix)-1].Key) != nil {
		return errors.New("evidence head")
	}
	return nil
}

func attemptSequence(attempt storedAttempt) uint64 {
	record, err := publication.DecodeSnapshot(attempt.core.SnapshotRecord)
	if err != nil {
		return 0
	}
	return record.PublicationSeq
}

type validatedRecord struct {
	ref RecordReference
	raw []byte
}

type validatedObservation struct {
	blocks            []validatedRecord
	byCID             map[string]validatedRecord
	candidate         validatedRecord
	context           SuppliedContext
	setDigest         [32]byte
	observationDigest [32]byte
	observationID     [32]byte
	head              []byte
}

func validateObservation(input Observation, binding Binding, limits Limits) (validatedObservation, error) {
	return validateObservationWithFileSet(input, binding, limits, false)
}

func validateFinalizationObservation(input Observation, binding Binding, limits Limits) (validatedObservation, error) {
	return validateObservationWithFileSet(input, binding, limits, true)
}

func validateMaterialObservation(input Observation, binding Binding, limits Limits) (validatedObservation, error) {
	return validateObservationWithFileSet(input, binding, limits, true)
}

func validateMaterialInput(
	input MaterialInput,
	observation validatedObservation,
	limits AttemptLimits,
) (materialAttachment, error) {
	record, err := publication.DecodeSnapshot(observation.candidate.raw)
	if err != nil || len(record.Segments) == 0 {
		return materialAttachment{}, classified(ErrSchema, StageInput, ReasonCorrupt)
	}
	payloads := append([][]byte(nil), input.Payloads...)
	if len(input.Payload) != 0 {
		if len(payloads) != 0 {
			return materialAttachment{}, classified(ErrInvalid, StageInput, ReasonRecordSet)
		}
		payloads = append(payloads, input.Payload)
	}
	aligned := len(payloads) == len(record.Segments)
	if !aligned && len(payloads) > len(record.Segments) {
		return materialAttachment{}, classified(ErrInvalid, StageInput, ReasonRecordSet)
	}
	for index, payload := range payloads {
		if aligned && payload != nil && record.Segments[index].Form != publication.SegmentFormPacked {
			return materialAttachment{}, classified(ErrInvalid, StageInput, ReasonRecordSet)
		}
	}
	attachment := materialAttachment{segments: make([]materialSegment, 0, len(record.Segments))}
	entryIndex, payloadIndex := 0, 0
	managed := make(map[string]bool)
	var custody uint64
	for segmentIndex, segment := range record.Segments {
		switch segment.Form {
		case publication.SegmentFormEntries:
			count := len(segment.Entries)
			if count == 0 || entryIndex+count > len(input.Entries) {
				return materialAttachment{}, classified(ErrInvalid, StageInput, ReasonRecordSet)
			}
			entries := make([]materialEntry, 0, count)
			for index, entry := range segment.Entries {
				supplied := input.Entries[entryIndex+index]
				if supplied.Path != entry.Path || supplied.Mode != entry.Mode ||
					supplied.Size != entry.Size || uint64(len(supplied.Content)) != entry.Size {
					return materialAttachment{}, classified(ErrInvalid, StageInput, ReasonRecordSet)
				}
				contentCID, err := publication.RawPayloadCID(supplied.Content)
				if err != nil || !bytes.Equal(contentCID, entry.Blob.CID) {
					return materialAttachment{}, classified(ErrInvalid, StageInput, ReasonRecordSet)
				}
				entries = append(entries, materialEntry{
					content: bytes.Clone(supplied.Content),
					blob: publication.BlobReference{
						CID:      bytes.Clone(entry.Blob.CID),
						Size:     entry.Size,
						MIMEType: entry.Blob.MIMEType,
					},
				})
				managed[string(entry.Blob.CID)] = true
				custody += entry.Size
			}
			entryIndex += count
			attachment.segments = append(attachment.segments, materialSegment{
				summary: summaryOfSegment(segment),
				entries: entries,
			})
		case publication.SegmentFormPacked:
			if aligned {
				payloadIndex = segmentIndex
			}
			if payloadIndex >= len(payloads) {
				return materialAttachment{}, classified(ErrInvalid, StageInput, ReasonRecordSet)
			}
			payload := payloads[payloadIndex]
			if !aligned {
				payloadIndex++
			}
			if _, err := publication.DecodeSegmentPayload(payload, segment); err != nil {
				if errors.Is(err, publication.ErrFileSetPayload) {
					return materialAttachment{}, classified(ErrInvalid, StageInput, ReasonRecordSet)
				}
				return materialAttachment{}, err
			}
			attachment.segments = append(attachment.segments, materialSegment{
				summary: summaryOfSegment(segment),
				blob:    segment.Blob,
				payload: payload,
			})
		case publication.SegmentFormSettings:
			attachment.segments = append(attachment.segments, materialSegment{summary: summaryOfSegment(segment)})
		default:
			return materialAttachment{}, classified(ErrSchema, StageInput, ReasonCorrupt)
		}
	}
	if entryIndex != len(input.Entries) {
		return materialAttachment{}, classified(ErrInvalid, StageInput, ReasonRecordSet)
	}
	if !aligned && payloadIndex != len(payloads) {
		return materialAttachment{}, classified(ErrInvalid, StageInput, ReasonRecordSet)
	}
	if uint64(len(managed)) > uint64(limits.ManagedObjects) {
		return materialAttachment{}, NewFileSetCapacityError(
			fileSetCapacityManagedObjects,
			uint64(len(managed)),
			uint64(limits.ManagedObjects),
		)
	}
	if custody > limits.CustodyBytes {
		return materialAttachment{}, NewFileSetCapacityError(
			fileSetCapacityCustodyBytes,
			custody,
			limits.CustodyBytes,
		)
	}
	return attachment, nil
}

func validateObservationWithFileSet(
	input Observation,
	binding Binding,
	limits Limits,
	_ bool,
) (validatedObservation, error) {
	if err := validateBinding(input.Origin); err != nil || !sameBinding(input.Origin, binding) {
		return validatedObservation{}, classified(ErrInvalid, StageInput, ReasonBinding)
	}
	if err := validateContext(input.SuppliedContext, binding, limits); err != nil {
		if errors.Is(err, errContextLimit) {
			return validatedObservation{}, classified(ErrLimit, StageInput, ReasonContext)
		}
		return validatedObservation{}, classified(ErrInvalid, StageInput, ReasonContext)
	}
	if len(input.Snapshots) == 0 || len(input.Head) == 0 {
		return validatedObservation{}, classified(ErrInvalid, StageInput, ReasonRecordSet)
	}
	if len(input.Snapshots) > int(limits.SuppliedSnapshotCount) {
		return validatedObservation{}, classified(ErrLimit, StageInput, ReasonRecordSet)
	}
	if len(input.Head) > publication.MaxRecordBytes {
		return validatedObservation{}, classified(ErrLimit, StageInput, ReasonRecordSet)
	}
	total := uint64(len(input.Head))
	if total > limits.SuppliedTotalBytes {
		return validatedObservation{}, classified(ErrLimit, StageInput, ReasonRecordSet)
	}
	blocks := make([]validatedRecord, 0, len(input.Snapshots))
	byCID := make(map[string]validatedRecord, len(input.Snapshots))
	publicBlocks := make([]SnapshotBlock, 0, len(input.Snapshots))
	var last uint64
	for index, block := range input.Snapshots {
		if len(block.Raw) == 0 || len(block.Key) != publication.SequenceKeyLength || !utf8.ValidString(block.Key) {
			return validatedObservation{}, classified(ErrInvalid, StageInput, ReasonRecordSet)
		}
		if len(block.Raw) > publication.MaxFileSetRecordBytes {
			return validatedObservation{}, classified(ErrLimit, StageInput, ReasonRecordSet)
		}
		total += uint64(len(block.Raw))
		if total > limits.SuppliedTotalBytes {
			return validatedObservation{}, classified(ErrLimit, StageInput, ReasonRecordSet)
		}
		sequence, err := publication.ParseSequenceKey(block.Key)
		if err != nil || (index > 0 && sequence <= last) {
			return validatedObservation{}, classified(ErrInvalid, StageInput, ReasonRecordSet)
		}
		last = sequence
		record, err := publication.DecodeSnapshot(block.Raw)
		if err != nil || record.Vault != binding.Vault || record.PublicationSeq != sequence {
			return validatedObservation{}, classified(ErrInvalid, StageInput, ReasonRecordSet)
		}
		cid, err := publication.RecordCID(block.Raw)
		if err != nil {
			return validatedObservation{}, classified(ErrInvalid, StageInput, ReasonRecordSet)
		}
		key := string(cid)
		if _, exists := byCID[key]; exists {
			return validatedObservation{}, classified(ErrInvalid, StageInput, ReasonRecordSet)
		}
		ref := RecordReference{Key: block.Key, CID: bytes.Clone(cid), Sequence: sequence}
		validated := validatedRecord{ref: ref, raw: bytes.Clone(block.Raw)}
		blocks = append(blocks, validated)
		byCID[key] = validated
		publicBlocks = append(publicBlocks, SnapshotBlock{Key: block.Key, Raw: bytes.Clone(block.Raw)})
	}
	for _, block := range blocks {
		record, err := publication.DecodeSnapshot(block.raw)
		if err != nil {
			return validatedObservation{}, classified(ErrInvalid, StageInput, ReasonRecordSet)
		}
		if len(record.Parent) == 0 {
			continue
		}
		if parent, ok := byCID[string(record.Parent)]; ok {
			if err := publication.VerifySuccessor(parent.raw, block.raw, block.ref.Key); err != nil {
				return validatedObservation{}, classified(ErrInvalid, StageInput, ReasonRecordSet)
			}
		}
	}
	head, err := publication.DecodeHead(input.Head)
	if err != nil || head.Vault != binding.Vault {
		return validatedObservation{}, classified(ErrInvalid, StageInput, ReasonRecordSet)
	}
	var candidate validatedRecord
	found := false
	for _, block := range blocks {
		if block.ref.Sequence == head.PublicationSeq && bytes.Equal(block.ref.CID, head.SnapshotCID) {
			candidate = block
			found = true
			break
		}
	}
	if !found || publication.VerifyHeadBinding(input.Head, candidate.raw, candidate.ref.Key) != nil {
		return validatedObservation{}, classified(ErrInvalid, StageInput, ReasonRecordSet)
	}
	setDigest := makeSetDigest(publicBlocks)
	observationDigest, err := makeObservationDigest(input.Origin, input.SuppliedContext, input.Head, setDigest)
	if err != nil {
		return validatedObservation{}, classified(ErrInvalid, StageInput, ReasonRecordSet)
	}
	id := domainHash("systems.lamb.dottie.local-observation-id.v1", observationDigest[:])
	return validatedObservation{
		blocks:            blocks,
		byCID:             byCID,
		candidate:         candidate,
		context:           cloneContext(input.SuppliedContext),
		setDigest:         setDigest,
		observationDigest: observationDigest,
		observationID:     id,
		head:              bytes.Clone(input.Head),
	}, nil
}

func (s *Store) Load(ctx context.Context) (Floor, bool, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if err := s.checkContext(ctx, StageLoad); err != nil {
		return zeroFloor(), false, err
	}
	state, err := s.readState(ctx, s.db, StageLoad)
	if err != nil {
		return zeroFloor(), false, err
	}
	mutationRevision, err := s.reconcileAttemptMutationRevision(ctx, s.db, StageLoad)
	if err != nil {
		return zeroFloor(), false, err
	}
	s.attemptMutationRevision = mutationRevision
	s.needsReadback = false
	if state.floor == nil {
		return zeroFloor(), false, nil
	}
	return cloneFloor(*state.floor), true, nil
}

func (s *Store) History(ctx context.Context, afterRevision uint64, limit uint32) (HistoryPage, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if err := s.checkContext(ctx, StageHistory); err != nil {
		return HistoryPage{}, err
	}
	if err := s.requireReadback(StageHistory); err != nil {
		return HistoryPage{}, err
	}
	if limit == 0 || limit > 100 || limit > s.limits.HistoryPageEvents || afterRevision > publication.MaxSequence {
		return HistoryPage{}, classified(ErrInvalid, StageInput, ReasonLimits)
	}
	if _, err := s.readState(ctx, s.db, StageHistory); err != nil {
		return HistoryPage{}, err
	}
	rows, err := s.db.QueryContext(
		ctx,
		"SELECT revision,mode,reason,stop,old_floor,new_floor,body,digest FROM accepted_events WHERE revision>? ORDER BY revision LIMIT ?",
		afterRevision,
		limit+1,
	)
	if err != nil {
		return HistoryPage{}, storageFailure(ctx, StageHistory, err)
	}
	defer rows.Close()
	page := HistoryPage{
		Events:       make([]HistoryEvent, 0, limit),
		Records:      make([]RecordEvidence, 0),
		NextRevision: afterRevision,
	}
	seenRecords := make(map[string]bool)
	var evidenceBytes uint64
	for rows.Next() {
		values, scanErr := scanRawValues(rows, 8)
		if scanErr != nil {
			return HistoryPage{}, storageFailure(ctx, StageHistory, scanErr)
		}
		revisionValue, revisionOK := rawInt64(values[0])
		mode, modeOK := values[1].(string)
		reason, reasonOK := values[2].(string)
		stop, stopOK := values[3].(string)
		oldRaw, oldOK := rawNullableBytes(values[4])
		newRaw, newOK := rawBytes(values[5])
		body, bodyOK := rawBytes(values[6])
		digest, digestOK := rawBytes(values[7])
		if !revisionOK || revisionValue < 0 || !modeOK || !reasonOK || !stopOK || !oldOK || !newOK || !bodyOK ||
			!digestOK {
			return HistoryPage{}, classified(ErrSchema, StageHistory, ReasonCorrupt)
		}
		revision := uint64(revisionValue)
		if len(page.Events) >= int(limit) {
			page.HasMore = true
			break
		}
		var wire eventBodyWire
		if strictJSON(body, &wire) != nil || wire.Version != 1 || wire.Mode != mode || wire.Reason != reason ||
			wire.Stop != stop ||
			len(digest) != 32 {
			return HistoryPage{}, classified(ErrSchema, StageHistory, ReasonCorrupt)
		}
		calculated := domainHash("systems.lamb.dottie.local-publication-event.v1", body)
		if !bytes.Equal(calculated[:], digest) {
			return HistoryPage{}, classified(ErrSchema, StageHistory, ReasonCorrupt)
		}
		newFloor, err := decodeFloor(newRaw)
		if err != nil {
			return HistoryPage{}, classified(ErrSchema, StageHistory, ReasonCorrupt)
		}
		var oldFloor *Floor
		if len(oldRaw) > 0 {
			floor, err := decodeFloor(oldRaw)
			if err != nil {
				return HistoryPage{}, classified(ErrSchema, StageHistory, ReasonCorrupt)
			}
			oldFloor = &floor
		}
		trace := make([]RecordReference, 0, len(wire.Trace))
		newEvidenceBytes := uint64(len(body) + len(digest) + 8)
		toAdd := make([]RecordEvidence, 0)
		pendingRecords := make(map[string]bool)
		for _, refWire := range wire.Trace {
			if len(refWire.CID) == 0 || len(refWire.CID) > publication.MaxCIDBytes ||
				len(refWire.Key) != publication.SequenceKeyLength {
				return HistoryPage{}, classified(ErrSchema, StageHistory, ReasonCorrupt)
			}
			ref := RecordReference{Key: refWire.Key, CID: bytes.Clone(refWire.CID), Sequence: refWire.Sequence}
			trace = append(trace, ref)
			if seenRecords[string(ref.CID)] || pendingRecords[string(ref.CID)] {
				continue
			}
			record, err := s.loadRecordByCID(ctx, s.db, ref.CID, ref.Key, ref.Sequence, StageHistory)
			if err != nil {
				return HistoryPage{}, err
			}
			pendingRecords[string(ref.CID)] = true
			toAdd = append(toAdd, RecordEvidence{Reference: cloneReference(ref), Raw: bytes.Clone(record.raw)})
			newEvidenceBytes += recordLogicalBytes(record)
		}
		if oldFloor != nil {
			anchorRef := RecordReference{
				Key:      oldFloor.SnapshotKey,
				CID:      bytes.Clone(oldFloor.RecordCID),
				Sequence: oldFloor.Sequence,
			}
			if !seenRecords[string(anchorRef.CID)] && !pendingRecords[string(anchorRef.CID)] {
				anchor, err := s.loadRecordByCID(
					ctx,
					s.db,
					anchorRef.CID,
					anchorRef.Key,
					anchorRef.Sequence,
					StageHistory,
				)
				if err != nil {
					return HistoryPage{}, err
				}
				pendingRecords[string(anchorRef.CID)] = true
				toAdd = append(
					toAdd,
					RecordEvidence{Reference: cloneReference(anchorRef), Raw: bytes.Clone(anchor.raw)},
				)
				newEvidenceBytes += recordLogicalBytes(anchor)
			}
		}
		if evidenceBytes+newEvidenceBytes > s.limits.HistoryEvidenceBytes {
			if len(page.Events) == 0 {
				return HistoryPage{}, classified(ErrLimit, StageHistory, ReasonCapacity)
			}
			page.HasMore = true
			break
		}
		event := HistoryEvent{
			Revision:          revision,
			Mode:              Mode(mode),
			Reason:            Reason(reason),
			Stop:              stop,
			OldFloor:          cloneFloorPointer(oldFloor),
			NewFloor:          cloneFloor(newFloor),
			Trace:             cloneReferences(trace),
			ObservationDigest: copyHash(wire.ObservationDigest),
			SuppliedSetDigest: copyHash(wire.SuppliedSetDigest),
			EventDigest:       calculated,
		}
		page.Events = append(page.Events, event)
		for _, record := range toAdd {
			seenRecords[string(record.Reference.CID)] = true
			page.Records = append(page.Records, record)
		}
		evidenceBytes += newEvidenceBytes
		page.NextRevision = revision
	}
	if err := rows.Err(); err != nil {
		return HistoryPage{}, storageFailure(ctx, StageHistory, err)
	}
	if err := rows.Close(); err != nil {
		return HistoryPage{}, storageFailure(ctx, StageHistory, err)
	}
	if len(page.Events) == int(limit) {
		var more int
		var moreValue any
		if err := s.db.QueryRowContext(ctx, "SELECT EXISTS(SELECT 1 FROM accepted_events WHERE revision>?)", page.NextRevision).
			Scan(&moreValue); err != nil {
			return HistoryPage{}, storageFailure(ctx, StageHistory, err)
		}
		moreInt, ok := rawInt64(moreValue)
		if !ok || (moreInt != 0 && moreInt != 1) {
			return HistoryPage{}, classified(ErrSchema, StageHistory, ReasonCorrupt)
		}
		more = int(moreInt)
		page.HasMore = more != 0
	}
	return page, nil
}

func (s *Store) RejectAttempt(ctx context.Context, id [16]byte, expectedToken [32]byte) (Attempt, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if err := s.checkContext(ctx, StageReject); err != nil {
		return Attempt{}, err
	}
	if err := s.requireReadback(StageReject); err != nil {
		return Attempt{}, err
	}
	if _, err := s.readState(ctx, s.db, StageReject); err != nil {
		return Attempt{}, err
	}
	stored, err := s.loadStoredAttempt(ctx, s.db, id, StageReject)
	if err != nil {
		return Attempt{}, err
	}
	if !bytes.Equal(stored.stateDigest, expectedToken[:]) {
		return Attempt{}, classified(ErrConsent, StageReject, ReasonStale)
	}
	if err := rejectableAttempt(stored, StageReject); err != nil {
		return Attempt{}, err
	}
	if err := s.preflightSidecars(); err != nil {
		return Attempt{}, storageFailure(ctx, StageReject, err)
	}
	var nextMutation uint64
	var rejectedAttempt Attempt
	err = s.withTx(ctx, StageReject, func(tx *sql.Tx) error {
		fresh, err := s.loadStoredAttempt(ctx, tx, id, StageReject)
		if err != nil {
			return err
		}
		if !bytes.Equal(fresh.stateDigest, expectedToken[:]) {
			return classified(ErrConsent, StageReject, ReasonStale)
		}
		if err := rejectableAttempt(fresh, StageReject); err != nil {
			return err
		}
		outcome, retirement, err := s.rejectionEvidence(fresh)
		if err != nil {
			return err
		}
		if _, err := s.updateAttemptTx(
			ctx,
			tx,
			fresh,
			AttemptMayHaveSubmitted,
			OutcomeRejected,
			"",
			"outcome",
			outcome,
			nil,
			"outcome-provider-rejected",
			nil,
			nil,
			StageReject,
		); err != nil {
			return err
		}
		fresh.outcome = OutcomeRejected
		fresh.terminal = bytes.Clone(outcome)
		var newStateDigest [32]byte
		nextMutation, err = s.updateAttemptTx(
			ctx,
			tx,
			fresh,
			AttemptRetiredAbandoned,
			OutcomeRejected,
			"",
			"retirement",
			retirement,
			retirement,
			"retired-abandoned",
			nil,
			&newStateDigest,
			StageReject,
		)
		if err != nil {
			return err
		}
		rejectedAttempt = projectAttempt(
			fresh.core,
			AttemptRetiredAbandoned,
			OutcomeRejected,
			"",
			nextMutation,
			AvailabilityUnchecked,
		)
		rejectedAttempt.StateDigest = newStateDigest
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
				return classified(ErrStorage, StageReject, ReasonIO)
			}
		}
		return nil
	})
	if err != nil {
		return Attempt{}, err
	}
	s.attemptMutationRevision = nextMutation
	return rejectedAttempt, nil
}

func rejectableAttempt(stored storedAttempt, stage Stage) error {
	if stored.lifecycle != AttemptMayHaveSubmitted || stored.blocked != "" {
		return classified(ErrConsent, stage, ReasonTransition)
	}
	if stored.outcome != OutcomeUnresolved && stored.outcome != OutcomeAbsentUnresolved {
		return classified(ErrContinuity, stage, ReasonTransition)
	}
	return nil
}

func (s *Store) rejectionEvidence(stored storedAttempt) ([]byte, []byte, error) {
	outcome, err := encodeAttemptEvidence(attemptEvidenceWire{
		Version: 1, Role: "outcome", AttemptedKey: stored.core.SnapshotKey,
		PredecessorRecord: bytes.Clone(stored.core.PredecessorRecord), Outcome: string(OutcomeRejected),
	})
	if err != nil || uint64(len(outcome)) > s.attemptLimits.EvidenceSlotBytes {
		return nil, nil, classified(ErrLimit, StageReject, ReasonCapacity)
	}
	retirement, err := encodeAttemptEvidence(attemptEvidenceWire{
		Version: 1, Role: "retirement", AttemptedKey: stored.core.SnapshotKey,
		AttemptedRecord: bytes.Clone(stored.core.SnapshotRecord), Outcome: string(OutcomeRejected),
	})
	if err != nil || uint64(len(retirement)) > s.attemptLimits.EvidenceSlotBytes {
		return nil, nil, classified(ErrLimit, StageReject, ReasonCapacity)
	}
	return outcome, retirement, nil
}

func Inspect(ctx context.Context, directory string, binding Binding) (Inspection, error) {
	if err := ctx.Err(); err != nil {
		return Inspection{}, canceled(StageInspect, err)
	}
	if err := validateBinding(binding); err != nil {
		return Inspection{}, classified(ErrInvalid, StageInspect, ReasonBinding)
	}
	if !filepath.IsAbs(directory) || filepath.Clean(directory) != directory {
		return Inspection{}, classified(ErrInvalid, StageInspect, ReasonBinding)
	}
	if _, err := os.Lstat(directory); err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return Inspection{}, classified(ErrSchema, StageInspect, ReasonPositionAbsent)
		}
		return Inspection{}, classified(ErrStorage, StageInspect, ReasonIO)
	}
	if err := checkPrivateDirectory(directory); err != nil {
		return Inspection{}, classified(ErrStorage, StageInspect, ReasonIO)
	}
	databasePath := filepath.Join(directory, "publication.db")
	if _, err := os.Lstat(databasePath); err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return Inspection{}, classified(ErrSchema, StageInspect, ReasonPositionAbsent)
		}
		return Inspection{}, classified(ErrStorage, StageInspect, ReasonIO)
	}
	if err := preflightFile(databasePath); err != nil {
		return Inspection{}, classified(ErrStorage, StageInspect, ReasonIO)
	}
	if err := probeStoreLifetimeLock(directory); err != nil {
		return Inspection{}, err
	}
	if err := refuseUncheckpointedWAL(databasePath); err != nil {
		return Inspection{}, err
	}
	probe, err := probeSchemaImmutable(databasePath, binding, DefaultLimits(), DefaultAttemptLimits())
	if err != nil {
		return Inspection{}, inspectionProbeError(err)
	}
	if probe.initial {
		return Inspection{}, classified(ErrSchema, StageInspect, ReasonPositionAbsent)
	}
	if !probe.recognized {
		return Inspection{}, classified(ErrSchema, StageInspect, ReasonSchema)
	}
	if probe.version != 4 {
		return Inspection{}, classified(ErrSchema, StageInspect, ReasonRebuildRequired)
	}
	return readInspection(ctx, databasePath, binding)
}
