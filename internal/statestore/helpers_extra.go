package statestore

import (
	"bytes"
	"context"
	"crypto/rand"
	"database/sql"
	"encoding/binary"
	"errors"
	"io"
	"maps"
	"math"
	"os"
	"path/filepath"
	"strings"
	"syscall"
	"time"

	"golang.org/x/sys/unix"

	"github.com/lamb-systems/dottie/internal/publication"
)

func initializeSchema(
	ctx context.Context,
	conn *sql.Conn,
	bindingValue Binding,
	limitsValue Limits,
	attemptLimitsValue AttemptLimits,
	rootFD int,
) error {
	tx, err := conn.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	rollback := true
	defer func() {
		if rollback {
			_ = tx.Rollback()
		}
	}()
	inventory, err := schemaInventoryForVersion(4)
	if err != nil {
		return err
	}
	for _, statement := range inventory.Statements {
		if _, err := tx.ExecContext(ctx, statement); err != nil {
			return err
		}
	}
	binding, err := encodeBinding(bindingValue)
	if err != nil {
		return err
	}
	limits, err := encodeLimits(limitsValue)
	if err != nil {
		return err
	}
	attemptLimits, err := encodeAttemptLimits(attemptLimitsValue)
	if err != nil {
		return err
	}
	var dbid [32]byte
	for allZero(dbid[:]) {
		if _, err := rand.Read(dbid[:]); err != nil {
			return err
		}
	}
	if _, err := tx.ExecContext(
		ctx,
		"INSERT INTO store_meta(key,value) VALUES ('database_id',?),('revision',?),('generation',?),('binding',?),('limits',?),('attempt_limits',?),('attempt_mutation_revision',?)",
		dbid[:],
		uint64Bytes(0),
		uint64Bytes(0),
		binding,
		limits,
		attemptLimits,
		uint64Bytes(0),
	); err != nil {
		return err
	}
	if _, err := tx.ExecContext(ctx, "PRAGMA application_id=1146376242"); err != nil {
		return err
	}
	if _, err := tx.ExecContext(ctx, "PRAGMA user_version=4"); err != nil {
		return err
	}
	if err := checkSchemaVersion(ctx, tx, 4); err != nil {
		return err
	}
	if err := checkAttemptMetadata(ctx, tx, attemptLimitsValue); err != nil {
		return err
	}
	if err := unix.Fsync(rootFD); err != nil {
		return err
	}
	if err := tx.Commit(); err != nil {
		return classified(ErrStorage, StageOpen, ReasonCommitUnknown)
	}
	rollback = false
	return nil
}

func compareMetadata(ctx context.Context, conn queryer, binding Binding, limits Limits) error {
	wantedBinding, _ := encodeBinding(binding)
	wantedLimits, _ := encodeLimits(limits)
	gotBinding, bindingErr := readValueBounded(ctx, conn, "binding", 16384)
	gotLimits, limitsErr := readValueBounded(ctx, conn, "limits", 16384)
	if bindingErr != nil {
		return storedOrQueryError(ctx, StageOpen, bindingErr)
	}
	if limitsErr != nil {
		return storedOrQueryError(ctx, StageOpen, limitsErr)
	}
	if !bytes.Equal(gotBinding, wantedBinding) {
		return classified(ErrInvalid, StageOpen, ReasonBinding)
	}
	if !bytes.Equal(gotLimits, wantedLimits) {
		return classified(ErrInvalid, StageOpen, ReasonLimits)
	}
	return nil
}

func checkSchema(ctx context.Context, conn queryer) error {
	var appID, version int
	if err := conn.QueryRowContext(ctx, "PRAGMA application_id").Scan(&appID); err != nil {
		return err
	}
	if err := conn.QueryRowContext(ctx, "PRAGMA user_version").Scan(&version); err != nil {
		return err
	}
	if appID != applicationID || version != 4 {
		return errSchemaMismatch
	}
	rows, err := conn.QueryContext(
		ctx,
		"SELECT name,type,sql FROM sqlite_master WHERE name NOT GLOB 'sqlite_*' ORDER BY name",
	)
	if err != nil {
		return err
	}
	objects := map[string]string{}
	definitions := map[string]string{}
	for rows.Next() {
		var name, kind, sql string
		if err := rows.Scan(&name, &kind, &sql); err != nil {
			_ = rows.Close()
			return err
		}
		objects[name] = kind
		definitions[name] = sql
	}
	if err := rows.Err(); err != nil {
		_ = rows.Close()
		return err
	}
	if err := rows.Close(); err != nil {
		return err
	}
	inventory, err := schemaInventoryForVersion(4)
	if err != nil {
		return err
	}
	if !sameObjects(objects, inventory.Objects) {
		return errSchemaMismatch
	}
	metaRows, err := conn.QueryContext(ctx, "SELECT key FROM store_meta ORDER BY key")
	if err != nil {
		return err
	}
	metaKeys := make([]string, 0, 7)
	for metaRows.Next() {
		var key string
		if err := metaRows.Scan(&key); err != nil {
			_ = metaRows.Close()
			return err
		}
		metaKeys = append(metaKeys, key)
	}
	if err := metaRows.Err(); err != nil {
		_ = metaRows.Close()
		return err
	}
	if err := metaRows.Close(); err != nil {
		return err
	}
	if !equalStrings(metaKeys, inventory.MetadataKeys) {
		return errSchemaMismatch
	}
	for _, statement := range inventory.Statements {
		name := statementTableName(statement)
		if strings.TrimSpace(definitions[name]) != statement {
			return errSchemaMismatch
		}
	}
	return nil
}

func uint64Bytes(value uint64) []byte {
	var out [8]byte
	binary.BigEndian.PutUint64(out[:], value)
	return out[:]
}

func preflightStoreFiles(directory string) error {
	for _, name := range []string{storeLockName, storeDatabaseName, storeWalName, storeShmName} {
		if err := preflightFile(filepath.Join(directory, name)); err != nil {
			return err
		}
	}
	return nil
}

func secureCreatedSidecars(directory string) error {
	for _, name := range []string{"publication.db-wal", "publication.db-shm"} {
		path := filepath.Join(directory, name)
		info, err := os.Lstat(path)
		if errors.Is(err, os.ErrNotExist) {
			continue
		}
		if err != nil || info.Mode()&os.ModeSymlink != 0 || !info.Mode().IsRegular() {
			return errors.New("sidecar")
		}
		stat, ok := info.Sys().(*syscall.Stat_t)
		if !ok || stat.Uid != uint32(os.Geteuid()) {
			return errors.New("sidecar")
		}
		if info.Mode().Perm() != 0o600 {
			if err := os.Chmod(path, 0o600); err != nil {
				return err
			}
		}
	}
	return nil
}

func readMeta(ctx context.Context, q interface {
	QueryRowContext(context.Context, string, ...any) *sql.Row
}, key string) ([]byte, error) {
	return readValueBounded(ctx, q, key, 8)
}

func IsRebuildRequired(err error) bool {
	var refused *Error
	if !errors.As(err, &refused) {
		return false
	}
	return refused.Reason() == ReasonRebuildRequired
}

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

func countEventKind(kinds []string, target string) uint32 {
	var count uint32
	for _, kind := range kinds {
		if kind == target {
			count++
		}
	}
	return count
}

func validAttemptEventKind(kind string) bool {
	for _, candidate := range attemptEventKinds {
		if kind == candidate {
			return true
		}
	}
	return false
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

func validateExpectedAcceptedFloor(floor Floor, binding Binding, limits Limits, stage Stage) error {
	if validateBinding(floor.Binding) != nil || !sameBinding(floor.Binding, binding) {
		return classified(ErrInvalid, stage, ReasonBinding)
	}
	if len(floor.AnchorCID) == 0 || len(floor.AnchorCID) > publication.MaxCIDBytes || len(floor.Head) == 0 ||
		len(floor.Head) > publication.MaxRecordBytes ||
		len(floor.RecordCID) == 0 ||
		len(floor.RecordCID) > publication.MaxCIDBytes ||
		len(floor.SnapshotKey) != publication.SequenceKeyLength ||
		(floor.Provenance != ProvenanceFirst && floor.Provenance != ProvenanceReplace) ||
		allZero(floor.DatabaseID[:]) {
		return classified(ErrInvalid, stage, ReasonRecordSet)
	}
	if err := validatePersistedFloor(floor, binding, floor.DatabaseID, limits); err != nil {
		return classified(ErrInvalid, stage, ReasonRecordSet)
	}
	return nil
}

func sameAcceptedFloor(left, right Floor) bool {
	return left.DatabaseID == right.DatabaseID &&
		left.Revision == right.Revision &&
		left.Generation == right.Generation &&
		left.Provenance == right.Provenance &&
		bytes.Equal(left.AnchorCID, right.AnchorCID) &&
		sameBinding(left.Binding, right.Binding) &&
		sameAcceptedContext(left.SuppliedContext, right.SuppliedContext) &&
		bytes.Equal(left.Head, right.Head) &&
		left.SnapshotKey == right.SnapshotKey &&
		left.Sequence == right.Sequence &&
		left.PublicationID == right.PublicationID &&
		bytes.Equal(left.RecordCID, right.RecordCID) &&
		sameSegmentSummaries(left.Segments, right.Segments) &&
		left.ObservationDigest == right.ObservationDigest &&
		left.AcceptedEventDigest == right.AcceptedEventDigest
}

func sameAcceptedContext(left, right SuppliedContext) bool {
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

func classifyAcceptedMaterialDirectory(err error, stage Stage) error {
	if errors.Is(err, unix.ENOENT) {
		return classified(ErrStorage, stage, ReasonMaterialMissing)
	}
	return classified(ErrStorage, stage, ReasonIO)
}

func classifyAcceptedMaterialRead(err error, stage Stage) error {
	if errors.Is(err, unix.ENOENT) {
		return classified(ErrStorage, stage, ReasonMaterialMissing)
	}
	if errors.Is(err, errUnsafePayloadObject) || errors.Is(err, unix.ELOOP) {
		return classified(ErrStorage, stage, ReasonMaterialUnsafe)
	}
	if errors.Is(err, errCorruptPayloadObject) || errors.Is(err, io.ErrUnexpectedEOF) {
		return classified(ErrStorage, stage, ReasonMaterialCorrupt)
	}
	return classified(ErrStorage, stage, ReasonIO)
}

func checkedAttemptAdd(left, right uint64) (uint64, bool) {
	if ^uint64(0)-left < right {
		return 0, false
	}
	return left + right, true
}

func maximumAttemptEventKind() string {
	maximum := attemptEventKinds[0]
	for _, candidate := range attemptEventKinds[1:] {
		if len(candidate) > len(maximum) {
			maximum = candidate
		}
	}
	return maximum
}

func cloneSuppliedView(view SuppliedRepositoryView) SuppliedRepositoryView {
	out := SuppliedRepositoryView{
		Origin:          view.Origin,
		Scope:           view.Scope,
		SuppliedContext: cloneContext(view.SuppliedContext),
		Head:            bytes.Clone(view.Head),
		Snapshots:       cloneSnapshotBlocks(view.Snapshots),
	}
	return out
}

func validLifecycle(value AttemptLifecycle) bool {
	switch value {
	case AttemptPrepared, AttemptUploadStarted, AttemptMayHaveSubmitted, AttemptRetiredSuccess, AttemptRetiredAbandoned:
		return true
	default:
		return false
	}
}

func validOutcome(value AttemptOutcome) bool {
	switch value {
	case OutcomeNotSubmitted,
		OutcomeUnresolved,
		OutcomeAbsentUnresolved,
		OutcomeCurrent,
		OutcomeSuperseded,
		OutcomeLostFence,
		OutcomeRejected:
		return true
	default:
		return false
	}
}

func uploadedEntriesMatch(uploaded []PayloadEntryReference, segments []publication.SnapshotSegment) bool {
	total := 0
	for _, segment := range segments {
		if segment.Form != publication.SegmentFormEntries {
			continue
		}
		for index, entry := range segment.Entries {
			if total+index >= len(uploaded) {
				return false
			}
			supplied := uploaded[total+index]
			if supplied.Path != entry.Path || supplied.Size != entry.Size ||
				!bytes.Equal(supplied.CID, entry.Blob.CID) {
				return false
			}
		}
		total += len(segment.Entries)
	}
	return total == len(uploaded)
}

func reviewMatches(wire localReviewWire, review LocalReviewContext) bool {
	return len(wire.SelectionDigest) == 32 && len(wire.ApprovalDigest) == 32 &&
		bytes.Equal(wire.SelectionDigest, review.SelectionDigest[:]) &&
		wire.SelectionRevision == review.SelectionRevision &&
		bytes.Equal(wire.ApprovalDigest, review.ApprovalDigest[:]) &&
		wire.ApprovalRevision == review.ApprovalRevision
}

func sameCapturedFloor(wire *floorWire, floor *Floor) bool {
	if wire == nil || floor == nil {
		return wire == nil && floor == nil
	}
	encoded, err := canonicalJSON(wire)
	if err != nil {
		return false
	}
	current, err := encodeFloor(*floor)
	if err != nil {
		return false
	}
	return bytes.Equal(encoded, current)
}

func samePolicy(left, right *Policy) bool {
	if left == nil || right == nil {
		return left == nil && right == nil
	}
	return left.Revision == right.Revision && left.OwnerOnly == right.OwnerOnly &&
		bytes.Equal(left.Identity, right.Identity)
}

func attemptIDFromCore(core attemptCoreWire) [16]byte {
	var id [16]byte
	copy(id[:], core.AttemptID)
	return id
}

func terminalOutcome(outcome AttemptOutcome) bool {
	return outcome == OutcomeCurrent || outcome == OutcomeSuperseded || outcome == OutcomeLostFence ||
		outcome == OutcomeRejected
}

func terminalEvidenceExtends(old, next []byte) bool {
	var previous, refreshed attemptEvidenceWire
	if strictJSON(old, &previous) != nil || strictJSON(next, &refreshed) != nil || previous.Role != "outcome" ||
		refreshed.Role != "outcome" ||
		previous.AttemptedKey != refreshed.AttemptedKey ||
		!bytes.Equal(previous.AttemptedRecord, refreshed.AttemptedRecord) ||
		!bytes.Equal(previous.PredecessorRecord, refreshed.PredecessorRecord) ||
		len(previous.Suffix) == 0 ||
		len(previous.Suffix) > len(refreshed.Suffix) {
		return false
	}
	for index, block := range previous.Suffix {
		if block.Key != refreshed.Suffix[index].Key || !bytes.Equal(block.Raw, refreshed.Suffix[index].Raw) {
			return false
		}
	}
	return true
}

func validAttemptEvidenceRole(databaseRole, wireRole string) bool {
	switch databaseRole {
	case "submission":
		return wireRole == "submission"
	case "outcome":
		return wireRole == "outcome"
	case "retirement":
		return wireRole == "retirement" || wireRole == "outcome"
	default:
		return false
	}
}

func attemptOutcomeForEvent(kind string) (AttemptOutcome, bool) {
	switch kind {
	case "outcome-observed-absent-unresolved":
		return OutcomeAbsentUnresolved, true
	case "outcome-observed-current":
		return OutcomeCurrent, true
	case "outcome-committed-superseded":
		return OutcomeSuperseded, true
	case "outcome-lost-fence":
		return OutcomeLostFence, true
	case "outcome-provider-rejected":
		return OutcomeRejected, true
	default:
		return "", false
	}
}

func attemptOutcomeTransitionAllowed(previous, next AttemptOutcome) bool {
	if previous == next {
		return false
	}
	switch previous {
	case OutcomeUnresolved, OutcomeAbsentUnresolved:
		return next == OutcomeAbsentUnresolved || next == OutcomeCurrent || next == OutcomeSuperseded ||
			next == OutcomeLostFence ||
			next == OutcomeRejected
	case OutcomeCurrent:
		return next == OutcomeSuperseded
	default:
		return false
	}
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

func readInspection(ctx context.Context, databasePath string, binding Binding) (Inspection, error) {
	db, err := sql.Open("sqlite", dbImmutableDSN(databasePath))
	if err != nil {
		return Inspection{}, classified(ErrStorage, StageInspect, ReasonIO)
	}
	db.SetMaxOpenConns(1)
	db.SetMaxIdleConns(1)
	defer func() { _ = db.Close() }()
	conn, err := db.Conn(ctx)
	if err != nil {
		return Inspection{}, classified(ErrStorage, StageInspect, ReasonIO)
	}
	defer func() { _ = conn.Close() }()
	wantedBinding, err := encodeBinding(binding)
	if err != nil {
		return Inspection{}, classified(ErrInvalid, StageInspect, ReasonBinding)
	}
	storedBinding, err := readValueBounded(ctx, conn, "binding", 16384)
	if err != nil {
		return Inspection{}, storedOrQueryError(ctx, StageInspect, err)
	}
	if !bytes.Equal(storedBinding, wantedBinding) {
		return Inspection{}, classified(ErrInvalid, StageInspect, ReasonBinding)
	}
	databaseID, err := readValueBounded(ctx, conn, "database_id", 32)
	if err != nil {
		return Inspection{}, storedOrQueryError(ctx, StageInspect, err)
	}
	if len(databaseID) != 32 || allZero(databaseID) {
		return Inspection{}, classified(ErrSchema, StageInspect, ReasonCorrupt)
	}
	revision, err := readStoredCount(ctx, conn, "revision")
	if err != nil {
		return Inspection{}, err
	}
	generation, err := readStoredCount(ctx, conn, "generation")
	if err != nil {
		return Inspection{}, err
	}
	encodedFloor, present, err := readStoredFloor(ctx, conn)
	if err != nil {
		return Inspection{}, err
	}
	if !present {
		return Inspection{Floor: zeroFloor(), Present: false}, nil
	}
	floor, err := decodeFloor(encodedFloor)
	if err != nil {
		return Inspection{}, classified(ErrSchema, StageInspect, ReasonCorrupt)
	}
	var id [32]byte
	copy(id[:], databaseID)
	if validatePersistedFloor(floor, binding, id, DefaultLimits()) != nil || floor.Revision != revision ||
		floor.Generation != generation {
		return Inspection{}, classified(ErrSchema, StageInspect, ReasonCorrupt)
	}
	return Inspection{Floor: cloneFloor(floor), Present: true}, nil
}

func readStoredCount(ctx context.Context, conn *sql.Conn, key string) (uint64, error) {
	raw, err := readMeta(ctx, conn, key)
	if err != nil {
		return 0, storedOrQueryError(ctx, StageInspect, err)
	}
	if len(raw) != 8 {
		return 0, classified(ErrSchema, StageInspect, ReasonCorrupt)
	}
	value := binary.BigEndian.Uint64(raw)
	if value > publication.MaxSequence {
		return 0, classified(ErrSchema, StageInspect, ReasonCorrupt)
	}
	return value, nil
}

func readStoredFloor(ctx context.Context, conn *sql.Conn) ([]byte, bool, error) {
	var lengthValue any
	err := conn.QueryRowContext(ctx, "SELECT length(floor) FROM active_floor WHERE singleton=1").Scan(&lengthValue)
	if errors.Is(err, sql.ErrNoRows) {
		return nil, false, nil
	}
	if err != nil {
		return nil, false, storageFailure(ctx, StageInspect, err)
	}
	length, ok := lengthValue.(int64)
	if !ok || length <= 0 || length > 65536 {
		return nil, false, classified(ErrSchema, StageInspect, ReasonCorrupt)
	}
	var value any
	if err := conn.QueryRowContext(ctx, "SELECT floor FROM active_floor WHERE singleton=1").Scan(&value); err != nil {
		return nil, false, storageFailure(ctx, StageInspect, err)
	}
	encoded, ok := value.([]byte)
	if !ok || int64(len(encoded)) != length {
		return nil, false, classified(ErrSchema, StageInspect, ReasonCorrupt)
	}
	return encoded, true, nil
}

func probeStoreLifetimeLock(directory string) error {
	path := filepath.Join(directory, "publication.db.lock")
	if _, err := os.Lstat(path); err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return nil
		}
		return classified(ErrStorage, StageInspect, ReasonIO)
	}
	fd, err := syscall.Open(path, syscall.O_RDONLY|syscall.O_CLOEXEC|syscall.O_NOFOLLOW|syscall.O_NONBLOCK, 0)
	if err != nil {
		return classified(ErrStorage, StageInspect, ReasonIO)
	}
	defer func() { _ = syscall.Close(fd) }()
	if err := syscall.Flock(fd, syscall.LOCK_SH|syscall.LOCK_NB); err != nil {
		if errors.Is(err, syscall.EWOULDBLOCK) || errors.Is(err, syscall.EAGAIN) {
			return classified(ErrLocked, StageInspect, ReasonLocked)
		}
		return classified(ErrStorage, StageInspect, ReasonIO)
	}
	if err := syscall.Flock(fd, syscall.LOCK_UN); err != nil {
		return classified(ErrStorage, StageInspect, ReasonIO)
	}
	return nil
}

func refuseUncheckpointedWAL(databasePath string) error {
	info, err := os.Lstat(databasePath + "-wal")
	if errors.Is(err, os.ErrNotExist) {
		return nil
	}
	if err != nil {
		return classified(ErrStorage, StageInspect, ReasonIO)
	}
	if info.Size() > 0 {
		return classified(ErrStorage, StageInspect, ReasonIO)
	}
	return nil
}

func inspectionProbeError(err error) error {
	if stateError, ok := errors.AsType[*Error](err); ok {
		return stateError.WithStage(StageInspect)
	}
	return classified(ErrStorage, StageInspect, ReasonIO)
}

func cloneFloorPointer(floor *Floor) *Floor {
	if floor == nil {
		return nil
	}
	cloned := cloneFloor(*floor)
	return &cloned
}

func copyHash(data []byte) [32]byte { var out [32]byte; copy(out[:], data); return out }

const ordinaryPublicationLimit = 4079

const (
	StageReadAcceptedMaterial Stage  = "read_accepted_material"
	ReasonMaterialNotRetained Reason = "material_not_retained"
	ReasonMaterialMissing     Reason = "material_missing"
	ReasonMaterialCorrupt     Reason = "material_corrupt"
	ReasonMaterialUnsafe      Reason = "material_unsafe"
)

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

var errUnsafePayloadObject = errors.New("unsafe payload object")

type Inspection struct {
	Floor   Floor
	Present bool
}

var errCorruptPayloadObject = errors.New("corrupt payload object")
var errInvalidPayloadInput = errors.New("invalid payload input")

const (
	StageSettingsJournal Stage = "journal"

	ReasonSettingsJournalEntry       Reason = "settings_journal_entry"
	ReasonSettingsJournalObservation Reason = "settings_journal_observation"
	ReasonSettingsJournalTransition  Reason = "settings_journal_transition"
)

const settingsJournalMaxTextBytes = 64 << 10

const settingsJournalStatement = "CREATE TABLE settings_journal (entry INTEGER PRIMARY KEY, vault BLOB NOT NULL, target_id TEXT NOT NULL, schema_id TEXT NOT NULL, path TEXT NOT NULL, key TEXT NOT NULL, prior_state TEXT NOT NULL, prior_type TEXT NOT NULL, prior_text TEXT NOT NULL, written_state TEXT NOT NULL, written_type TEXT NOT NULL, written_text TEXT NOT NULL, stage TEXT NOT NULL, state TEXT NOT NULL, seen_floor_revision INTEGER NOT NULL, created INTEGER NOT NULL, updated INTEGER NOT NULL)"

const settingsJournalLiveStatement = "CREATE INDEX settings_journal_live ON settings_journal(state)"

const (
	JournalSettingAbsent  = "absent"
	JournalSettingPresent = "present"
)

const (
	settingsJournalStagePending       JournalStage = "settings-pending"
	settingsJournalStageApplied       JournalStage = "settings-complete"
	settingsJournalStageFailed        JournalStage = "settings-failed"
	settingsJournalStageIndeterminate JournalStage = "settings-indeterminate"
)

type SettingsJournalAnchor struct {
	TargetID string
	SchemaID string
	Path     string
	Key      string
}

type SettingsValue struct {
	Present bool
	Type    string
	Text    string
}

type SettingsJournalIntent struct {
	Vault             [32]byte
	Anchor            SettingsJournalAnchor
	Prior             SettingsValue
	Written           SettingsValue
	SeenFloorRevision uint64
}

type SettingsJournalEntry struct {
	Entry             int64
	Vault             [32]byte
	Anchor            SettingsJournalAnchor
	Prior             SettingsValue
	Written           SettingsValue
	Stage             JournalStage
	State             JournalState
	SeenFloorRevision uint64
}

type SettingsJournalResolution struct {
	Entry   int64
	Outcome JournalOutcome
}

func (journal *Journal) BeginSettingsJournal(
	ctx context.Context,
	intent SettingsJournalIntent,
) (SettingsJournalEntry, error) {
	if err := validateSettingsJournalIntent(intent); err != nil {
		return SettingsJournalEntry{}, err
	}
	var entry SettingsJournalEntry
	err := journal.withTx(ctx, StageSettingsJournal, func(tx *sql.Tx) error {
		rows, err := queryInt64(
			ctx, tx,
			"SELECT count(*) FROM settings_journal WHERE state IN (?,?)",
			string(JournalStatePending), string(JournalStateIndeterminate),
		)
		if err != nil {
			return queryReadError(ctx, StageSettingsJournal, err)
		}
		if rows >= journalMaxEntries {
			return classified(ErrLimit, StageSettingsJournal, ReasonCapacity)
		}
		now := time.Now().Unix()
		result, err := tx.ExecContext(
			ctx,
			"INSERT INTO settings_journal(vault,target_id,schema_id,path,key,prior_state,prior_type,prior_text,written_state,written_type,written_text,stage,state,seen_floor_revision,created,updated) VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)",
			intent.Vault[:],
			intent.Anchor.TargetID,
			intent.Anchor.SchemaID,
			intent.Anchor.Path,
			intent.Anchor.Key,
			settingsStateOf(intent.Prior),
			intent.Prior.Type,
			intent.Prior.Text,
			settingsStateOf(intent.Written),
			intent.Written.Type,
			intent.Written.Text,
			string(settingsJournalStagePending),
			string(JournalStatePending),
			int64(intent.SeenFloorRevision),
			now,
			now,
		)
		if err != nil {
			return storageFailure(ctx, StageSettingsJournal, err)
		}
		entryID, err := result.LastInsertId()
		if err != nil {
			return storageFailure(ctx, StageSettingsJournal, err)
		}
		entry.Entry = entryID
		entry.Vault = intent.Vault
		entry.Anchor = intent.Anchor
		entry.Prior = intent.Prior
		entry.Written = intent.Written
		entry.Stage = settingsJournalStagePending
		entry.State = JournalStatePending
		entry.SeenFloorRevision = intent.SeenFloorRevision
		return nil
	})
	if err != nil {
		return SettingsJournalEntry{}, err
	}
	return entry, nil
}

func (journal *Journal) CompleteSettingsJournal(
	ctx context.Context,
	entry SettingsJournalEntry,
	observed SettingsValue,
) error {
	if !sameSettingsValue(observed, entry.Written) {
		return classified(ErrInvalid, StageSettingsJournal, ReasonSettingsJournalObservation)
	}
	return journal.transitionSettingsEntry(
		ctx, entry.Entry, JournalStatePending, JournalStateApplied,
		settingsJournalStageApplied,
	)
}

func (journal *Journal) FailSettingsJournal(ctx context.Context, entry SettingsJournalEntry) error {
	return journal.transitionSettingsEntry(
		ctx, entry.Entry, JournalStatePending, JournalStateFailed,
		settingsJournalStageFailed,
	)
}

func (journal *Journal) MarkSettingsIndeterminate(ctx context.Context, entry SettingsJournalEntry) error {
	return journal.transitionSettingsEntry(
		ctx, entry.Entry, JournalStatePending, JournalStateIndeterminate,
		settingsJournalStageIndeterminate,
	)
}

func (journal *Journal) transitionSettingsEntry(
	ctx context.Context,
	entry int64,
	from JournalState,
	to JournalState,
	stage JournalStage,
) error {
	return journal.withTx(ctx, StageSettingsJournal, func(tx *sql.Tx) error {
		current, err := readSettingsJournalEntry(ctx, tx, entry)
		if err != nil {
			return err
		}
		if current.State != from {
			return classified(ErrInvalid, StageSettingsJournal, ReasonSettingsJournalTransition)
		}
		result, err := tx.ExecContext(
			ctx,
			"UPDATE settings_journal SET state=?, stage=?, updated=? WHERE entry=?",
			string(to), string(stage), time.Now().Unix(), entry,
		)
		if err != nil {
			return storageFailure(ctx, StageSettingsJournal, err)
		}
		affected, err := result.RowsAffected()
		if err != nil {
			return storageFailure(ctx, StageSettingsJournal, err)
		}
		if affected != 1 {
			return classified(ErrInvalid, StageSettingsJournal, ReasonSettingsJournalTransition)
		}
		return nil
	})
}

func readSettingsJournalEntry(
	ctx context.Context,
	tx *sql.Tx,
	entry int64,
) (SettingsJournalEntry, error) {
	rows, err := tx.QueryContext(
		ctx,
		"SELECT entry,vault,target_id,schema_id,path,key,prior_state,prior_type,prior_text,written_state,written_type,written_text,stage,state,seen_floor_revision FROM settings_journal WHERE entry=?",
		entry,
	)
	if err != nil {
		return SettingsJournalEntry{}, storageFailure(ctx, StageSettingsJournal, err)
	}
	defer func() { _ = rows.Close() }()
	if !rows.Next() {
		return SettingsJournalEntry{}, classified(ErrInvalid, StageSettingsJournal, ReasonSettingsJournalEntry)
	}
	value, err := scanSettingsJournalEntry(rows)
	if err != nil {
		return SettingsJournalEntry{}, err
	}
	if err := rows.Err(); err != nil {
		return SettingsJournalEntry{}, storageFailure(ctx, StageSettingsJournal, err)
	}
	return value, nil
}

type settingsJournalScanner interface {
	Scan(...any) error
}

func scanSettingsJournalEntry(scanner settingsJournalScanner) (SettingsJournalEntry, error) {
	var (
		entry      int64
		vault      []byte
		targetID   string
		schemaID   string
		path       string
		key        string
		priorState string
		priorType  string
		priorText  string
		writeState string
		writeType  string
		writeText  string
		stage      string
		state      string
		seen       int64
	)
	if err := scanner.Scan(
		&entry, &vault, &targetID, &schemaID, &path, &key,
		&priorState, &priorType, &priorText, &writeState, &writeType, &writeText,
		&stage, &state, &seen,
	); err != nil {
		return SettingsJournalEntry{}, err
	}
	if len(vault) != 32 || seen < 0 {
		return SettingsJournalEntry{}, classified(ErrSchema, StageSettingsJournal, ReasonCorrupt)
	}
	value := SettingsJournalEntry{
		Entry: entry,
		Anchor: SettingsJournalAnchor{
			TargetID: targetID, SchemaID: schemaID, Path: path, Key: key,
		},
		Prior: SettingsValue{
			Present: priorState == JournalSettingPresent, Type: priorType, Text: priorText,
		},
		Written: SettingsValue{
			Present: writeState == JournalSettingPresent, Type: writeType, Text: writeText,
		},
		Stage:             JournalStage(stage),
		State:             JournalState(state),
		SeenFloorRevision: uint64(seen),
	}
	copy(value.Vault[:], vault)
	return value, nil
}

func (journal *Journal) LiveSettingsEntries(ctx context.Context) ([]SettingsJournalEntry, error) {
	if err := journal.checkContext(ctx, StageSettingsJournal); err != nil {
		return nil, err
	}
	rows, err := journal.db.QueryContext(
		ctx,
		"SELECT entry,vault,target_id,schema_id,path,key,prior_state,prior_type,prior_text,written_state,written_type,written_text,stage,state,seen_floor_revision FROM settings_journal WHERE state IN (?,?) ORDER BY entry",
		string(JournalStatePending),
		string(JournalStateIndeterminate),
	)
	if err != nil {
		return nil, storageFailure(ctx, StageSettingsJournal, err)
	}
	defer func() { _ = rows.Close() }()
	entries := make([]SettingsJournalEntry, 0)
	for rows.Next() {
		value, err := scanSettingsJournalEntry(rows)
		if err != nil {
			return nil, storageFailure(ctx, StageSettingsJournal, err)
		}
		entries = append(entries, value)
	}
	if err := rows.Err(); err != nil {
		return nil, storageFailure(ctx, StageSettingsJournal, err)
	}
	return entries, nil
}

func (journal *Journal) ResolveInterruptedSettings(
	ctx context.Context,
	observe func(SettingsJournalAnchor) (SettingsValue, error),
) ([]SettingsJournalResolution, error) {
	if observe == nil {
		return nil, classified(ErrInvalid, StageSettingsJournal, ReasonBinding)
	}
	entries, err := journal.LiveSettingsEntries(ctx)
	if err != nil {
		return nil, err
	}
	resolutions := make([]SettingsJournalResolution, 0, len(entries))
	for _, entry := range entries {
		if err := ctx.Err(); err != nil {
			return nil, canceled(StageSettingsJournal, err)
		}
		resolution := SettingsJournalResolution{Entry: entry.Entry, Outcome: JournalOutcomeUnobserved}
		observed, observeErr := observe(entry.Anchor)
		if observeErr == nil {
			switch {
			case sameSettingsValue(observed, entry.Written):
				resolution.Outcome = JournalOutcomeApplied
			case sameSettingsValue(observed, entry.Prior):
				resolution.Outcome = JournalOutcomeFailed
			default:
				resolution.Outcome = JournalOutcomeIndeterminate
			}
			if err := journal.settleSettingsEntry(ctx, entry, resolution.Outcome); err != nil {
				return nil, err
			}
		}
		resolutions = append(resolutions, resolution)
	}
	return resolutions, nil
}

func (journal *Journal) settleSettingsEntry(
	ctx context.Context,
	entry SettingsJournalEntry,
	outcome JournalOutcome,
) error {
	state := JournalStatePending
	stage := settingsJournalStagePending
	switch outcome {
	case JournalOutcomeApplied:
		state, stage = JournalStateApplied, settingsJournalStageApplied
	case JournalOutcomeFailed:
		state, stage = JournalStateFailed, settingsJournalStageFailed
	case JournalOutcomeIndeterminate:
		state, stage = JournalStateIndeterminate, settingsJournalStageIndeterminate
	default:
		return nil
	}
	if entry.State == state {
		return nil
	}
	return journal.withTx(ctx, StageSettingsJournal, func(tx *sql.Tx) error {
		result, err := tx.ExecContext(
			ctx,
			"UPDATE settings_journal SET state=?, stage=?, updated=? WHERE entry=? AND state<>?",
			string(state), string(stage), time.Now().Unix(), entry.Entry, string(state),
		)
		if err != nil {
			return storageFailure(ctx, StageSettingsJournal, err)
		}
		if _, err := result.RowsAffected(); err != nil {
			return storageFailure(ctx, StageSettingsJournal, err)
		}
		return nil
	})
}

func (journal *Journal) CheckSettingsAdmission(ctx context.Context, floorRevision uint64) error {
	if err := journal.checkContext(ctx, StageSettingsJournal); err != nil {
		return err
	}
	rows, err := journal.db.QueryContext(
		ctx,
		"SELECT entry,state,seen_floor_revision FROM settings_journal WHERE state IN (?,?,?) ORDER BY entry",
		string(JournalStatePending), string(JournalStateApplied), string(JournalStateIndeterminate),
	)
	if err != nil {
		return storageFailure(ctx, StageSettingsJournal, err)
	}
	defer func() { _ = rows.Close() }()
	for rows.Next() {
		var entryValue, stateValue, seenValue any
		if err := rows.Scan(&entryValue, &stateValue, &seenValue); err != nil {
			return storageFailure(ctx, StageSettingsJournal, err)
		}
		id, idOK := rawInt64(entryValue)
		seen, seenOK := rawInt64(seenValue)
		stateText, stateOK := rawText(stateValue)
		if !idOK || !seenOK || !stateOK || seen < 0 {
			return classified(ErrSchema, StageSettingsJournal, ReasonCorrupt)
		}
		state := JournalState(stateText)
		if state != JournalStateApplied || uint64(seen) > floorRevision {
			return &JournalBlockedError{
				Entry: id, State: state, Stage: settingsJournalStagePending,
				SeenFloorRevision: uint64(seen), FloorRevision: floorRevision,
			}
		}
	}
	if err := rows.Err(); err != nil {
		return storageFailure(ctx, StageSettingsJournal, err)
	}
	return nil
}

func (journal *Journal) SettingsEntryCount(ctx context.Context) (int64, error) {
	if err := journal.checkContext(ctx, StageSettingsJournal); err != nil {
		return 0, err
	}
	return queryInt64(ctx, journal.db, "SELECT count(*) FROM settings_journal")
}

func validateSettingsJournalIntent(intent SettingsJournalIntent) error {
	if intent.Vault == ([32]byte{}) {
		return classified(ErrInvalid, StageSettingsJournal, ReasonBinding)
	}
	if !validSettingsAnchor(intent.Anchor) {
		return classified(ErrInvalid, StageSettingsJournal, ReasonBinding)
	}
	for _, value := range []SettingsValue{intent.Prior, intent.Written} {
		if strings.ContainsAny(value.Type+value.Text, "\x00") {
			return classified(ErrInvalid, StageSettingsJournal, ReasonJournalEntry)
		}
		if len(value.Type) > journalMaxTextBytes || len(value.Text) > settingsJournalMaxTextBytes {
			return classified(ErrLimit, StageSettingsJournal, ReasonCapacity)
		}
		if value.Present && value.Type == "" {
			return classified(ErrInvalid, StageSettingsJournal, ReasonJournalEntry)
		}
		if !value.Present && (value.Type != "" || value.Text != "") {
			return classified(ErrInvalid, StageSettingsJournal, ReasonJournalEntry)
		}
	}
	return nil
}

func validSettingsAnchor(anchor SettingsJournalAnchor) bool {
	for _, value := range []string{anchor.TargetID, anchor.SchemaID, anchor.Path, anchor.Key} {
		if value == "" || strings.ContainsAny(value, "\x00") {
			return false
		}
	}
	return len(anchor.TargetID) <= journalMaxPathBytes && len(anchor.SchemaID) <= journalMaxPathBytes &&
		len(anchor.Path) <= journalMaxPathBytes && len(anchor.Key) <= journalMaxTextBytes
}

func settingsStateOf(value SettingsValue) string {
	if value.Present {
		return JournalSettingPresent
	}
	return JournalSettingAbsent
}

func sameSettingsValue(left, right SettingsValue) bool {
	if left.Present != right.Present {
		return false
	}
	if !left.Present {
		return true
	}
	return left.Type == right.Type && left.Text == right.Text
}

var attemptSchemaStatements = []string{
	"CREATE TABLE publication_attempts (attempt_id BLOB PRIMARY KEY NOT NULL, core BLOB NOT NULL, lifecycle TEXT NOT NULL, outcome TEXT NOT NULL, blocked TEXT NOT NULL, state_digest BLOB NOT NULL, mutation_revision INTEGER NOT NULL, created_order INTEGER NOT NULL, logical_bytes INTEGER NOT NULL, terminal_evidence BLOB, retirement_evidence BLOB)",
	"CREATE TABLE active_publication_attempt (singleton INTEGER PRIMARY KEY NOT NULL CHECK(singleton = 1), attempt_id BLOB NOT NULL REFERENCES publication_attempts(attempt_id))",
	"CREATE TABLE pending_genesis (singleton INTEGER PRIMARY KEY NOT NULL CHECK(singleton = 1), attempt_id BLOB NOT NULL UNIQUE REFERENCES publication_attempts(attempt_id), vault BLOB NOT NULL)",
	"CREATE TABLE attempt_events (attempt_id BLOB NOT NULL REFERENCES publication_attempts(attempt_id), ordinal INTEGER NOT NULL, kind TEXT NOT NULL, body BLOB NOT NULL, digest BLOB NOT NULL, PRIMARY KEY(attempt_id, ordinal))",
	"CREATE TABLE attempt_evidence (attempt_id BLOB NOT NULL REFERENCES publication_attempts(attempt_id), role TEXT NOT NULL, body BLOB NOT NULL, digest BLOB NOT NULL, PRIMARY KEY(attempt_id, role))",
	"CREATE TABLE payload_objects (blob_cid BLOB PRIMARY KEY NOT NULL, size INTEGER NOT NULL, basename TEXT NOT NULL UNIQUE, logical_bytes INTEGER NOT NULL)",
	"CREATE TABLE attempt_payload_refs (attempt_id BLOB NOT NULL REFERENCES publication_attempts(attempt_id), ordinal INTEGER NOT NULL, blob_cid BLOB NOT NULL REFERENCES payload_objects(blob_cid), PRIMARY KEY(attempt_id, ordinal))",
	"CREATE TABLE retained_publications (record_cid BLOB PRIMARY KEY NOT NULL, attempt_id BLOB NOT NULL UNIQUE REFERENCES publication_attempts(attempt_id), sequence INTEGER NOT NULL, segments BLOB NOT NULL, accepted_revision INTEGER NOT NULL)",
	"CREATE TABLE attempt_reservations (attempt_id BLOB PRIMARY KEY NOT NULL REFERENCES publication_attempts(attempt_id), metadata_bytes INTEGER NOT NULL, accepted_bytes INTEGER NOT NULL, accepted_records INTEGER NOT NULL, accepted_events INTEGER NOT NULL, retained_points INTEGER NOT NULL)",
	"CREATE INDEX publication_attempts_order ON publication_attempts(created_order, attempt_id)",
	"CREATE INDEX payload_objects_basename ON payload_objects(basename)",
}

const schema4RetainedPublicationsStatement = "CREATE TABLE retained_publications (record_cid BLOB PRIMARY KEY NOT NULL, attempt_id BLOB NOT NULL UNIQUE REFERENCES publication_attempts(attempt_id), sequence INTEGER NOT NULL, segments BLOB NOT NULL, accepted_revision INTEGER NOT NULL)"

const retainedPublicationsTable = "retained_publications"

var schema4AttemptSchemaStatements = replaceRetainedPublicationsStatement(attemptSchemaStatements)

func replaceRetainedPublicationsStatement(statements []string) []string {
	replaced := make([]string, len(statements))
	for index, statement := range statements {
		replaced[index] = statement
		if statementTableName(statement) == retainedPublicationsTable {
			replaced[index] = schema4RetainedPublicationsStatement
		}
	}
	return replaced
}

var attemptSchemaObjects = map[string]string{
	"publication_attempts":       "table",
	"active_publication_attempt": "table",
	"pending_genesis":            "table",
	"attempt_events":             "table",
	"attempt_evidence":           "table",
	"payload_objects":            "table",
	"attempt_payload_refs":       "table",
	"retained_publications":      "table",
	"attempt_reservations":       "table",
	"publication_attempts_order": "index",
	"payload_objects_basename":   "index",
}

type schemaInventory struct {
	Statements   []string
	Objects      map[string]string
	MetadataKeys []string
}

var schema2AttemptStatements = []string{
	"CREATE TABLE publication_attempts (attempt_id BLOB PRIMARY KEY NOT NULL, core BLOB NOT NULL, lifecycle TEXT NOT NULL, outcome TEXT NOT NULL, blocked TEXT NOT NULL, state_digest BLOB NOT NULL, mutation_revision INTEGER NOT NULL, created_order INTEGER NOT NULL, logical_bytes INTEGER NOT NULL, terminal_evidence BLOB, retirement_evidence BLOB)",
	"CREATE TABLE active_publication_attempt (singleton INTEGER PRIMARY KEY NOT NULL CHECK(singleton = 1), attempt_id BLOB NOT NULL REFERENCES publication_attempts(attempt_id))",
	"CREATE TABLE pending_genesis (singleton INTEGER PRIMARY KEY NOT NULL CHECK(singleton = 1), attempt_id BLOB NOT NULL UNIQUE REFERENCES publication_attempts(attempt_id), vault BLOB NOT NULL)",
	"CREATE TABLE attempt_events (attempt_id BLOB NOT NULL REFERENCES publication_attempts(attempt_id), ordinal INTEGER NOT NULL, kind TEXT NOT NULL, body BLOB NOT NULL, digest BLOB NOT NULL, PRIMARY KEY(attempt_id, ordinal))",
	"CREATE TABLE attempt_evidence (attempt_id BLOB NOT NULL REFERENCES publication_attempts(attempt_id), role TEXT NOT NULL, body BLOB NOT NULL, digest BLOB NOT NULL, PRIMARY KEY(attempt_id, role))",
	"CREATE TABLE payload_objects (blob_cid BLOB PRIMARY KEY NOT NULL, size INTEGER NOT NULL, basename TEXT NOT NULL UNIQUE, logical_bytes INTEGER NOT NULL)",
	"CREATE TABLE attempt_payload_refs (attempt_id BLOB PRIMARY KEY NOT NULL REFERENCES publication_attempts(attempt_id), blob_cid BLOB NOT NULL REFERENCES payload_objects(blob_cid))",
	"CREATE TABLE retained_publications (record_cid BLOB PRIMARY KEY NOT NULL, attempt_id BLOB NOT NULL UNIQUE REFERENCES publication_attempts(attempt_id), sequence INTEGER NOT NULL, blob_cid BLOB NOT NULL REFERENCES payload_objects(blob_cid), size INTEGER NOT NULL, accepted_revision INTEGER NOT NULL)",
	"CREATE TABLE attempt_reservations (attempt_id BLOB PRIMARY KEY NOT NULL REFERENCES publication_attempts(attempt_id), metadata_bytes INTEGER NOT NULL, accepted_bytes INTEGER NOT NULL, accepted_records INTEGER NOT NULL, accepted_events INTEGER NOT NULL, retained_points INTEGER NOT NULL)",
	"CREATE INDEX publication_attempts_order ON publication_attempts(created_order, attempt_id)",
	"CREATE INDEX payload_objects_basename ON payload_objects(basename)",
}

const schema3AcceptedMaterialStatement = "CREATE TABLE accepted_material_refs (accepted_revision INTEGER PRIMARY KEY NOT NULL REFERENCES accepted_events(revision), record_cid BLOB NOT NULL REFERENCES accepted_records(cid), blob_cid BLOB NOT NULL REFERENCES payload_objects(blob_cid))"

var legacyStoreMetadataKeys = []string{
	"attempt_limits",
	"attempt_mutation_revision",
	"binding",
	"database_id",
	"generation",
	"limits",
	"revision",
}

func schema2Inventory() schemaInventory {
	statements := make([]string, 0, len(schemaV1Statements)+len(schema2AttemptStatements))
	statements = append(statements, schemaV1Statements...)
	statements = append(statements, schema2AttemptStatements...)
	objects := make(map[string]string, len(schemaV1Objects)+len(schema2AttemptStatements))
	maps.Copy(objects, schemaV1Objects)
	for _, statement := range schema2AttemptStatements {
		objects[statementTableName(statement)] = statementTableKind(statement)
	}
	return schemaInventory{
		Statements:   statements,
		Objects:      objects,
		MetadataKeys: legacyStoreMetadataKeys,
	}
}

func schema3Inventory() schemaInventory {
	base := schema2Inventory()
	statements := append(append([]string(nil), base.Statements...), schema3AcceptedMaterialStatement)
	objects := cloneSchemaObjects(base.Objects)
	objects[statementTableName(schema3AcceptedMaterialStatement)] = "table"
	return schemaInventory{Statements: statements, Objects: objects, MetadataKeys: base.MetadataKeys}
}

func statementTableKind(statement string) string {
	if strings.HasPrefix(statement, "CREATE INDEX") {
		return "index"
	}
	return "table"
}

func schemaInventoryForVersion(version int) (schemaInventory, error) {
	switch version {
	case 1:
		return schemaInventory{
			Statements:   append([]string(nil), schemaV1Statements...),
			Objects:      cloneSchemaObjects(schemaV1Objects),
			MetadataKeys: []string{"binding", "database_id", "generation", "limits", "revision"},
		}, nil
	case 2:
		return schema2Inventory(), nil
	case 3:
		return schema3Inventory(), nil
	case 4:
		statements := make([]string, 0, len(schemaV1Statements)+len(schema4AttemptSchemaStatements)+1)
		statements = append(statements, schemaV1Statements...)
		statements = append(statements, schema4AttemptSchemaStatements...)
		statements = append(statements, incomingMaterialSchemaStatement)
		objects := make(map[string]string, len(schemaV1Objects)+len(attemptSchemaObjects)+1)
		maps.Copy(objects, schemaV1Objects)
		maps.Copy(objects, attemptSchemaObjects)
		objects[statementTableName(incomingMaterialSchemaStatement)] = "table"
		return schemaInventory{
			Statements: statements,
			Objects:    objects,
			MetadataKeys: []string{
				"attempt_limits",
				"attempt_mutation_revision",
				"binding",
				"database_id",
				"generation",
				"limits",
				"revision",
			},
		}, nil
	default:
		return schemaInventory{}, errSchemaMismatch
	}
}

func cloneSchemaObjects(objects map[string]string) map[string]string {
	cloned := make(map[string]string, len(objects))
	maps.Copy(cloned, objects)
	return cloned
}

func checkSchemaVersion(ctx context.Context, conn queryer, version int) error {
	var appID, actual int
	if err := conn.QueryRowContext(ctx, "PRAGMA application_id").Scan(&appID); err != nil {
		return err
	}
	if err := conn.QueryRowContext(ctx, "PRAGMA user_version").Scan(&actual); err != nil {
		return err
	}
	if appID != applicationID || actual != version {
		return errSchemaMismatch
	}
	objects, definitions, err := readSchemaObjects(ctx, conn)
	if err != nil {
		return err
	}
	inventory, err := schemaInventoryForVersion(version)
	if err != nil {
		return err
	}
	if !sameObjects(objects, inventory.Objects) {
		return errSchemaMismatch
	}
	for _, statement := range inventory.Statements {
		if strings.TrimSpace(definitions[statementTableName(statement)]) != statement {
			return errSchemaMismatch
		}
	}
	keys, err := readMetadataKeys(ctx, conn)
	if err != nil {
		return err
	}
	if !equalStrings(keys, inventory.MetadataKeys) {
		return errSchemaMismatch
	}
	return nil
}

func readMetadataKeys(ctx context.Context, conn queryer) ([]string, error) {
	rows, err := conn.QueryContext(ctx, "SELECT key FROM store_meta ORDER BY key")
	if err != nil {
		return nil, err
	}
	keys := make([]string, 0, 7)
	for rows.Next() {
		var key string
		if err := rows.Scan(&key); err != nil {
			_ = rows.Close()
			return nil, err
		}
		keys = append(keys, key)
	}
	if err := rows.Err(); err != nil {
		_ = rows.Close()
		return nil, err
	}
	if err := rows.Close(); err != nil {
		return nil, err
	}
	return keys, nil
}

func equalStrings(left, right []string) bool {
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

func checkAttemptMetadata(ctx context.Context, conn interface {
	QueryRowContext(context.Context, string, ...any) *sql.Row
}, limits AttemptLimits) error {
	stored, err := readValueBounded(ctx, conn, "attempt_limits", 16384)
	if err != nil {
		return storedOrQueryError(ctx, StageOpen, err)
	}
	wanted, err := encodeAttemptLimits(limits)
	if err != nil {
		return classified(ErrInvalid, StageOpen, ReasonLimits)
	}
	if !bytes.Equal(stored, wanted) {
		return classified(ErrInvalid, StageOpen, ReasonLimits)
	}
	revision, err := readValueBounded(ctx, conn, "attempt_mutation_revision", 8)
	if err != nil || len(revision) != 8 {
		return classified(ErrSchema, StageOpen, ReasonCorrupt)
	}
	if binary.BigEndian.Uint64(revision) > math.MaxInt64 {
		return classified(ErrSchema, StageOpen, ReasonCorrupt)
	}
	return nil
}

var _ = errors.Is

const applicationID = 0x44545032

var schemaV1Statements = []string{
	"CREATE TABLE store_meta (key TEXT PRIMARY KEY NOT NULL, value BLOB NOT NULL)",
	"CREATE TABLE cache_records (cid BLOB PRIMARY KEY NOT NULL, record_key TEXT NOT NULL, sequence INTEGER NOT NULL, raw BLOB NOT NULL, logical_bytes INTEGER NOT NULL)",
	"CREATE TABLE cache_observations (observation_id BLOB PRIMARY KEY NOT NULL, metadata BLOB NOT NULL, logical_bytes INTEGER NOT NULL)",
	"CREATE TABLE accepted_records (cid BLOB PRIMARY KEY NOT NULL, record_key TEXT NOT NULL, sequence INTEGER NOT NULL, raw BLOB NOT NULL, logical_bytes INTEGER NOT NULL)",
	"CREATE TABLE accepted_events (revision INTEGER PRIMARY KEY NOT NULL, mode TEXT NOT NULL, reason TEXT NOT NULL, stop TEXT NOT NULL, old_floor BLOB, new_floor BLOB NOT NULL, body BLOB NOT NULL, digest BLOB NOT NULL, logical_bytes INTEGER NOT NULL)",
	"CREATE TABLE active_floor (singleton INTEGER PRIMARY KEY NOT NULL CHECK(singleton = 1), floor BLOB NOT NULL)",
}

var schemaV1Objects = map[string]string{
	"store_meta":         "table",
	"cache_records":      "table",
	"cache_observations": "table",
	"accepted_records":   "table",
	"accepted_events":    "table",
	"active_floor":       "table",
}

const incomingMaterialSchemaStatement = "CREATE TABLE accepted_material_refs (accepted_revision INTEGER PRIMARY KEY NOT NULL REFERENCES accepted_events(revision), record_cid BLOB NOT NULL REFERENCES accepted_records(cid), segments BLOB NOT NULL)"

func readValueBounded(ctx context.Context, q interface {
	QueryRowContext(context.Context, string, ...any) *sql.Row
}, key string, limit int64) ([]byte, error) {
	var sizeValue any
	if err := q.QueryRowContext(ctx, "SELECT length(value) FROM store_meta WHERE key=?", key).
		Scan(&sizeValue); err != nil {
		if errors.Is(err, sql.ErrNoRows) {
			return nil, errStoredValue
		}
		return nil, err
	}
	size, ok := sizeValue.(int64)
	if !ok || size < 0 || size > limit {
		return nil, errStoredValue
	}
	var valueValue any
	if err := q.QueryRowContext(ctx, "SELECT value FROM store_meta WHERE key=?", key).Scan(&valueValue); err != nil {
		if errors.Is(err, sql.ErrNoRows) {
			return nil, errStoredValue
		}
		return nil, err
	}
	value, ok := valueValue.([]byte)
	if !ok || int64(len(value)) != size {
		return nil, errStoredValue
	}
	return bytes.Clone(value), nil
}

func storedOrQueryError(ctx context.Context, stage Stage, err error) error {
	if errors.Is(err, errStoredValue) {
		return classified(ErrSchema, stage, ReasonCorrupt)
	}
	return storageFailure(ctx, stage, err)
}

type AttemptKind string
type AttemptLifecycle string
type AttemptOutcome string
type AttemptAvailability string
type DispatchKind string

type AttemptLimits struct {
	ActiveAttempts       uint32
	HistoricalAttempts   uint32
	RetainedPublications uint32
	ManagedObjects       uint32
	CustodyBytes         uint64
	MetadataBytes        uint64
	EvidenceBytes        uint64
	EvidenceSlotBytes    uint64
	LifecycleEvents      uint32
	EventBytes           uint64
	CoreBytes            uint64
	HistoryPageEntries   uint32
	HistoryPageBytes     uint64
}

func DefaultAttemptLimits() AttemptLimits {
	return AttemptLimits{
		ActiveAttempts: 1, HistoricalAttempts: 1024, RetainedPublications: 64,
		ManagedObjects: 64, CustodyBytes: 4 * publication.MaxBlobBytes,
		MetadataBytes: 128 << 20, EvidenceBytes: 128 << 20,
		EvidenceSlotBytes: 16 << 20, LifecycleEvents: 16,
		EventBytes: 64 << 10, CoreBytes: 256 << 10,
		HistoryPageEntries: 100, HistoryPageBytes: 16 << 20,
	}
}

type LocalReviewContext struct {
	SelectionDigest   [32]byte
	SelectionRevision uint64
	ApprovalDigest    [32]byte
	ApprovalRevision  uint64
}

type ViewScope string

const (
	ViewScopePublicRepository ViewScope           = "public-repository"
	ViewScopeDedicatedSpace   ViewScope           = "dedicated-space"
	ViewScopeWholeRepository  ViewScope           = "whole-repository"
	AttemptGenesis            AttemptKind         = "genesis"
	AttemptSuccessor          AttemptKind         = "successor"
	AttemptPrepared           AttemptLifecycle    = "prepared"
	AttemptUploadStarted      AttemptLifecycle    = "upload-started"
	AttemptMayHaveSubmitted   AttemptLifecycle    = "may-have-submitted"
	AttemptRetiredSuccess     AttemptLifecycle    = "retired-success"
	AttemptRetiredAbandoned   AttemptLifecycle    = "retired-abandoned"
	OutcomeNotSubmitted       AttemptOutcome      = "not-submitted"
	OutcomeUnresolved         AttemptOutcome      = "unresolved"
	OutcomeAbsentUnresolved   AttemptOutcome      = "observed-absent-unresolved"
	OutcomeCurrent            AttemptOutcome      = "observed-current"
	OutcomeSuperseded         AttemptOutcome      = "committed-superseded"
	OutcomeLostFence          AttemptOutcome      = "lost-fence"
	OutcomeRejected           AttemptOutcome      = "provider-rejected"
	AvailabilityUnchecked     AttemptAvailability = "unchecked"
	AvailabilityAvailable     AttemptAvailability = "available-and-decoded"
	AvailabilityMissing       AttemptAvailability = "missing"
	AvailabilityCorrupt       AttemptAvailability = "corrupt"
	AvailabilityUnsafe        AttemptAvailability = "unsafe-object"
	AvailabilityUnavailable   AttemptAvailability = "io-unavailable"
	DispatchUpload            DispatchKind        = "upload"
	DispatchSubmission        DispatchKind        = "submission"
)

type SuppliedRepositoryView struct {
	Origin          Binding
	Scope           ViewScope
	SuppliedContext SuppliedContext
	Head            []byte
	Snapshots       []SnapshotBlock
}

type CandidateInput struct {
	SnapshotKey    string
	SnapshotRecord []byte
	HeadRecord     []byte
	Entries        []publication.PayloadEntry
	Segments       []CandidateSegment
	Payloads       [][]byte
}

type AttemptProposal struct {
	AttemptID          [16]byte
	Kind               AttemptKind
	StateToken         [32]byte
	CandidateDigest    [32]byte
	Confirmation       [32]byte
	CapturedFloor      *Floor
	CapturedGeneration uint64
	CandidateRecordCID []byte
	CandidateSegments  []SegmentSummary
}

type Attempt struct {
	ID                 [16]byte
	Kind               AttemptKind
	Lifecycle          AttemptLifecycle
	Outcome            AttemptOutcome
	Blocked            string
	Sequence           uint64
	SnapshotKey        string
	SnapshotRecordCID  []byte
	HeadRecordCID      []byte
	Segments           []SegmentSummary
	CapturedFloor      *Floor
	CapturedRevision   uint64
	CapturedGeneration uint64
	MutationRevision   uint64
	StateDigest        [32]byte
	Availability       AttemptAvailability
}

type AttemptEvidence struct {
	AttemptID [16]byte
	Role      string
	Evidence  []byte
}

type AttemptPage struct {
	Attempts []Attempt
	Evidence []AttemptEvidence
	NextID   [16]byte
	HasMore  bool
}

type CandidateMaterial struct {
	AttemptID      [16]byte
	SnapshotKey    string
	SnapshotRecord []byte
	HeadRecord     []byte
	Segments       []SegmentSummary
	Payloads       [][]byte
	Entries        []publication.PayloadEntry
}

type DispatchProposal struct {
	AttemptID    [16]byte
	Kind         DispatchKind
	StateToken   [32]byte
	Confirmation [32]byte
}

type UploadEntry struct {
	Path    string
	Blob    publication.BlobReference
	Payload []byte
}

type UploadMaterial struct {
	AttemptID [16]byte
	Segments  []SegmentSummary
	Payloads  [][]byte
	Entries   []UploadEntry
}

type SubmissionMaterial struct {
	AttemptID             [16]byte
	SnapshotCollection    string
	SnapshotKey           string
	SnapshotRecord        []byte
	ExpectedSnapshotCID   []byte
	SnapshotCreateOnly    bool
	HeadCollection        string
	HeadKey               string
	HeadRecord            []byte
	HeadCreate            bool
	ExpectedPredecessor   *RecordReference
	ExpectedContext       SuppliedContext
	RequiresAtomicBatch   bool
	RequiresCreateExclude bool
	RequiresPolicyCheck   bool
	PayloadForm           PayloadForm
	Entries               []PayloadEntryReference
}

type AttemptResolution struct {
	Attempt    Attempt
	Outcome    AttemptOutcome
	ViewDigest [32]byte
	Evidence   []byte
}

type Finalization struct {
	Attempt Attempt
	Floor   Floor
}

type AbandonProposal struct {
	AttemptID    [16]byte
	StateToken   [32]byte
	Confirmation [32]byte
	Warning      string
}

const AbandonWarning = "local retirement does not retract provider bytes or securely erase local plaintext"

const (
	incomingMaterialOpenDestinationFault = 1
	incomingMaterialOpenSidecarsFault    = 2
	incomingMaterialOpenRootSyncFault    = 3
	incomingMaterialOpenPreflightFault   = 4
)
