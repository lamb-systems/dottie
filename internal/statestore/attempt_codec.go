package statestore

import (
	"bytes"
	"context"
	"crypto/sha256"
	"database/sql"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/url"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"syscall"

	"github.com/ipfs/go-cid"
	"github.com/multiformats/go-multihash"
	"golang.org/x/sys/unix"

	"github.com/lamb-systems/dottie/internal/platform"
	"github.com/lamb-systems/dottie/internal/publication"
)

type localReviewWire struct {
	SelectionDigest   []byte `json:"selectionDigest"`
	SelectionRevision uint64 `json:"selectionRevision"`
	ApprovalDigest    []byte `json:"approvalDigest"`
	ApprovalRevision  uint64 `json:"approvalRevision"`
}

type attemptCoreWire struct {
	Version                 uint32               `json:"version"`
	AttemptID               []byte               `json:"attemptId"`
	DatabaseID              []byte               `json:"databaseId"`
	Binding                 bindingWire          `json:"binding"`
	Kind                    string               `json:"kind"`
	CapturedFloor           *floorWire           `json:"capturedFloor"`
	CapturedRevision        uint64               `json:"capturedRevision"`
	CapturedGeneration      uint64               `json:"capturedGeneration"`
	PredecessorKey          string               `json:"predecessorKey"`
	PredecessorRecord       []byte               `json:"predecessorRecord"`
	PredecessorCID          []byte               `json:"predecessorCid"`
	SnapshotKey             string               `json:"snapshotKey"`
	SnapshotRecord          []byte               `json:"snapshotRecord"`
	SnapshotCID             []byte               `json:"snapshotCid"`
	HeadRecord              []byte               `json:"headRecord"`
	HeadCID                 []byte               `json:"headCid"`
	Segments                []segmentSummaryWire `json:"segments"`
	InitialContext          contextWire          `json:"initialContext"`
	InitialViewDigest       []byte               `json:"initialViewDigest"`
	Review                  localReviewWire      `json:"review"`
	CandidateConfirmation   []byte               `json:"candidateConfirmation"`
	ReservedCompletionBytes uint64               `json:"reservedCompletionBytes"`
}

type attemptStateWire struct {
	Version            uint32 `json:"version"`
	AttemptID          []byte `json:"attemptId"`
	CoreDigest         []byte `json:"coreDigest"`
	Lifecycle          string `json:"lifecycle"`
	Outcome            string `json:"outcome"`
	Blocked            string `json:"blocked"`
	MutationRevision   uint64 `json:"mutationRevision"`
	TerminalEvidence   []byte `json:"terminalEvidence"`
	RetirementEvidence []byte `json:"retirementEvidence"`
}

type attemptEventWire struct {
	Version        uint32 `json:"version"`
	Ordinal        uint32 `json:"ordinal"`
	Kind           string `json:"kind"`
	PreviousDigest []byte `json:"previousDigest"`
	Evidence       []byte `json:"evidence"`
	StateDigest    []byte `json:"stateDigest"`
}

type attemptEvidenceWire struct {
	Version           uint32          `json:"version"`
	Role              string          `json:"role"`
	Scope             string          `json:"scope"`
	ViewDigest        []byte          `json:"viewDigest"`
	Origin            bindingWire     `json:"origin"`
	Context           contextWire     `json:"context"`
	Head              []byte          `json:"head"`
	AttemptedKey      string          `json:"attemptedKey"`
	AttemptedRecord   []byte          `json:"attemptedRecord"`
	PredecessorRecord []byte          `json:"predecessorRecord"`
	Suffix            []SnapshotBlock `json:"suffix"`
	Outcome           string          `json:"outcome"`
}

type firstConflictWire struct {
	Version          uint32              `json:"version"`
	AttemptID        []byte              `json:"attemptId"`
	CoreDigest       []byte              `json:"coreDigest"`
	EventOrdinal     uint32              `json:"eventOrdinal"`
	MutationRevision uint64              `json:"mutationRevision"`
	EventStateDigest []byte              `json:"eventStateDigest"`
	Blocked          string              `json:"blocked"`
	Proof            attemptEvidenceWire `json:"proof"`
}

type attemptTokenWire struct {
	Version             uint32            `json:"version"`
	DatabaseID          []byte            `json:"databaseId"`
	FloorRevision       uint64            `json:"floorRevision"`
	Generation          uint64            `json:"generation"`
	Floor               *floorWire        `json:"floor"`
	MutationRevision    uint64            `json:"mutationRevision"`
	ActiveAttemptID     []byte            `json:"activeAttemptId"`
	ActiveAttemptDigest []byte            `json:"activeAttemptDigest"`
	PositionLimits      limitsWire        `json:"positionLimits"`
	AttemptLimits       attemptLimitsWire `json:"attemptLimits"`
}

type candidateConfirmationWire struct {
	Version         uint32          `json:"version"`
	DatabaseID      []byte          `json:"databaseId"`
	StateToken      []byte          `json:"stateToken"`
	AttemptID       []byte          `json:"attemptId"`
	CandidateDigest []byte          `json:"candidateDigest"`
	ViewDigest      []byte          `json:"viewDigest"`
	Review          localReviewWire `json:"review"`
}

type dispatchConfirmationWire struct {
	Version    uint32          `json:"version"`
	DatabaseID []byte          `json:"databaseId"`
	StateToken []byte          `json:"stateToken"`
	AttemptID  []byte          `json:"attemptId"`
	Kind       string          `json:"kind"`
	ViewDigest []byte          `json:"viewDigest"`
	Review     localReviewWire `json:"review"`
}

type compactViewDigestWire struct {
	Version   uint32          `json:"version"`
	Origin    bindingWire     `json:"origin"`
	Scope     string          `json:"scope"`
	Context   contextWire     `json:"context"`
	Head      []byte          `json:"head"`
	Snapshots []SnapshotBlock `json:"snapshots"`
}

func reviewToWire(review LocalReviewContext) localReviewWire {
	return localReviewWire{
		SelectionDigest:   bytes.Clone(review.SelectionDigest[:]),
		SelectionRevision: review.SelectionRevision,
		ApprovalDigest:    bytes.Clone(review.ApprovalDigest[:]),
		ApprovalRevision:  review.ApprovalRevision,
	}
}

func makeAttemptCoreDigest(core []byte) [32]byte {
	return domainHash("systems.lamb.dottie.publication-attempt-core.v1", core)
}

func makeAttemptStateDigest(
	core []byte,
	lifecycle AttemptLifecycle,
	outcome AttemptOutcome,
	blocked string,
	mutationRevision uint64,
	terminal, retirement []byte,
) ([32]byte, error) {
	coreDigest := makeAttemptCoreDigest(core)
	wire := attemptStateWire{
		Version:            1,
		CoreDigest:         bytes.Clone(coreDigest[:]),
		Lifecycle:          string(lifecycle),
		Outcome:            string(outcome),
		Blocked:            blocked,
		MutationRevision:   mutationRevision,
		TerminalEvidence:   bytes.Clone(terminal),
		RetirementEvidence: bytes.Clone(retirement),
	}
	body, err := canonicalJSON(wire)
	if err != nil {
		return [32]byte{}, err
	}
	return domainHash("systems.lamb.dottie.publication-attempt-state.v1", body), nil
}

func makeCandidateConfirmation(
	databaseID [32]byte,
	stateToken [32]byte,
	attemptID [16]byte,
	candidateDigest, viewDigest [32]byte,
	review LocalReviewContext,
) ([32]byte, error) {
	wire := candidateConfirmationWire{
		Version:         1,
		DatabaseID:      bytes.Clone(databaseID[:]),
		StateToken:      bytes.Clone(stateToken[:]),
		AttemptID:       bytes.Clone(attemptID[:]),
		CandidateDigest: bytes.Clone(candidateDigest[:]),
		ViewDigest:      bytes.Clone(viewDigest[:]),
		Review:          reviewToWire(review),
	}
	body, err := canonicalJSON(wire)
	if err != nil {
		return [32]byte{}, err
	}
	return domainHash("systems.lamb.dottie.local-attempt-consent.v1", body), nil
}

func makeDispatchConfirmation(
	databaseID [32]byte,
	stateToken [32]byte,
	attemptID [16]byte,
	kind DispatchKind,
	viewDigest [32]byte,
	review LocalReviewContext,
) ([32]byte, error) {
	wire := dispatchConfirmationWire{
		Version:    1,
		DatabaseID: bytes.Clone(databaseID[:]),
		StateToken: bytes.Clone(stateToken[:]),
		AttemptID:  bytes.Clone(attemptID[:]),
		Kind:       string(kind),
		ViewDigest: bytes.Clone(viewDigest[:]),
		Review:     reviewToWire(review),
	}
	body, err := canonicalJSON(wire)
	if err != nil {
		return [32]byte{}, err
	}
	return domainHash("systems.lamb.dottie.local-attempt-dispatch.v1", body), nil
}

func makeViewDigest(view SuppliedRepositoryView, snapshots []SnapshotBlock) ([32]byte, error) {
	wire := compactViewDigestWire{
		Version:   1,
		Origin:    bindingToWire(view.Origin),
		Scope:     string(view.Scope),
		Context:   contextToWire(view.SuppliedContext),
		Head:      bytes.Clone(view.Head),
		Snapshots: cloneSnapshotBlocks(snapshots),
	}
	body, err := canonicalJSON(wire)
	if err != nil {
		return [32]byte{}, err
	}
	return domainHash("systems.lamb.dottie.supplied-repository-view.v1", body), nil
}

func decodeAttemptCore(encoded []byte) (attemptCoreWire, error) {
	var wire attemptCoreWire
	if len(encoded) == 0 || strictJSON(encoded, &wire) != nil || len(wire.AttemptID) != 16 ||
		len(wire.DatabaseID) != 32 ||
		len(wire.SnapshotCID) == 0 ||
		len(wire.HeadCID) == 0 ||
		len(wire.CandidateConfirmation) != 32 ||
		len(wire.InitialViewDigest) != 32 {
		return attemptCoreWire{}, errors.New("invalid attempt core")
	}
	if err := checkAttemptCorePayload(wire); err != nil {
		return attemptCoreWire{}, err
	}
	return wire, nil
}

func checkAttemptCorePayload(wire attemptCoreWire) error {
	if wire.Version != 3 {
		return errors.New("invalid attempt core")
	}
	if _, err := segmentSummariesFromWire(wire.Segments); err != nil {
		return errors.New("invalid attempt core")
	}
	return nil
}

func attemptCoreVersion(publication.SnapshotRecord) uint32 { return 3 }

func encodeAttemptCore(wire attemptCoreWire) ([]byte, error) {
	return canonicalJSON(wire)
}

func encodeAttemptEvidence(wire attemptEvidenceWire) ([]byte, error) {
	return canonicalJSON(wire)
}

func encodeAttemptEvent(wire attemptEventWire) ([]byte, error) {
	return canonicalJSON(wire)
}

func attemptCoreForm(core attemptCoreWire) PayloadForm {
	segments, err := segmentSummariesFromWire(core.Segments)
	if err != nil || len(segments) == 0 {
		return ""
	}
	form := PayloadFormPacked
	for _, segment := range segments {
		switch segment.Form {
		case PayloadFormSettings:
			if len(segments) == 1 {
				return PayloadFormSettings
			}
		case PayloadFormFileSet:
			form = PayloadFormFileSet
		case PayloadFormPacked:
		}
	}
	return form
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

type Stage string
type Reason string
type Backend string
type Mode string
type Provenance string

type Error struct {
	class        error
	stage        Stage
	reason       Reason
	cancellation error
}

type closedError = Error

func (e *Error) Error() string {
	return fmt.Sprintf("publication state: %s/%s/%s", className(e.class), e.stage, e.reason)
}

func (e *Error) Unwrap() error { return e.class }
func (e *Error) Is(target error) bool {
	return target != nil && (target == e.class || target == e.cancellation)
}
func (e *Error) Class() error   { return e.class }
func (e *Error) Stage() Stage   { return e.stage }
func (e *Error) Reason() Reason { return e.reason }

func className(err error) string {
	switch {
	case errors.Is(err, ErrInvalid):
		return "invalid"
	case errors.Is(err, ErrContinuity):
		return "continuity"
	case errors.Is(err, ErrConsent):
		return "consent"
	case errors.Is(err, ErrLimit):
		return "limit"
	case errors.Is(err, ErrLocked):
		return "locked"
	case errors.Is(err, ErrClosed):
		return "closed"
	case errors.Is(err, ErrSchema):
		return "schema"
	case errors.Is(err, ErrUnsupported):
		return "unsupported"
	default:
		return "storage"
	}
}

var (
	ErrInvalid     = errors.New("publication state invalid")
	ErrContinuity  = errors.New("publication state continuity")
	ErrConsent     = errors.New("publication state consent")
	ErrLimit       = errors.New("publication state limit")
	ErrLocked      = errors.New("publication state locked")
	ErrClosed      = errors.New("publication state closed")
	ErrSchema      = errors.New("publication state schema")
	ErrUnsupported = errors.New("publication state unsupported")
	ErrStorage     = errors.New("publication state storage")
)

const (
	StageOpen              Stage  = "open"
	StageInput             Stage  = "input"
	StageObserve           Stage  = "observe"
	StagePrepare           Stage  = "prepare"
	StageAccept            Stage  = "accept"
	StageLoad              Stage  = "load"
	StageHistory           Stage  = "history"
	StageClose             Stage  = "close"
	StageAttempt           Stage  = "attempt"
	StageCustody           Stage  = "custody"
	StageDispatch          Stage  = "dispatch"
	StageResolve           Stage  = "resolve"
	StageFinalize          Stage  = "finalize"
	StageAbandon           Stage  = "abandon"
	StageReject            Stage  = "reject"
	ReasonBinding          Reason = "binding"
	ReasonContext          Reason = "context"
	ReasonRecordSet        Reason = "record_set"
	ReasonMode             Reason = "mode"
	ReasonLimits           Reason = "limits"
	ReasonFirstUseRequired Reason = "first_use_required"
	ReasonRollback         Reason = "rollback"
	ReasonFork             Reason = "fork"
	ReasonMissingLineage   Reason = "missing_lineage"
	ReasonStale            Reason = "stale"
	ReasonConfirmation     Reason = "confirmation"
	ReasonCapacity         Reason = "capacity"
	ReasonLocked           Reason = "locked"
	ReasonClosed           Reason = "closed"
	ReasonSchema           Reason = "schema"
	ReasonPayloadForm      Reason = "payload_form"
	ReasonUploadIncomplete Reason = "upload_incomplete"
	ReasonCorrupt          Reason = "corrupt"
	ReasonIO               Reason = "io"
	ReasonCommitUnknown    Reason = "commit_unknown"
	ReasonCanceled         Reason = "canceled"
	ReasonRebuildRequired  Reason = "rebuild_required"
	ReasonActiveAttempt    Reason = "active_attempt_exists"
	ReasonTransition       Reason = "invalid_transition"
	ReasonSubmittedUnknown Reason = "submitted_unresolved"
	ReasonFloorReplaced    Reason = "floor_replaced"
	ReasonCandidateMissing Reason = "candidate_missing"
	ReasonCandidateCorrupt Reason = "candidate_corrupt"
	ReasonCandidateUnsafe  Reason = "candidate_unsafe"

	BackendSpaces      Backend    = "spaces"
	BackendPublicRepo  Backend    = "public-repo"
	ModeFirstUse       Mode       = "first-use"
	ModeAdvance        Mode       = "advance"
	ModeReplaceFloor   Mode       = "replace-floor"
	ProvenanceFirst    Provenance = "first-use"
	ProvenanceReplace  Provenance = "floor-replacement"
	WarningFirstUse               = "first-use: no independent freshness floor"
	WarningReplacement            = "replace floor: loses continuity with the prior recorded publication; no apply"
	storageProfile                = "systems.lamb.dottie.vaultSnapshotV2+systems.lamb.dottie.vaultHeadV2;schemaVersion=2"
)

type Binding struct {
	AccountDID string
	Backend    Backend
	Repository string
	Vault      [32]byte
	KeyLayout  publication.KeyLayout `json:"layout,omitempty"`
}

type Policy struct {
	Revision  string
	Identity  []byte
	OwnerOnly bool
}

type SuppliedContext struct {
	RepositoryRevision string
	RepositoryDigest   []byte
	Policy             *Policy
}

type SnapshotBlock struct {
	Key string
	Raw []byte
}

type Observation struct {
	Origin          Binding
	SuppliedContext SuppliedContext
	Head            []byte
	Snapshots       []SnapshotBlock
}

type Limits struct {
	SuppliedSnapshotCount uint32
	SuppliedTotalBytes    uint64
	SuppliedContextBytes  uint32
	MaxLineageLinks       uint32
	CacheRecordCount      uint32
	CacheObservationCount uint32
	CacheLogicalBytes     uint64
	AcceptedRecordCount   uint32
	AcceptedEventCount    uint32
	AcceptedLogicalBytes  uint64
	HistoryPageEvents     uint32
	HistoryEvidenceBytes  uint64
}

func DefaultLimits() Limits {
	return Limits{
		SuppliedSnapshotCount: 4095,
		SuppliedTotalBytes:    8 << 20,
		SuppliedContextBytes:  16 << 10,
		MaxLineageLinks:       4094,
		CacheRecordCount:      4096,
		CacheObservationCount: 1024,
		CacheLogicalBytes:     16 << 20,
		AcceptedRecordCount:   16384,
		AcceptedEventCount:    8192,
		AcceptedLogicalBytes:  128 << 20,
		HistoryPageEvents:     100,
		HistoryEvidenceBytes:  16 << 20,
	}
}

type RecordReference struct {
	Key      string
	CID      []byte
	Sequence uint64
}

type Floor struct {
	DatabaseID          [32]byte
	Revision            uint64
	Generation          uint64
	Provenance          Provenance
	AnchorCID           []byte
	Binding             Binding
	SuppliedContext     SuppliedContext
	Head                []byte
	SnapshotKey         string
	Sequence            uint64
	PublicationID       [16]byte
	RecordCID           []byte
	Segments            []SegmentSummary
	ObservationDigest   [32]byte
	AcceptedEventDigest [32]byte
}

type Proposal struct {
	Mode              Mode
	Reason            Reason
	Warning           string
	StateToken        [32]byte
	ObservationID     [32]byte
	ObservationDigest [32]byte
	Confirmation      [32]byte
	Trace             []RecordReference
	Stop              string
}

type RecordEvidence struct {
	Reference RecordReference
	Raw       []byte
}

type HistoryEvent struct {
	Revision          uint64
	Mode              Mode
	Reason            Reason
	Stop              string
	OldFloor          *Floor
	NewFloor          Floor
	Trace             []RecordReference
	ObservationDigest [32]byte
	SuppliedSetDigest [32]byte
	EventDigest       [32]byte
}

type HistoryPage struct {
	Events       []HistoryEvent
	Records      []RecordEvidence
	NextRevision uint64
	HasMore      bool
}

func classified(class error, stage Stage, reason Reason) error {
	return &Error{class: class, stage: stage, reason: reason}
}

func canceled(stage Stage, cause error) error {
	safe := error(nil)
	if errors.Is(cause, context.Canceled) {
		safe = context.Canceled
	} else if errors.Is(cause, context.DeadlineExceeded) {
		safe = context.DeadlineExceeded
	}
	return &Error{class: ErrStorage, stage: stage, reason: ReasonCanceled, cancellation: safe}
}

func storageFailure(ctx context.Context, stage Stage, cause error) error {
	if ctx != nil && ctx.Err() != nil {
		return canceled(stage, ctx.Err())
	}
	if errors.Is(cause, context.Canceled) || errors.Is(cause, context.DeadlineExceeded) {
		return canceled(stage, cause)
	}
	return classified(ErrStorage, stage, ReasonIO)
}

func zeroFloor() Floor { return Floor{} }

func (e *Error) WithStage(stage Stage) *Error {
	return &Error{
		class:        e.class,
		stage:        stage,
		reason:       e.reason,
		cancellation: e.cancellation,
	}
}

const (
	openRootAcquiredFault         = 101
	openLockAcquiredFault         = 102
	openConnectionAcquiredFault   = 103
	openCreatedDatabaseChmodFault = 104
)

const (
	storeDatabaseName = "publication.db"
	storeLockName     = "publication.db.lock"
	storeWalName      = "publication.db-wal"
	storeShmName      = "publication.db-shm"
)

var (
	errStoredValue    = errors.New("invalid stored value")
	errSchemaMismatch = errors.New("unsupported schema")
)

func classifySQLiteOpenError(stage Stage, err error) error {
	if _, ok := errors.AsType[*Error](err); ok {
		return err
	}
	switch {
	case errors.Is(err, errSQLiteOpenUnsafePath):
		return classified(ErrInvalid, stage, ReasonBinding)
	case errors.Is(err, errSQLiteOpenLocked):
		return classified(ErrLocked, stage, ReasonLocked)
	default:
		return storageFailure(context.Background(), stage, err)
	}
}

func schemaOrStorageError(ctx context.Context, stage Stage, err error) error {
	if err == nil {
		return nil
	}
	if errors.Is(err, errSchemaMismatch) {
		return classified(ErrSchema, stage, ReasonSchema)
	}
	if _, ok := errors.AsType[*Error](err); ok {
		return err
	}
	return storageFailure(ctx, stage, err)
}

func dbDSN(path string, readOnly bool) string {
	query := ""
	if readOnly {
		query = "mode=ro"
	}
	return (&url.URL{Scheme: "file", Path: path, RawQuery: query}).String()
}

func dbImmutableDSN(path string) string {
	return (&url.URL{Scheme: "file", Path: path, RawQuery: "mode=ro&immutable=1"}).String()
}

func configureConnection(ctx context.Context, conn *sql.Conn) error {
	var mode string
	if err := conn.QueryRowContext(ctx, "PRAGMA journal_mode=WAL").Scan(&mode); err != nil {
		return err
	}
	if !strings.EqualFold(mode, "wal") {
		return errors.New("journal mode")
	}
	for _, pragma := range []string{"PRAGMA synchronous=FULL", "PRAGMA foreign_keys=ON", "PRAGMA busy_timeout=5000"} {
		if _, err := conn.ExecContext(ctx, pragma); err != nil {
			return err
		}
	}
	return nil
}

func statementTableName(statement string) string {
	parts := strings.Fields(statement)
	if len(parts) > 2 {
		return strings.Trim(parts[2], "(")
	}
	return ""
}

func sameObjects(a, b map[string]string) bool {
	if len(a) != len(b) {
		return false
	}
	for key, value := range b {
		if a[key] != value {
			return false
		}
	}
	return true
}

func checkPrivateDirectory(path string) error {
	info, err := os.Lstat(path)
	if err != nil || info.Mode()&os.ModeSymlink != 0 || !info.IsDir() || info.Mode().Perm() != 0o700 ||
		info.Mode()&(os.ModeSetuid|os.ModeSetgid|os.ModeSticky) != 0 {
		return errors.New("directory")
	}
	stat, ok := info.Sys().(*syscall.Stat_t)
	if !ok || stat.Uid != uint32(os.Geteuid()) {
		return errors.New("directory owner")
	}
	return nil
}

func preflightFile(path string) error {
	info, err := os.Lstat(path)
	if errors.Is(err, os.ErrNotExist) {
		return nil
	}
	if err != nil || info.Mode()&os.ModeSymlink != 0 || !info.Mode().IsRegular() || info.Mode().Perm() != 0o600 ||
		info.Mode()&(os.ModeSetuid|os.ModeSetgid|os.ModeSticky) != 0 {
		return errors.New("file")
	}
	stat, ok := info.Sys().(*syscall.Stat_t)
	if !ok || stat.Uid != uint32(os.Geteuid()) || (stat.Nlink > 1) {
		return errors.New("file owner")
	}
	return nil
}

func createDatabaseFile(path string) (bool, error) {
	fd, err := syscall.Open(
		path,
		syscall.O_CREAT|syscall.O_EXCL|syscall.O_RDWR|syscall.O_CLOEXEC|syscall.O_NOFOLLOW|syscall.O_NONBLOCK,
		0o600,
	)
	if errors.Is(err, syscall.EEXIST) {
		return false, nil
	}
	if err != nil {
		return false, err
	}
	if err := syscall.Fchmod(fd, 0o600); err != nil {
		_ = syscall.Close(fd)
		return false, err
	}
	file := os.NewFile(uintptr(fd), path)
	return true, file.Close()
}

func openStoreRoot(path string) (int, error) {
	fd, err := unix.Open(path, unix.O_RDONLY|unix.O_DIRECTORY|unix.O_CLOEXEC|unix.O_NOFOLLOW, 0)
	if err != nil {
		return -1, err
	}
	var stat unix.Stat_t
	if err := unix.Fstat(
		fd,
		&stat,
	); err != nil || stat.Mode&unix.S_IFMT != unix.S_IFDIR || stat.Uid != uint32(os.Geteuid()) || stat.Mode&0o777 != 0o700 ||
		stat.Mode&0o7000 != 0 {
		_ = unix.Close(fd)
		return -1, errors.New("unsafe root")
	}
	return fd, nil
}

type queryer interface {
	QueryContext(context.Context, string, ...any) (*sql.Rows, error)
	QueryRowContext(context.Context, string, ...any) *sql.Row
	ExecContext(context.Context, string, ...any) (sql.Result, error)
}

func queryInt64(ctx context.Context, q queryer, query string, args ...any) (int64, error) {
	var value any
	if err := q.QueryRowContext(ctx, query, args...).Scan(&value); err != nil {
		return 0, err
	}
	number, ok := rawInt64(value)
	if !ok {
		return 0, errStoredValue
	}
	return number, nil
}

func queryReadError(ctx context.Context, stage Stage, err error) error {
	if errors.Is(err, errStoredValue) {
		return classified(ErrSchema, stage, ReasonCorrupt)
	}
	return storageFailure(ctx, stage, err)
}

func rawInt64(value any) (int64, bool) { number, ok := value.(int64); return number, ok }

func rawBytes(value any) ([]byte, bool) { data, ok := value.([]byte); return data, ok }

func readSchemaObjects(ctx context.Context, conn queryer) (map[string]string, map[string]string, error) {
	rows, err := conn.QueryContext(
		ctx,
		"SELECT name,type,sql FROM sqlite_master WHERE name NOT GLOB 'sqlite_*' ORDER BY name",
	)
	if err != nil {
		return nil, nil, err
	}
	objects := map[string]string{}
	definitions := map[string]string{}
	for rows.Next() {
		var name, kind, definition string
		if err := rows.Scan(&name, &kind, &definition); err != nil {
			_ = rows.Close()
			return nil, nil, err
		}
		objects[name] = kind
		definitions[name] = definition
	}
	if err := rows.Err(); err != nil {
		_ = rows.Close()
		return nil, nil, err
	}
	if err := rows.Close(); err != nil {
		return nil, nil, err
	}
	return objects, definitions, nil
}

func sameBinding(a, b Binding) bool {
	return a == b
}

func cloneContext(context SuppliedContext) SuppliedContext {
	out := SuppliedContext{
		RepositoryRevision: context.RepositoryRevision,
		RepositoryDigest:   bytes.Clone(context.RepositoryDigest),
	}
	if context.Policy != nil {
		out.Policy = &Policy{
			Revision:  context.Policy.Revision,
			Identity:  bytes.Clone(context.Policy.Identity),
			OwnerOnly: context.Policy.OwnerOnly,
		}
	}
	return out
}

func allZero(data []byte) bool {
	for _, value := range data {
		if value != 0 {
			return false
		}
	}
	return true
}

func sameSegmentSummaries(left, right []SegmentSummary) bool {
	if len(left) != len(right) {
		return false
	}
	for index := range left {
		if left[index].TargetID != right[index].TargetID || left[index].Form != right[index].Form ||
			!bytes.Equal(left[index].BlobCID, right[index].BlobCID) ||
			left[index].BlobSize != right[index].BlobSize ||
			left[index].Settings != right[index].Settings ||
			len(left[index].Entries) != len(right[index].Entries) {
			return false
		}
		if !slices.EqualFunc(
			left[index].Entries, right[index].Entries,
			func(reference, other PayloadEntryReference) bool {
				return reference.Path == other.Path && reference.Size == other.Size &&
					bytes.Equal(reference.CID, other.CID)
			},
		) {
			return false
		}
	}
	return true
}

var (
	errSQLiteOpenUnsafePath = errors.New("sqlite file unsafe path")
	errSQLiteOpenLocked     = errors.New("sqlite file lock held")
	errSQLiteOpenIO         = errors.New("sqlite file open I/O")
	errSQLiteCloseFailed    = errors.New("sqlite file close")
)

type sqliteFile struct {
	mu      sync.Mutex
	rootFD  int
	lock    *platform.Lock
	db      *sql.DB
	conn    *sql.Conn
	created bool
	closed  bool
}

type sqliteFileInitializer func(*sql.Conn, int) error

type sqliteFileConfig struct {
	LockName     string
	DatabaseName string
	Preflight    func(string) error
	Prepare      func(string) (sqliteFileInitializer, error)
}

type sqliteFileHooks struct {
	Fault func(int, *sqliteFile) error
}

func openSQLiteFile(directory string, config sqliteFileConfig, hooks *sqliteFileHooks) (*sqliteFile, error) {
	if !filepath.IsAbs(directory) || filepath.Clean(directory) != directory {
		return nil, errSQLiteOpenUnsafePath
	}
	if err := checkPrivateDirectory(directory); err != nil {
		return nil, errSQLiteOpenUnsafePath
	}
	rootFD := -1
	var lock *platform.Lock
	var db *sql.DB
	var conn *sql.Conn
	transferred := false
	defer func() {
		if transferred {
			return
		}
		if conn != nil {
			_ = conn.Close()
		}
		if db != nil {
			_ = db.Close()
		}
		if lock != nil {
			_ = lock.Close()
		}
		if rootFD >= 0 {
			_ = unix.Close(rootFD)
		}
	}()
	var err error
	rootFD, err = openStoreRoot(directory)
	if err != nil {
		return nil, errSQLiteOpenUnsafePath
	}
	if err := fireSQLiteFileFault(hooks, openRootAcquiredFault, &sqliteFile{rootFD: rootFD}); err != nil {
		return nil, err
	}
	if err := config.Preflight(directory); err != nil {
		return nil, errSQLiteOpenUnsafePath
	}
	lock, err = platform.LockFile(filepath.Join(directory, config.LockName))
	if err != nil {
		if errors.Is(err, syscall.EWOULDBLOCK) || errors.Is(err, syscall.EAGAIN) {
			return nil, errSQLiteOpenLocked
		}
		return nil, errSQLiteOpenIO
	}
	if err := fireSQLiteFileFault(hooks, openLockAcquiredFault, &sqliteFile{rootFD: rootFD, lock: lock}); err != nil {
		return nil, err
	}
	if err := config.Preflight(directory); err != nil {
		return nil, errSQLiteOpenUnsafePath
	}
	dbPath := filepath.Join(directory, config.DatabaseName)
	createdDB, err := createDatabaseFile(dbPath)
	if err != nil {
		return nil, errSQLiteOpenIO
	}
	if createdDB {
		if err := unix.Fsync(rootFD); err != nil {
			return nil, errSQLiteOpenIO
		}
	}
	initialize, err := config.Prepare(dbPath)
	if err != nil {
		return nil, err
	}
	db, err = sql.Open("sqlite", dbDSN(dbPath, false))
	if err != nil {
		return nil, errSQLiteOpenIO
	}
	db.SetMaxOpenConns(1)
	db.SetMaxIdleConns(1)
	conn, err = db.Conn(context.Background())
	if err != nil {
		return nil, errSQLiteOpenIO
	}
	if err := fireSQLiteFileFault(
		hooks,
		openConnectionAcquiredFault,
		&sqliteFile{rootFD: rootFD, lock: lock, db: db, conn: conn},
	); err != nil {
		return nil, err
	}
	if err := configureConnection(context.Background(), conn); err != nil {
		return nil, errSQLiteOpenIO
	}
	if err := initialize(conn, rootFD); err != nil {
		return nil, err
	}
	transferred = true
	return &sqliteFile{
		rootFD:  rootFD,
		lock:    lock,
		db:      db,
		conn:    conn,
		created: createdDB,
	}, nil
}

func fireSQLiteFileFault(hooks *sqliteFileHooks, stage int, file *sqliteFile) error {
	if hooks == nil || hooks.Fault == nil {
		return nil
	}
	return hooks.Fault(stage, file)
}

func (f *sqliteFile) QueryContext(ctx context.Context, query string, args ...any) (*sql.Rows, error) {
	return f.conn.QueryContext(ctx, query, args...)
}

func (f *sqliteFile) QueryRowContext(ctx context.Context, query string, args ...any) *sql.Row {
	return f.conn.QueryRowContext(ctx, query, args...)
}

func (f *sqliteFile) ExecContext(ctx context.Context, query string, args ...any) (sql.Result, error) {
	return f.conn.ExecContext(ctx, query, args...)
}

func (f *sqliteFile) RootFD() int {
	return f.rootFD
}

func (f *sqliteFile) Created() bool {
	return f.created
}

func (f *sqliteFile) SyncRoot() error {
	return unix.Fsync(f.rootFD)
}

func (f *sqliteFile) CheckContext(ctx context.Context, stage Stage) error {
	if err := ctx.Err(); err != nil {
		return canceled(stage, err)
	}
	f.mu.Lock()
	defer f.mu.Unlock()
	if f.closed {
		return classified(ErrClosed, stage, ReasonClosed)
	}
	return nil
}

func (f *sqliteFile) WithTx(ctx context.Context, stage Stage, fn func(*sql.Tx) error) error {
	return f.WithTxHooks(ctx, stage, fn, nil, nil)
}

func (f *sqliteFile) WithTxHooks(
	ctx context.Context,
	stage Stage,
	fn func(*sql.Tx) error,
	beforeCommit func() error,
	commit func(*sql.Tx) error,
) error {
	if err := f.CheckContext(ctx, stage); err != nil {
		return err
	}
	tx, err := f.conn.BeginTx(ctx, nil)
	if err != nil {
		return storageFailure(ctx, stage, err)
	}
	if err := fn(tx); err != nil {
		_ = tx.Rollback()
		if ctxErr := ctx.Err(); ctxErr != nil {
			return canceled(stage, ctxErr)
		}
		if _, ok := errors.AsType[*Error](err); ok {
			return err
		}
		return storageFailure(ctx, stage, err)
	}
	if err := ctx.Err(); err != nil {
		_ = tx.Rollback()
		return canceled(stage, err)
	}
	if beforeCommit != nil {
		if err := beforeCommit(); err != nil {
			_ = tx.Rollback()
			return storageFailure(ctx, stage, err)
		}
	}
	if commit == nil {
		commit = func(tx *sql.Tx) error { return tx.Commit() }
	}
	if err := commit(tx); err != nil {
		_ = tx.Rollback()
		return classified(ErrStorage, stage, ReasonCommitUnknown)
	}
	return nil
}

func (f *sqliteFile) Close() error {
	f.mu.Lock()
	defer f.mu.Unlock()
	if f.closed {
		return nil
	}
	f.closed = true
	var failed bool
	if f.conn != nil && f.conn.Close() != nil {
		failed = true
	}
	if f.db != nil && f.db.Close() != nil {
		failed = true
	}
	if f.lock != nil && f.lock.Close() != nil {
		failed = true
	}
	if f.rootFD >= 0 && unix.Close(f.rootFD) != nil {
		failed = true
	}
	f.rootFD = -1
	if failed {
		return errSQLiteCloseFailed
	}
	return nil
}

func (f *sqliteFile) TestConn() *sql.Conn {
	return f.conn
}

func (f *sqliteFile) SetTestConn(conn *sql.Conn) {
	f.conn = conn
}

func (f *sqliteFile) DB() *sql.DB {
	return f.db
}

const maxSegmentSummariesBytes = 2 << 20

type SegmentSummary struct {
	TargetID string
	Form     PayloadForm
	BlobCID  []byte
	BlobSize uint64
	Entries  []PayloadEntryReference
	Settings [32]byte
}

type CandidateSegment struct {
	TargetID       string
	Form           PayloadForm
	Blob           *publication.BlobReference
	Entries        []PayloadEntryReference
	SettingsDigest [32]byte
}

func candidateSummary(segment CandidateSegment) (SegmentSummary, error) {
	summary := SegmentSummary{TargetID: segment.TargetID, Form: segment.Form}
	switch segment.Form {
	case PayloadFormPacked:
		if segment.Blob == nil || len(segment.Entries) != 0 || segment.SettingsDigest != ([32]byte{}) {
			return SegmentSummary{}, errors.New("packed candidate segment")
		}
		summary.BlobCID = bytes.Clone(segment.Blob.CID)
		summary.BlobSize = segment.Blob.Size
	case PayloadFormFileSet:
		if segment.Blob != nil || len(segment.Entries) == 0 || segment.SettingsDigest != ([32]byte{}) {
			return SegmentSummary{}, errors.New("entries candidate segment")
		}
		summary.Entries = append([]PayloadEntryReference(nil), segment.Entries...)
	case PayloadFormSettings:
		if segment.Blob != nil || len(segment.Entries) != 0 || segment.SettingsDigest == ([32]byte{}) {
			return SegmentSummary{}, errors.New("settings candidate segment")
		}
		summary.Settings = segment.SettingsDigest
	default:
		return SegmentSummary{}, errors.New("candidate segment form")
	}
	return summary, nil
}

func validateSegmentSummaries(summaries []SegmentSummary) error {
	if len(summaries) == 0 || len(summaries) > publication.MaxSnapshotSettings {
		return errors.New("segment summary count")
	}
	previous := ""
	for index, summary := range summaries {
		if index > 0 && (summary.TargetID == previous || summary.TargetID < previous) {
			return errors.New("segment summary order")
		}
		switch summary.Form {
		case PayloadFormPacked:
			if len(summary.BlobCID) == 0 || summary.BlobSize == 0 ||
				len(summary.Entries) != 0 || summary.Settings != ([32]byte{}) {
				return errors.New("packed segment summary")
			}
		case PayloadFormFileSet:
			if len(summary.BlobCID) != 0 || summary.BlobSize != 0 ||
				len(summary.Entries) == 0 || summary.Settings != ([32]byte{}) {
				return errors.New("entries segment summary")
			}
		case PayloadFormSettings:
			if len(summary.BlobCID) != 0 || summary.BlobSize != 0 ||
				len(summary.Entries) != 0 || summary.Settings == ([32]byte{}) {
				return errors.New("settings segment summary")
			}
		default:
			return errors.New("segment summary form")
		}
		previous = summary.TargetID
	}
	return nil
}

type segmentSummaryWire struct {
	TargetID string                      `json:"target_id"`
	Form     string                      `json:"form"`
	BlobCID  string                      `json:"blob_cid,omitempty"`
	BlobSize uint64                      `json:"blob_size,omitempty"`
	Entries  []PayloadEntryReferenceWire `json:"entries,omitempty"`
	Settings string                      `json:"settings,omitempty"`
}

type PayloadEntryReferenceWire struct {
	Path string `json:"path"`
	CID  string `json:"cid"`
	Size uint64 `json:"size"`
}

func encodeSegmentSummaries(summaries []SegmentSummary) ([]byte, error) {
	if err := validateSegmentSummaries(summaries); err != nil {
		return nil, err
	}
	wire := make([]segmentSummaryWire, 0, len(summaries))
	for _, summary := range summaries {
		item := segmentSummaryWire{
			TargetID: summary.TargetID, Form: string(summary.Form),
			BlobCID: hex.EncodeToString(summary.BlobCID), BlobSize: summary.BlobSize,
		}
		if summary.Settings != ([32]byte{}) {
			item.Settings = hex.EncodeToString(summary.Settings[:])
		}
		for _, entry := range summary.Entries {
			item.Entries = append(item.Entries, PayloadEntryReferenceWire{
				Path: entry.Path, CID: hex.EncodeToString(entry.CID), Size: entry.Size,
			})
		}
		wire = append(wire, item)
	}
	return json.Marshal(wire)
}

func decodeSegmentSummaries(encoded []byte) ([]SegmentSummary, error) {
	var wire []segmentSummaryWire
	decoder := json.NewDecoder(bytes.NewReader(encoded))
	decoder.DisallowUnknownFields()
	if err := decoder.Decode(&wire); err != nil {
		return nil, err
	}
	if decoder.More() {
		return nil, errors.New("trailing segment summary data")
	}
	summaries := make([]SegmentSummary, 0, len(wire))
	for _, item := range wire {
		summary := SegmentSummary{TargetID: item.TargetID, Form: PayloadForm(item.Form), BlobSize: item.BlobSize}
		if item.BlobCID != "" {
			cid, err := hex.DecodeString(item.BlobCID)
			if err != nil {
				return nil, err
			}
			summary.BlobCID = cid
		}
		if item.Settings != "" {
			settings, err := hex.DecodeString(item.Settings)
			if err != nil || len(settings) != 32 {
				return nil, errors.New("settings digest")
			}
			copy(summary.Settings[:], settings)
		}
		for _, entry := range item.Entries {
			cid, err := hex.DecodeString(entry.CID)
			if err != nil {
				return nil, err
			}
			summary.Entries = append(summary.Entries, PayloadEntryReference{
				Path: entry.Path, CID: cid, Size: entry.Size,
			})
		}
		summaries = append(summaries, summary)
	}
	if err := validateSegmentSummaries(summaries); err != nil {
		return nil, err
	}
	return summaries, nil
}

func segmentSummariesToWire(summaries []SegmentSummary) []segmentSummaryWire {
	wire := make([]segmentSummaryWire, 0, len(summaries))
	for _, summary := range summaries {
		item := segmentSummaryWire{
			TargetID: summary.TargetID, Form: string(summary.Form),
			BlobCID: hex.EncodeToString(summary.BlobCID), BlobSize: summary.BlobSize,
		}
		if summary.Settings != ([32]byte{}) {
			item.Settings = hex.EncodeToString(summary.Settings[:])
		}
		for _, entry := range summary.Entries {
			item.Entries = append(item.Entries, PayloadEntryReferenceWire{
				Path: entry.Path, CID: hex.EncodeToString(entry.CID), Size: entry.Size,
			})
		}
		wire = append(wire, item)
	}
	return wire
}

func segmentSummariesFromWire(wire []segmentSummaryWire) ([]SegmentSummary, error) {
	encoded, err := json.Marshal(wire)
	if err != nil {
		return nil, err
	}
	return decodeSegmentSummaries(encoded)
}

func summariesOfRecord(segments []publication.SnapshotSegment) []SegmentSummary {
	summaries := make([]SegmentSummary, 0, len(segments))
	for _, segment := range segments {
		summary := SegmentSummary{TargetID: segment.Target.ID, Form: PayloadForm(segment.Form)}
		if segment.Form == publication.SegmentFormEntries {
			summary.Form = PayloadFormFileSet
			for _, entry := range segment.Entries {
				summary.Entries = append(summary.Entries, PayloadEntryReference{
					Path: entry.Path, CID: bytes.Clone(entry.Blob.CID), Size: entry.Size,
				})
			}
		}
		if segment.Form == publication.SegmentFormSettings {
			summary.Form = PayloadFormSettings
			summary.Settings = publication.SettingsDigest(segment.Settings)
		}
		if segment.Form == publication.SegmentFormPacked {
			summary.Form = PayloadFormPacked
			summary.BlobCID = bytes.Clone(segment.Blob.CID)
			summary.BlobSize = segment.Blob.Size
		}
		summaries = append(summaries, summary)
	}
	return summaries
}

func cloneSegmentSummaries(summaries []SegmentSummary) []SegmentSummary {
	cloned := make([]SegmentSummary, 0, len(summaries))
	for _, summary := range summaries {
		copied := SegmentSummary{
			TargetID: summary.TargetID,
			Form:     summary.Form,
			BlobCID:  bytes.Clone(summary.BlobCID),
			BlobSize: summary.BlobSize,
			Settings: summary.Settings,
		}
		for _, entry := range summary.Entries {
			copied.Entries = append(copied.Entries, PayloadEntryReference{
				Path: entry.Path, CID: bytes.Clone(entry.CID), Size: entry.Size,
			})
		}
		cloned = append(cloned, copied)
	}
	return cloned
}

func EncodeSegmentSummaries(summaries []SegmentSummary) ([]byte, error) {
	return encodeSegmentSummaries(summaries)
}

func DecodeSegmentSummaries(encoded []byte) ([]SegmentSummary, error) {
	return decodeSegmentSummaries(encoded)
}

var AdvanceKeepsFloorLineage = advanceKeepsFloorLineage
var AllZero = allZero

const ApplicationID = applicationID

var AttemptCoreForm = attemptCoreForm
var AttemptCoreVersion = attemptCoreVersion

type AttemptCoreWire = attemptCoreWire

var AttemptEventKindsWellOrdered = attemptEventKindsWellOrdered

type AttemptEventWire = attemptEventWire
type AttemptEvidenceWire = attemptEvidenceWire

var AttemptIDFromCore = attemptIDFromCore

type AttemptLimitsWire = attemptLimitsWire

var AttemptOutcomeForEvent = attemptOutcomeForEvent
var AttemptOutcomeTransitionAllowed = attemptOutcomeTransitionAllowed
var AttemptSchemaStatements = attemptSchemaStatements

type AttemptTokenWire = attemptTokenWire

var BindingFromWire = bindingFromWire
var BindingToWire = bindingToWire
var BlobReference = blobReference
var Canceled = canceled
var CandidateSummary = candidateSummary
var CanonicalJSON = canonicalJSON
var CheckAttemptMetadata = checkAttemptMetadata
var CheckPrivateDirectory = checkPrivateDirectory
var CheckSchema = checkSchema
var CheckedAttemptAdd = checkedAttemptAdd
var Classified = classified
var ClassifyAcceptedMaterialDirectory = classifyAcceptedMaterialDirectory
var ClassifyAcceptedMaterialRead = classifyAcceptedMaterialRead
var ClassifyCandidateDirectory = classifyCandidateDirectory
var ClassifyCandidateRead = classifyCandidateRead
var ClassifySQLiteOpenError = classifySQLiteOpenError
var CloneContext = cloneContext
var CloneFloor = cloneFloor
var CloneFloorPointer = cloneFloorPointer
var CloneReference = cloneReference
var CloneReferences = cloneReferences
var CloneSegmentSummaries = cloneSegmentSummaries
var CloneSnapshotBlocks = cloneSnapshotBlocks
var CloneSuppliedView = cloneSuppliedView

type ClosedError = closedError

var CompareMetadata = compareMetadata
var ContextFromWire = contextFromWire
var ContextToWire = contextToWire

type ContextWire = contextWire

var CopyHash = copyHash
var CountEventKind = countEventKind
var DBDSN = dbDSN
var DBImmutableDSN = dbImmutableDSN
var DecodeAttemptCore = decodeAttemptCore
var DecodeFloor = decodeFloor
var ExportDecodeSegmentSummaries = decodeSegmentSummaries
var DomainHash = domainHash
var EncodeAttemptCore = encodeAttemptCore
var EncodeAttemptEvent = encodeAttemptEvent
var EncodeAttemptEvidence = encodeAttemptEvidence
var EncodeAttemptLimits = encodeAttemptLimits
var EncodeBinding = encodeBinding
var EncodeFloor = encodeFloor
var EncodeLimits = encodeLimits
var ExportEncodeSegmentSummaries = encodeSegmentSummaries
var EqualStrings = equalStrings
var ErrContextLimit = errContextLimit
var ErrCorruptPayloadObject = errCorruptPayloadObject
var ErrInvalidPayloadInput = errInvalidPayloadInput
var ErrSQLiteOpenUnsafePath = errSQLiteOpenUnsafePath
var ErrStoredValue = errStoredValue
var ErrUnsafePayloadObject = errUnsafePayloadObject

type EventBodyWire = eventBodyWire

var EventLogicalBytes = eventLogicalBytes

const FileSetCapacityCustodyBytes = fileSetCapacityCustodyBytes
const FileSetCapacityManagedObjects = fileSetCapacityManagedObjects

var FileSetPayloadUnsupported = fileSetPayloadUnsupported

type FirstConflictWire = firstConflictWire

var FloorCoreToWire = floorCoreToWire
var FloorFromWire = floorFromWire
var FloorPayloadMatchesRecord = floorPayloadMatchesRecord
var FloorToWire = floorToWire

type FloorWire = floorWire

const IncomingMaterialOpenDestinationFault = incomingMaterialOpenDestinationFault
const IncomingMaterialOpenPreflightFault = incomingMaterialOpenPreflightFault
const IncomingMaterialOpenRootSyncFault = incomingMaterialOpenRootSyncFault
const IncomingMaterialOpenSidecarsFault = incomingMaterialOpenSidecarsFault

var InitializeSchema = initializeSchema
var InspectionProbeError = inspectionProbeError

const JournalDatabaseName = journalDatabaseName
const JournalLeaseName = journalLeaseName
const JournalLockName = journalLockName
const JournalShmName = journalShmName
const JournalWalName = journalWalName

var LimitsToWire = limitsToWire
var MakeAttemptCoreDigest = makeAttemptCoreDigest
var MakeAttemptEvent = makeAttemptEvent
var MakeAttemptStateDigest = makeAttemptStateDigest
var MakeCandidateConfirmation = makeCandidateConfirmation
var MakeConfirmation = makeConfirmation
var MakeDispatchConfirmation = makeDispatchConfirmation
var MakeEventBody = makeEventBody
var MakeObservationDigest = makeObservationDigest
var MakeSetDigest = makeSetDigest
var MakeStateToken = makeStateToken
var MakeViewDigest = makeViewDigest

const MaxSegmentSummariesBytes = maxSegmentSummariesBytes

var MaximumAttemptEventKind = maximumAttemptEventKind
var MustCanonicalFloor = mustCanonicalFloor
var Nullable = nullable

const OpenConnectionAcquiredFault = openConnectionAcquiredFault
const OpenCreatedDatabaseChmodFault = openCreatedDatabaseChmodFault
const OpenLockAcquiredFault = openLockAcquiredFault
const OpenRootAcquiredFault = openRootAcquiredFault

var OpenSQLiteFile = openSQLiteFile

const OrdinaryPublicationLimit = ordinaryPublicationLimit

var OwnedPayloadStatSafe = ownedPayloadStatSafe
var PayloadBasename = payloadBasename
var PayloadBasenameFromCID = payloadBasenameFromCID

const PayloadDirectoryName = payloadDirectoryName
const PayloadSuffix = payloadSuffix

var PreflightFile = preflightFile
var PreflightStoreFiles = preflightStoreFiles
var ProbeStoreLifetimeLock = probeStoreLifetimeLock
var ProjectAttempt = projectAttempt
var QueryInt64 = queryInt64
var QueryReadError = queryReadError

type Queryer = queryer

var RawBytes = rawBytes
var RawInt64 = rawInt64
var RawNullableBytes = rawNullableBytes
var RawNullableInt64 = rawNullableInt64
var ReadCustodyPayloadFD = readCustodyPayloadFD
var ReadInspection = readInspection
var ReadMeta = readMeta
var ReadValueBounded = readValueBounded
var ReferenceToWire = referenceToWire

type ReferenceWire = referenceWire

var RefuseUncheckpointedWAL = refuseUncheckpointedWAL
var ReplacementFloorShape = replacementFloorShape
var ReviewMatches = reviewMatches
var ReviewToWire = reviewToWire
var SameAcceptedFloor = sameAcceptedFloor
var SameBinding = sameBinding
var SameCapturedFloor = sameCapturedFloor
var SameObjects = sameObjects
var SamePolicy = samePolicy
var SameSegmentSummaries = sameSegmentSummaries
var ScanRawValues = scanRawValues
var Schema4AttemptSchemaStatements = schema4AttemptSchemaStatements

const Schema4RetainedPublicationsStatement = schema4RetainedPublicationsStatement

var SchemaInventoryForVersion = schemaInventoryForVersion
var SchemaOrStorageError = schemaOrStorageError
var SecureCreatedSidecars = secureCreatedSidecars
var SegmentSummariesFromWire = segmentSummariesFromWire
var SegmentSummariesToWire = segmentSummariesToWire

type SegmentSummaryWire = segmentSummaryWire
type SqliteFile = sqliteFile
type SqliteFileConfig = sqliteFileConfig
type SqliteFileHooks = sqliteFileHooks
type SqliteFileInitializer = sqliteFileInitializer
type StateTokenWire = stateTokenWire

var StatementTableName = statementTableName
var StorageFailure = storageFailure

const StorageProfile = storageProfile
const StoreDatabaseName = storeDatabaseName
const StoreLockName = storeLockName
const StoreWalName = storeWalName

var StoredOrInputError = storedOrInputError
var StoredOrQueryError = storedOrQueryError
var StrictJSON = strictJSON
var SummariesOfRecord = summariesOfRecord
var SummaryOfSegment = summaryOfSegment
var TerminalEvidenceExtends = terminalEvidenceExtends
var TerminalOutcome = terminalOutcome
var Uint64Bytes = uint64Bytes
var UploadedEntriesMatch = uploadedEntriesMatch
var ValidAttemptEventKind = validAttemptEventKind
var ValidAttemptEvidenceRole = validAttemptEvidenceRole
var ValidLifecycle = validLifecycle
var ValidMode = validMode
var ValidOutcome = validOutcome
var ValidPayloadBasename = validPayloadBasename
var ValidateAttemptLimits = validateAttemptLimits
var ValidateBinding = validateBinding
var ValidateContext = validateContext
var ValidateExpectedAcceptedFloor = validateExpectedAcceptedFloor
var ValidateFileSetEntryForCustody = validateFileSetEntryForCustody
var ValidateFileSetPayloadCustody = validateFileSetPayloadCustody
var ValidateFloorPayload = validateFloorPayload
var ValidateLimits = validateLimits
var ValidatePayloadForCustody = validatePayloadForCustody
var ValidatePersistedFloor = validatePersistedFloor
var ValidateSegmentSummaries = validateSegmentSummaries
var ValidateStoredAttemptCore = validateStoredAttemptCore
var ZeroFloor = zeroFloor

type PayloadForm string

const (
	PayloadFormPacked   PayloadForm = PayloadForm(publication.PayloadFormPacked)
	PayloadFormFileSet  PayloadForm = PayloadForm(publication.PayloadFormFileSet)
	PayloadFormSettings PayloadForm = PayloadForm(publication.PayloadFormSettings)
)

type PayloadEntryReference struct {
	Path string
	CID  []byte
	Size uint64
}

type FileSetPayload struct {
	Entries []PayloadEntryReference
}

type MaterialInput struct {
	Payload  []byte
	Payloads [][]byte
	Entries  []publication.PayloadEntry
}

type CandidateSegments struct {
	Segments []CandidateSegment
	Payloads [][]byte
}

func (p FileSetPayload) TotalBytes() uint64 {
	var total uint64
	for _, entry := range p.Entries {
		total += entry.Size
	}
	return total
}

func validateFileSetPayload(payload *FileSetPayload) error {
	if payload == nil || len(payload.Entries) == 0 {
		return errors.New("file-set payload")
	}
	if len(payload.Entries) > publication.MaxSnapshotEntries {
		return &fileSetCapacityError{
			element: fileSetCapacityEntryCount,
			have:    uint64(len(payload.Entries)),
			limit:   publication.MaxSnapshotEntries,
		}
	}
	for _, entry := range payload.Entries {
		if entry.Path == "" || len(entry.Path) > publication.MaxEntryPathBytes || entry.Size == 0 ||
			entry.Size > publication.MaxBlobBytes || len(entry.CID) == 0 || len(entry.CID) > publication.MaxCIDBytes {
			return errors.New("file-set payload")
		}
	}
	return nil
}

func validateFileSetPayloadCustody(payload *FileSetPayload, limits AttemptLimits) error {
	if err := validateFileSetPayload(payload); err != nil {
		return err
	}
	if uint64(len(payload.Entries)) > uint64(limits.ManagedObjects) {
		return &fileSetCapacityError{
			element: fileSetCapacityManagedObjects,
			have:    uint64(len(payload.Entries)),
			limit:   uint64(limits.ManagedObjects),
		}
	}
	if payload.TotalBytes() > limits.CustodyBytes {
		return &fileSetCapacityError{
			element: fileSetCapacityCustodyBytes,
			have:    payload.TotalBytes(),
			limit:   limits.CustodyBytes,
		}
	}
	return nil
}

func floorPayloadMatchesRecord(floor Floor, record publication.SnapshotRecord) bool {
	return sameSegmentSummaries(floor.Segments, summariesOfRecord(record.Segments))
}

func validateFloorPayload(floor Floor) error {
	return validateSegmentSummaries(floor.Segments)
}

func validateSegmentMaterialLimits(summary SegmentSummary, limits AttemptLimits) error {
	distinct := make(map[string]bool, len(summary.Entries))
	var total uint64
	for _, entry := range summary.Entries {
		distinct[string(entry.CID)] = true
		total += entry.Size
	}
	if uint64(len(distinct)) > uint64(limits.ManagedObjects) {
		return &fileSetCapacityError{
			element: fileSetCapacityManagedObjects,
			have:    uint64(len(distinct)),
			limit:   uint64(limits.ManagedObjects),
		}
	}
	if total > limits.CustodyBytes {
		return &fileSetCapacityError{
			element: fileSetCapacityCustodyBytes,
			have:    total,
			limit:   limits.CustodyBytes,
		}
	}
	return nil
}

func fileSetPayloadUnsupported(stage Stage) error {
	return classified(ErrUnsupported, stage, ReasonPayloadForm)
}

const (
	fileSetCapacityEntryCount     = "file-set entry count"
	fileSetCapacityManagedObjects = "file-set managed objects"
	fileSetCapacityCustodyBytes   = "file-set custody bytes"
)

type fileSetCapacityError struct {
	element string
	have    uint64
	limit   uint64
}

func (e *fileSetCapacityError) Error() string {
	return fmt.Sprintf(
		"publication state: %s/%s/%s: %s: %d exceeds %d",
		className(ErrLimit),
		StageInput,
		ReasonCapacity,
		e.element,
		e.have,
		e.limit,
	)
}

func (e *fileSetCapacityError) Unwrap() error {
	return classified(ErrLimit, StageInput, ReasonCapacity)
}

func NewFileSetCapacityError(element string, have, limit uint64) error {
	return &fileSetCapacityError{element: element, have: have, limit: limit}
}

func payloadBasename(payload []byte) string {
	digest := sha256.Sum256(payload)
	return hex.EncodeToString(digest[:]) + payloadSuffix
}

func payloadBasenameFromCID(encoded []byte) (string, error) {
	identifier, err := cid.Cast(encoded)
	if err != nil {
		return "", err
	}
	prefix := identifier.Prefix()
	if prefix.Version != 1 || prefix.Codec != cid.Raw || prefix.MhType != multihash.SHA2_256 || prefix.MhLength != 32 {
		return "", errors.New("unsupported blob CID")
	}
	decoded, err := multihash.Decode(identifier.Hash())
	if err != nil || len(decoded.Digest) != 32 {
		return "", errors.New("invalid blob CID")
	}
	return hex.EncodeToString(decoded.Digest) + payloadSuffix, nil
}

func readCustodyPayloadFD(fd int, blob publication.BlobReference, form PayloadForm) ([]byte, error) {
	data, err := readOwnedPayloadFD(fd, blob)
	if err != nil {
		return nil, err
	}
	if form == PayloadFormFileSet {
		return data, nil
	}
	if _, err := publication.DecodePayload(data, blob); err != nil {
		return nil, errCorruptPayloadObject
	}
	return data, nil
}

func readOwnedPayloadFD(fd int, blob publication.BlobReference) ([]byte, error) {
	var stat unix.Stat_t
	if err := unix.Fstat(fd, &stat); err != nil {
		return nil, err
	}
	if !ownedPayloadStatSafe(stat) || uint64(stat.Size) != blob.Size ||
		blob.Size > publication.MaxBlobBytes {
		return nil, errUnsafePayloadObject
	}
	length := int(blob.Size)
	data := make([]byte, length+1)
	offset := 0
	for offset < len(data) {
		count, err := unix.Pread(fd, data[offset:], int64(offset))
		if err != nil {
			if errors.Is(err, unix.EINTR) {
				continue
			}
			return nil, err
		}
		if count == 0 {
			break
		}
		offset += count
	}
	if offset != length {
		return nil, io.ErrUnexpectedEOF
	}
	data = data[:length]
	if err := publication.VerifyPayload(data, blob); err != nil {
		return nil, errCorruptPayloadObject
	}
	return data, nil
}

func validPayloadBasename(name string) bool {
	if !strings.HasSuffix(name, payloadSuffix) {
		return false
	}
	digest := strings.TrimSuffix(name, payloadSuffix)
	if len(digest) != 64 {
		return false
	}
	_, err := hex.DecodeString(digest)
	return err == nil && strings.ToLower(digest) == digest
}

func validatePayloadForCustody(payload []byte, blob publication.BlobReference, name string) error {
	if err := validateOwnedPayloadObject(payload, blob, name); err != nil {
		return err
	}
	if _, err := publication.DecodePayload(payload, blob); err != nil {
		return errInvalidPayloadInput
	}
	return nil
}

func validateFileSetEntryForCustody(payload []byte, blob publication.BlobReference, name string) error {
	return validateOwnedPayloadObject(payload, blob, name)
}

func validateOwnedPayloadObject(payload []byte, blob publication.BlobReference, name string) error {
	if len(payload) == 0 || uint64(len(payload)) > publication.MaxBlobBytes || blob.Size == 0 ||
		blob.Size > publication.MaxBlobBytes ||
		uint64(len(payload)) != blob.Size ||
		len(blob.CID) == 0 ||
		len(blob.CID) > publication.MaxCIDBytes ||
		len(name) != 64+len(payloadSuffix) {
		return errInvalidPayloadInput
	}
	canonicalName, err := payloadBasenameFromCID(blob.CID)
	if err != nil || !validPayloadBasename(name) || name != canonicalName || payloadBasename(payload) != canonicalName {
		return errInvalidPayloadInput
	}
	if err := publication.VerifyPayload(payload, blob); err != nil {
		return errInvalidPayloadInput
	}
	return nil
}

func ownedPayloadStatSafe(stat unix.Stat_t) bool {
	if stat.Mode&unix.S_IFMT != unix.S_IFREG || stat.Uid != uint32(os.Geteuid()) {
		return false
	}
	if stat.Mode&0o777 != 0o600 || stat.Mode&0o7000 != 0 || stat.Nlink != 1 {
		return false
	}
	return stat.Size > 0
}

const payloadDirectoryName = "payloads"

const payloadSuffix = ".payload"
