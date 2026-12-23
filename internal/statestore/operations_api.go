package statestore

import (
	"bytes"
	"context"
	"crypto/sha256"
	"database/sql"
	"encoding/binary"
	"encoding/hex"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"sort"

	"golang.org/x/sys/unix"

	"github.com/lamb-systems/dottie/internal/publication"
)

func validMode(mode Mode) bool {
	return mode == ModeFirstUse || mode == ModeAdvance || mode == ModeReplaceFloor
}

func scanRawValues(rows *sql.Rows, count int) ([]any, error) {
	values := make([]any, count)
	dest := make([]any, count)
	for i := range values {
		dest[i] = &values[i]
	}
	if err := rows.Scan(dest...); err != nil {
		return nil, err
	}
	return values, nil
}

func rawNullableBytes(value any) ([]byte, bool) {
	if value == nil {
		return nil, true
	}
	return rawBytes(value)
}

func validatePersistedFloor(floor Floor, binding Binding, databaseID [32]byte, limits Limits) error {
	if validateBinding(floor.Binding) != nil || !sameBinding(floor.Binding, binding) ||
		floor.DatabaseID != databaseID || !floorFieldsBounded(floor) {
		return errors.New("floor")
	}
	if floor.Provenance != ProvenanceFirst && floor.Provenance != ProvenanceReplace {
		return errors.New("floor")
	}
	if validateFloorPayload(floor) != nil {
		return errors.New("floor")
	}
	if sequence, err := publication.ParseSequenceKey(floor.SnapshotKey); err != nil || sequence != floor.Sequence {
		return errors.New("floor")
	}
	if validateContext(floor.SuppliedContext, binding, limits) != nil {
		return errors.New("floor")
	}
	return nil
}

func blobReference(raw []byte) publication.BlobReference {
	record, _ := publication.DecodeSnapshot(raw)
	blob, _ := record.SegmentBlob()
	return blob
}

func cloneFloor(floor Floor) Floor {
	out := floor
	out.AnchorCID = bytes.Clone(floor.AnchorCID)
	out.Binding = floor.Binding
	out.SuppliedContext = cloneContext(floor.SuppliedContext)
	out.Head = bytes.Clone(floor.Head)
	out.RecordCID = bytes.Clone(floor.RecordCID)
	out.Segments = cloneSegmentSummaries(floor.Segments)
	return out
}

func cloneReference(ref RecordReference) RecordReference {
	return RecordReference{Key: ref.Key, CID: bytes.Clone(ref.CID), Sequence: ref.Sequence}
}

func cloneReferences(refs []RecordReference) []RecordReference {
	out := make([]RecordReference, 0, len(refs))
	for _, ref := range refs {
		out = append(out, cloneReference(ref))
	}
	return out
}

func nullable(value []byte) any {
	if value == nil {
		return nil
	}
	return value
}

func mustCanonicalFloor(floor Floor) []byte { encoded, _ := encodeFloor(floor); return encoded }

func storedOrInputError(stage Stage, err error) error {
	if err != nil {
		return classified(ErrInvalid, StageInput, ReasonRecordSet)
	}
	return classified(ErrSchema, stage, ReasonCorrupt)
}

func advanceKeepsFloorLineage(next Floor, old *Floor) bool {
	return next.Generation == old.Generation && next.Provenance == old.Provenance &&
		bytes.Equal(next.AnchorCID, old.AnchorCID)
}

func replacementFloorShape(next Floor, old *Floor) bool {
	return next.Generation == old.Generation+1 && next.Provenance == ProvenanceReplace &&
		bytes.Equal(next.AnchorCID, next.RecordCID)
}

func floorFieldsBounded(floor Floor) bool {
	if floor.Revision == 0 || floor.Revision > publication.MaxSequence {
		return false
	}
	if floor.Generation == 0 || floor.Generation > publication.MaxSequence {
		return false
	}
	if len(floor.AnchorCID) == 0 || len(floor.RecordCID) == 0 ||
		len(floor.RecordCID) > publication.MaxCIDBytes {
		return false
	}
	if len(floor.Head) == 0 || len(floor.Head) > publication.MaxRecordBytes {
		return false
	}
	return len(floor.ObservationDigest) != 0
}

func eventLogicalBytes(body, digest, oldFloor, newFloor []byte, mode, reason, stop string) uint64 {
	return uint64(len(body) + len(digest) + len(oldFloor) + len(newFloor) + len(mode) + len(reason) + len(stop) + 8)
}

func cloneSnapshotBlocks(blocks []SnapshotBlock) []SnapshotBlock {
	out := make([]SnapshotBlock, len(blocks))
	for index, block := range blocks {
		out[index] = SnapshotBlock{Key: block.Key, Raw: bytes.Clone(block.Raw)}
	}
	return out
}

const vaultDirectoryNameBytes = 64

type BindingDirectory struct {
	Directory string
	Binding   Binding
}

func ReadBindingDirectories(root string) ([]BindingDirectory, error) {
	if !filepath.IsAbs(root) || filepath.Clean(root) != root {
		return nil, classified(ErrInvalid, StageInspect, ReasonBinding)
	}
	entries, err := os.ReadDir(root)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return nil, nil
		}
		return nil, classified(ErrStorage, StageInspect, ReasonIO)
	}
	directories := make([]BindingDirectory, 0, len(entries)+1)
	rootBinding, err := ReadBinding(root)
	switch {
	case err == nil:
		directories = append(directories, BindingDirectory{Directory: root, Binding: rootBinding})
	case bindingDirectoryAbsent(err):
	default:
		return nil, err
	}
	for _, entry := range entries {
		if !vaultDirectoryName(entry.Name()) {
			continue
		}
		directory := filepath.Join(root, entry.Name())
		if !entry.IsDir() {
			return nil, classified(ErrStorage, StageInspect, ReasonIO)
		}
		binding, err := ReadBinding(directory)
		if err != nil {
			if bindingDirectoryAbsent(err) {
				continue
			}
			return nil, err
		}
		directories = append(directories, BindingDirectory{Directory: directory, Binding: binding})
	}
	sort.Slice(directories, func(i, j int) bool {
		left, right := directories[i], directories[j]
		if compared := bytes.Compare(left.Binding.Vault[:], right.Binding.Vault[:]); compared != 0 {
			return compared < 0
		}
		return left.Directory < right.Directory
	})
	return directories, nil
}

func vaultDirectoryName(name string) bool {
	if len(name) != vaultDirectoryNameBytes {
		return false
	}
	for _, character := range name {
		if (character < '0' || character > '9') && (character < 'a' || character > 'f') {
			return false
		}
	}
	return true
}

func bindingDirectoryAbsent(err error) bool {
	var storeError *Error
	return errors.As(err, &storeError) && storeError.Reason() == ReasonPositionAbsent
}

const (
	StageInspect         Stage  = "inspect"
	ReasonPositionAbsent Reason = "position_absent"
)

func ReadBinding(directory string) (Binding, error) {
	if !filepath.IsAbs(directory) || filepath.Clean(directory) != directory {
		return Binding{}, classified(ErrInvalid, StageInspect, ReasonBinding)
	}
	if _, err := os.Lstat(directory); err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return Binding{}, classified(ErrSchema, StageInspect, ReasonPositionAbsent)
		}
		return Binding{}, classified(ErrStorage, StageInspect, ReasonIO)
	}
	if err := checkPrivateDirectory(directory); err != nil {
		return Binding{}, classified(ErrStorage, StageInspect, ReasonIO)
	}
	databasePath := filepath.Join(directory, "publication.db")
	if _, err := os.Lstat(databasePath); err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return Binding{}, classified(ErrSchema, StageInspect, ReasonPositionAbsent)
		}
		return Binding{}, classified(ErrStorage, StageInspect, ReasonIO)
	}
	if err := preflightFile(databasePath); err != nil {
		return Binding{}, classified(ErrStorage, StageInspect, ReasonIO)
	}
	db, err := sql.Open("sqlite", dbImmutableDSN(databasePath))
	if err != nil {
		return Binding{}, classified(ErrStorage, StageInspect, ReasonIO)
	}
	defer func() { _ = db.Close() }()
	ctx := context.Background()
	raw, err := readValueBoundedInspection(ctx, db, "binding")
	if err != nil {
		return Binding{}, classified(ErrSchema, StageInspect, ReasonSchema)
	}
	var wire bindingWire
	if err := strictJSON(raw, &wire); err != nil {
		return Binding{}, classified(ErrSchema, StageInspect, ReasonSchema)
	}
	binding, err := bindingFromWire(wire)
	if err != nil || validateBinding(binding) != nil {
		return Binding{}, classified(ErrSchema, StageInspect, ReasonSchema)
	}
	return binding, nil
}

func readValueBoundedInspection(ctx context.Context, q queryer, key string) ([]byte, error) {
	var value any
	if err := q.QueryRowContext(ctx, "SELECT value FROM store_meta WHERE key=?", key).Scan(&value); err != nil {
		return nil, err
	}
	data, ok := rawBytes(value)
	if !ok || len(data) == 0 || len(data) > 16384 {
		return nil, errors.New("stored value")
	}
	return data, nil
}

// ErrProvisionalInstalledUndurable reports a store installed without confirmed durability.
var ErrProvisionalInstalledUndurable = errors.New(
	"the provisional store was installed but durability was not confirmed",
)

func ProvisionalDirectory(root string, binding Binding) (string, error) {
	if !filepath.IsAbs(root) || filepath.Clean(root) != root {
		return "", classified(ErrInvalid, StageOpen, ReasonBinding)
	}
	if err := validateBinding(binding); err != nil {
		return "", err
	}
	digest := sha256.New()
	writeProvisionalField(digest, []byte(binding.AccountDID))
	writeProvisionalField(digest, []byte(binding.Backend))
	writeProvisionalField(digest, []byte(binding.Repository))
	writeProvisionalField(digest, binding.Vault[:])
	writeProvisionalField(digest, []byte(binding.KeyLayout))
	return filepath.Join(root, "pending-"+hex.EncodeToString(digest.Sum(nil))), nil
}

func writeProvisionalField(digest interface{ Write([]byte) (int, error) }, value []byte) {
	var length [8]byte
	binary.BigEndian.PutUint64(length[:], uint64(len(value)))
	_, _ = digest.Write(length[:])
	_, _ = digest.Write(value)
}

func InstallProvisional(source, destination string, binding Binding) error {
	if !filepath.IsAbs(source) || filepath.Clean(source) != source ||
		!filepath.IsAbs(destination) || filepath.Clean(destination) != destination ||
		source == destination {
		return errors.New("provisional install paths are invalid")
	}
	stored, err := ReadBinding(source)
	if err != nil || stored != binding {
		return errors.New("provisional store binding does not match")
	}
	if _, err := os.Lstat(destination); !errors.Is(err, os.ErrNotExist) {
		return errors.New("provisional install destination already exists")
	}
	if err := unix.Renameat2(unix.AT_FDCWD, source, unix.AT_FDCWD, destination, unix.RENAME_NOREPLACE); err != nil {
		return err
	}
	for _, directory := range []string{filepath.Dir(source), filepath.Dir(destination)} {
		file, err := os.Open(directory)
		if err != nil {
			return err
		}
		syncErr := file.Sync()
		closeErr := file.Close()
		if syncErr != nil {
			return fmt.Errorf("%w: %v", ErrProvisionalInstalledUndurable, syncErr)
		}
		if closeErr != nil {
			return fmt.Errorf("%w: %v", ErrProvisionalInstalledUndurable, closeErr)
		}
	}
	return nil
}
