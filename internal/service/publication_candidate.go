package service

import (
	"bytes"
	"context"
	"encoding/hex"
	"errors"
	"fmt"
	"os"
	"path"
	"path/filepath"
	"reflect"
	"sort"
	"strings"

	"github.com/lamb-systems/dottie/internal/config"
	"github.com/lamb-systems/dottie/internal/ignore"
	"github.com/lamb-systems/dottie/internal/model"
	"github.com/lamb-systems/dottie/internal/publication"
	"github.com/lamb-systems/dottie/internal/publication/packed"
	"github.com/lamb-systems/dottie/internal/publicationstate"
	"github.com/lamb-systems/dottie/internal/remote/atproto"
	"github.com/lamb-systems/dottie/internal/source/files"
	"github.com/lamb-systems/dottie/internal/source/gnome/matrix"
	"github.com/lamb-systems/dottie/internal/syncengine"
)

var ErrPublicationCandidate = errors.New("publication candidate refused")

type PublicationCandidateRequest struct {
	Configuration  config.Config
	BaseSnapshot   model.Snapshot
	RemoteSnapshot model.Snapshot
	Carry          PublicationCarry
	PublicationID  [16]byte
}

func (coordinator *Coordinator) buildPublicationSnapshot(
	ctx context.Context,
	request PublicationCandidateRequest,
) (model.Snapshot, error) {
	if err := ctx.Err(); err != nil {
		return model.Snapshot{}, err
	}
	if request.PublicationID == ([16]byte{}) || len(request.Configuration.Targets) == 0 {
		return model.Snapshot{}, ErrPublicationCandidate
	}
	base := func(_ context.Context, target config.Target, _ model.Target) ([]model.Entry, syncengine.BaseStatus, []model.EntryKey, error) {
		entries, defined := publicationSnapshotTargetEntries(request.BaseSnapshot, target.ID)
		if !defined {
			return nil, syncengine.BaseMissing, nil, nil
		}
		return entries, syncengine.BaseKnown, nil, nil
	}
	remote := func(target config.Target) ([]model.Entry, []model.EntryKey) {
		entries, _ := publicationSnapshotTargetEntries(request.RemoteSnapshot, target.ID)
		return entries, nil
	}
	snapshot, _, err := coordinator.composePublicationSnapshot(ctx, request.Configuration, base, remote, nil)
	if err != nil {
		return model.Snapshot{}, err
	}
	return snapshot, nil
}

func publicationSnapshotTargetEntries(snapshot model.Snapshot, targetID string) ([]model.Entry, bool) {
	defined := false
	for _, target := range snapshot.Targets {
		if target.ID == targetID {
			defined = true
			break
		}
	}
	entries := make([]model.Entry, 0)
	for _, entry := range snapshot.Entries {
		if entry.TargetID != targetID {
			continue
		}
		defined = true
		entries = append(entries, entry)
	}
	if !defined {
		return nil, false
	}
	return entries, true
}

func buildPublicationMaterial(
	binding publicationstate.Binding,
	snapshot model.Snapshot,
	floor publicationstate.Floor,
	present bool,
	accepted PublicationAcceptedPaths,
	carry PublicationCarry,
	view publicationstate.SuppliedRepositoryView,
	publicationID [16]byte,
) (publicationstate.CandidateInput, MaterialWriteBatch, error) {
	candidate, err := encodePublicationCandidateWithCarry(
		binding, snapshot, floor, present, accepted, carry, publicationID,
	)
	if err != nil {
		return publicationstate.CandidateInput{}, MaterialWriteBatch{}, err
	}
	var captured *publicationstate.Floor
	if present {
		cloned := floor
		cloned.AnchorCID = bytes.Clone(floor.AnchorCID)
		cloned.Head = bytes.Clone(floor.Head)
		cloned.RecordCID = bytes.Clone(floor.RecordCID)
		cloned.Segments = cloneSegmentSummariesService(floor.Segments)
		cloned.SuppliedContext = cloneMaterialContext(floor.SuppliedContext)
		captured = &cloned
	}
	batch, err := newMaterialWriteBatch(binding, captured, view, candidate)
	if err != nil {
		return publicationstate.CandidateInput{}, MaterialWriteBatch{}, err
	}
	return candidate, batch, nil
}

func encodePublicationCandidateWithCarry(
	binding publicationstate.Binding,
	snapshot model.Snapshot,
	floor publicationstate.Floor,
	present bool,
	accepted PublicationAcceptedPaths,
	carry PublicationCarry,
	publicationID [16]byte,
) (publicationstate.CandidateInput, error) {
	var sequence uint64
	parent := []byte{}
	if present {
		sequence = floor.Sequence + 1
		parent = bytes.Clone(floor.RecordCID)
	}
	key, err := publication.SequenceKey(sequence)
	if err != nil {
		return publicationstate.CandidateInput{}, err
	}
	recordSegments, writeSegments, payloads, entries, err := candidateSegments(snapshot, accepted, carry)
	if err != nil {
		return publicationstate.CandidateInput{}, err
	}
	snapshotRecord, err := publication.EncodeSnapshot(publication.SnapshotRecord{
		SchemaVersion: publication.SchemaVersion, Vault: binding.Vault, PublicationID: publicationID,
		PublicationSeq: sequence, Parent: parent, Segments: recordSegments,
	})
	if err != nil {
		return publicationstate.CandidateInput{}, err
	}
	snapshotCID, err := publication.RecordCID(snapshotRecord)
	if err != nil {
		return publicationstate.CandidateInput{}, err
	}
	headRecord, err := publication.EncodeHead(publication.HeadRecord{
		SchemaVersion: publication.SchemaVersion, Vault: binding.Vault, PublicationSeq: sequence,
		SnapshotCID: snapshotCID,
	})
	if err != nil {
		return publicationstate.CandidateInput{}, err
	}
	return publicationstate.CandidateInput{
		SnapshotKey:    key,
		SnapshotRecord: snapshotRecord,
		HeadRecord:     headRecord,
		Segments:       writeSegments,
		Payloads:       payloads,
		Entries:        entries,
	}, nil
}

func cloneSegmentSummariesService(summaries []publicationstate.SegmentSummary) []publicationstate.SegmentSummary {
	cloned := make([]publicationstate.SegmentSummary, 0, len(summaries))
	for _, summary := range summaries {
		copied := publicationstate.SegmentSummary{
			TargetID: summary.TargetID, Form: summary.Form,
			BlobCID: bytes.Clone(summary.BlobCID), BlobSize: summary.BlobSize,
			Settings: summary.Settings,
		}
		for _, entry := range summary.Entries {
			copied.Entries = append(copied.Entries, publicationstate.PayloadEntryReference{
				Path: entry.Path, CID: bytes.Clone(entry.CID), Size: entry.Size,
			})
		}
		cloned = append(cloned, copied)
	}
	return cloned
}

type candidatePart struct {
	segment publication.SnapshotSegment
	write   publicationstate.CandidateSegment
	payload []byte
	entries []publication.PayloadEntry
}

func candidateSegments(
	snapshot model.Snapshot,
	accepted PublicationAcceptedPaths,
	carry PublicationCarry,
) ([]publication.SnapshotSegment, []publicationstate.CandidateSegment, [][]byte, []publication.PayloadEntry, error) {
	targets := append([]model.Target(nil), snapshot.Targets...)
	sort.Slice(targets, func(left, right int) bool { return targets[left].ID < targets[right].ID })
	parts := make([]candidatePart, 0, len(targets)+len(carry.Segments))
	for _, target := range targets {
		targetEntries := make([]model.Entry, 0, len(snapshot.Entries))
		for _, entry := range snapshot.Entries {
			if entry.TargetID == target.ID {
				targetEntries = append(targetEntries, entry)
			}
		}
		switch target.Source {
		case model.SourceGNOME:
			segment, err := settingsSegmentForTarget(target, targetEntries)
			if err != nil {
				return nil, nil, nil, nil, err
			}
			parts = append(parts, candidatePart{
				segment: segment,
				write: publicationstate.CandidateSegment{
					TargetID: target.ID, Form: publicationstate.PayloadFormSettings,
					SettingsDigest: publication.SettingsDigest(segment.Settings),
				},
			})
		case model.SourceFiles:
			segment, targetPayloads, ok := entriesSegmentForTarget(target, targetEntries)
			if ok && publicationTargetDropsAcceptedPath(accepted, target.ID, segment.Entries) {
				ok = false
			}
			if ok {
				references := make([]publicationstate.PayloadEntryReference, 0, len(segment.Entries))
				for _, entry := range segment.Entries {
					references = append(references, publicationstate.PayloadEntryReference{
						Path: entry.Path, CID: bytes.Clone(entry.Blob.CID), Size: entry.Size,
					})
				}
				parts = append(parts, candidatePart{
					segment: segment,
					write: publicationstate.CandidateSegment{
						TargetID: target.ID, Form: publicationstate.PayloadFormFileSet, Entries: references,
					},
					entries: targetPayloads,
				})
				continue
			}
			packedBlob, err := packed.PackTarget(snapshot, target.ID)
			if err != nil {
				return nil, nil, nil, nil, err
			}
			cid, err := publication.RawPayloadCID(packedBlob.Payload)
			if err != nil {
				return nil, nil, nil, nil, err
			}
			blob := publication.BlobReference{
				CID: cid, Size: uint64(len(packedBlob.Payload)), MIMEType: publication.SnapshotBlobMIMEType,
			}
			parts = append(parts, candidatePart{
				segment: publication.SnapshotSegment{
					Target: target, Form: publication.SegmentFormPacked, Blob: blob,
				},
				write: publicationstate.CandidateSegment{
					TargetID: target.ID, Form: publicationstate.PayloadFormPacked, Blob: &blob,
				},
				payload: packedBlob.Payload,
			})
		default:
			return nil, nil, nil, nil, publication.ErrInvalidRecord
		}
	}
	local := make(map[string]struct{}, len(snapshot.Targets))
	for _, target := range snapshot.Targets {
		local[target.ID] = struct{}{}
	}
	merged := make(map[string]struct{}, len(parts)+len(carry.Segments))
	for _, part := range parts {
		merged[part.segment.Target.ID] = struct{}{}
	}
	for _, segment := range carry.Segments {
		id := segment.Target.ID
		if _, ok := local[id]; ok {
			return nil, nil, nil, nil, ErrPublicationCarry
		}
		if _, ok := merged[id]; ok {
			return nil, nil, nil, nil, ErrPublicationCarry
		}
		merged[id] = struct{}{}
		part := candidatePart{segment: segment}
		switch segment.Form {
		case publication.SegmentFormPacked:
			blob := segment.Blob
			part.write = publicationstate.CandidateSegment{
				TargetID: id, Form: publicationstate.PayloadFormPacked, Blob: &blob,
			}
			part.payload = carry.Payloads[id]
		case publication.SegmentFormEntries:
			references := make([]publicationstate.PayloadEntryReference, 0, len(segment.Entries))
			for _, entry := range segment.Entries {
				references = append(references, publicationstate.PayloadEntryReference{
					Path: entry.Path, CID: bytes.Clone(entry.Blob.CID), Size: entry.Size,
				})
			}
			part.write = publicationstate.CandidateSegment{
				TargetID: id, Form: publicationstate.PayloadFormFileSet, Entries: references,
			}
			part.entries = carry.Entries[id]
		case publication.SegmentFormSettings:
			part.write = publicationstate.CandidateSegment{
				TargetID: id, Form: publicationstate.PayloadFormSettings,
				SettingsDigest: publication.SettingsDigest(segment.Settings),
			}
		default:
			return nil, nil, nil, nil, ErrPublicationCarry
		}
		parts = append(parts, part)
	}
	if len(parts) == 0 {
		return nil, nil, nil, nil, ErrPublicationCarry
	}
	sort.Slice(parts, func(left, right int) bool {
		return parts[left].segment.Target.ID < parts[right].segment.Target.ID
	})
	recordSegments := make([]publication.SnapshotSegment, 0, len(parts))
	writeSegments := make([]publicationstate.CandidateSegment, 0, len(parts))
	payloads := make([][]byte, 0, len(parts))
	entries := make([]publication.PayloadEntry, 0)
	for _, part := range parts {
		recordSegments = append(recordSegments, part.segment)
		writeSegments = append(writeSegments, part.write)
		payloads = append(payloads, part.payload)
		entries = append(entries, part.entries...)
	}
	return recordSegments, writeSegments, payloads, entries, nil
}

func settingsSegmentForTarget(target model.Target, entries []model.Entry) (publication.SnapshotSegment, error) {
	settings := make([]publication.SnapshotSetting, 0, len(entries))
	for _, entry := range entries {
		if entry.Setting == nil || entry.File != nil {
			return publication.SnapshotSegment{}, publication.ErrInvalidRecord
		}
		settings = append(settings, publication.SnapshotSetting{
			SchemaID: entry.Setting.SchemaID, Path: entry.Setting.Path, Key: entry.Setting.Key,
			State: entry.Setting.State, Value: entry.Setting.Value,
		})
	}
	sort.Slice(settings, func(left, right int) bool {
		if settings[left].SchemaID != settings[right].SchemaID {
			return settings[left].SchemaID < settings[right].SchemaID
		}
		if settings[left].Path != settings[right].Path {
			return settings[left].Path < settings[right].Path
		}
		return settings[left].Key < settings[right].Key
	})
	return publication.SnapshotSegment{Target: target, Form: publication.SegmentFormSettings, Settings: settings}, nil
}

func entriesSegmentForTarget(
	target model.Target,
	entries []model.Entry,
) (publication.SnapshotSegment, []publication.PayloadEntry, bool) {
	if target.Root == nil ||
		(target.Root.Kind != model.SelectionDirectory && target.Root.Kind != model.SelectionFile) {
		return publication.SnapshotSegment{}, nil, false
	}
	files := make([]model.Entry, 0, len(entries))
	directories := make([]string, 0, len(entries))
	for _, entry := range entries {
		if entry.Setting != nil || entry.File == nil {
			return publication.SnapshotSegment{}, nil, false
		}
		file := entry.File
		if file.State != model.FilePresent {
			return publication.SnapshotSegment{}, nil, false
		}
		if target.Root.Kind == model.SelectionFile && (file.Path != "." || file.Kind != model.FileRegular) {
			return publication.SnapshotSegment{}, nil, false
		}
		if file.Kind == model.FileDirectory {
			if file.Mode != fileSetProjectionDirectoryMode {
				return publication.SnapshotSegment{}, nil, false
			}
			directories = append(directories, file.Path)
			continue
		}
		if file.Kind != model.FileRegular || len(file.Content) == 0 {
			return publication.SnapshotSegment{}, nil, false
		}
		if file.Mode != 0o600 && file.Mode != 0o644 {
			return publication.SnapshotSegment{}, nil, false
		}
		files = append(files, entry)
	}
	if len(files) == 0 {
		return publication.SnapshotSegment{}, nil, false
	}
	if target.Root.Kind == model.SelectionFile && len(files) != 1 {
		return publication.SnapshotSegment{}, nil, false
	}
	candidate := publicationSnapshotPaths(files)
	for _, directory := range directories {
		if !publicationSnapshotHasDescendant(candidate, directory) {
			return publication.SnapshotSegment{}, nil, false
		}
	}
	projected := model.Snapshot{
		Version: model.SnapshotVersion,
		Targets: []model.Target{cloneSelectionTargetModel(target)},
		Entries: files,
	}
	snapshotEntries, err := fileSetSnapshotEntries(projected)
	if err != nil {
		return publication.SnapshotSegment{}, nil, false
	}
	payloads, err := fileSetPayloadEntries(projected, snapshotEntries)
	if err != nil {
		return publication.SnapshotSegment{}, nil, false
	}
	return publication.SnapshotSegment{
		Target: target, Form: publication.SegmentFormEntries, Entries: snapshotEntries,
	}, payloads, true
}

type PublicationSyncSnapshotRequest struct {
	Configuration  config.Config
	FloorSnapshot  model.Snapshot
	RemoteSnapshot model.Snapshot
	PublicationID  [16]byte
}

func (coordinator *Coordinator) ComposePublicationSyncSnapshot(
	ctx context.Context,
	request PublicationSyncSnapshotRequest,
) (model.Snapshot, error) {
	if err := ctx.Err(); err != nil {
		return model.Snapshot{}, err
	}
	if request.PublicationID == ([16]byte{}) || len(request.Configuration.Targets) == 0 {
		return model.Snapshot{}, ErrPublicationCandidate
	}
	base := func(_ context.Context, target config.Target, _ model.Target) ([]model.Entry, syncengine.BaseStatus, []model.EntryKey, error) {
		entries, defined := publicationSnapshotTargetEntries(request.RemoteSnapshot, target.ID)
		if !defined {
			return nil, syncengine.BaseMissing, nil, nil
		}
		return entries, syncengine.BaseKnown, nil, nil
	}
	remote := func(target config.Target) ([]model.Entry, []model.EntryKey) {
		entries, _ := publicationSnapshotTargetEntries(request.RemoteSnapshot, target.ID)
		return entries, nil
	}
	local := func(target config.Target, entries []model.Entry) []model.Entry {
		remoteEntries, named := publicationSnapshotTargetEntries(request.RemoteSnapshot, target.ID)
		if !named {
			return entries
		}
		floorEntries := []model.Entry(nil)
		if publicationSnapshotSameTarget(request.FloorSnapshot, request.RemoteSnapshot, target.ID) {
			floorEntries, _ = publicationSnapshotTargetEntries(request.FloorSnapshot, target.ID)
		}
		return publicationSyncPostPullEntries(floorEntries, remoteEntries, entries)
	}
	snapshot, _, err := coordinator.composePublicationSnapshotWithLocal(
		ctx,
		request.Configuration,
		base,
		remote,
		local,
		nil,
	)
	if err != nil {
		return model.Snapshot{}, err
	}
	return snapshot, nil
}

func publicationSyncPostPullEntries(floor, remote, local []model.Entry) []model.Entry {
	floorEntries := publicationSyncPresentEntries(floor)
	remoteEntries := publicationSyncPresentEntries(remote)
	present := make(map[model.EntryKey]struct{}, len(local))
	result := make([]model.Entry, 0, len(local)+len(remote))
	for _, entry := range local {
		key := entry.Identity()
		if _, seen := present[key]; seen {
			continue
		}
		if publicationSyncEntryChanged(floorEntries, remoteEntries, key) {
			continue
		}
		present[key] = struct{}{}
		result = append(result, entry)
	}
	for _, entry := range remote {
		key := entry.Identity()
		if _, seen := present[key]; seen {
			continue
		}
		if !publicationSyncEntryChanged(floorEntries, remoteEntries, key) {
			continue
		}
		present[key] = struct{}{}
		if applied, ok := publicationSyncAppliedEntry(entry); ok {
			result = append(result, applied)
		}
	}
	return result
}

func publicationSyncPresentEntries(entries []model.Entry) map[model.EntryKey]model.Entry {
	present := make(map[model.EntryKey]model.Entry, len(entries))
	for _, entry := range entries {
		if entry.File != nil && entry.File.State != model.FilePresent {
			continue
		}
		if entry.Setting != nil && entry.Setting.State != model.SettingPresent {
			continue
		}
		present[entry.Identity()] = entry
	}
	return present
}

func publicationSyncEntryChanged(floor, remote map[model.EntryKey]model.Entry, key model.EntryKey) bool {
	floorEntry, floorPresent := floor[key]
	remoteEntry, remotePresent := remote[key]
	if floorPresent != remotePresent {
		return true
	}
	if !floorPresent {
		return false
	}
	return !publicationSyncEntriesEqual(floorEntry, remoteEntry)
}

func publicationSyncEntriesEqual(left, right model.Entry) bool {
	if (left.File == nil) != (right.File == nil) || (left.Setting == nil) != (right.Setting == nil) {
		return false
	}
	if left.File != nil {
		l, r := left.File, right.File
		return l.Path == r.Path && l.State == r.State && l.Kind == r.Kind && l.Mode == r.Mode &&
			l.LinkTarget == r.LinkTarget &&
			bytes.Equal(l.Content, r.Content)
	}
	l, r := left.Setting, right.Setting
	if l.SchemaID != r.SchemaID || l.Path != r.Path || l.Key != r.Key || l.State != r.State {
		return false
	}
	if (l.Value == nil) != (r.Value == nil) {
		return false
	}
	return l.Value == nil || (l.Value.Type == r.Value.Type && l.Value.Text == r.Value.Text)
}

func publicationSyncAppliedEntry(entry model.Entry) (model.Entry, bool) {
	if entry.File != nil {
		if entry.File.State != model.FilePresent || entry.File.Kind != model.FileRegular {
			return model.Entry{}, false
		}
		return model.Entry{TargetID: entry.TargetID, File: &model.FileEntry{
			Path: entry.File.Path, State: model.FilePresent, Kind: model.FileRegular,
			Content: append([]byte(nil), entry.File.Content...), Mode: entry.File.Mode,
		}}, true
	}
	if entry.Setting != nil && entry.Setting.State == model.SettingPresent {
		clone := model.Entry{TargetID: entry.TargetID, Setting: &model.SettingEntry{
			SchemaID: entry.Setting.SchemaID,
			Path:     entry.Setting.Path,
			Key:      entry.Setting.Key,
			State:    entry.Setting.State,
		}}
		if entry.Setting.Value != nil {
			clone.Setting.Value = &model.VariantValue{Type: entry.Setting.Value.Type, Text: entry.Setting.Value.Text}
		}
		return clone, true
	}
	return model.Entry{}, false
}

var ErrPublicationRebind = errors.New("publication target rebind refused")

type PublicationRebindError struct {
	TargetID string
	Accepted model.Target
	Proposed model.Target
}

func (e *PublicationRebindError) Error() string {
	return "publication rebind refused: target " + e.TargetID + " was accepted at " +
		publicationPortableSelector(e.Accepted) + " and is configured at " +
		publicationPortableSelector(e.Proposed) + "; a machine that moves a target re-adopts it"
}

func (e *PublicationRebindError) Is(target error) bool { return target == ErrPublicationRebind }

func publicationPortableSelector(target model.Target) string {
	if target.Root == nil {
		return target.ID + " without a root"
	}
	return string(target.Root.Base) + ":" + target.Root.Path + " (" + string(target.Root.Kind) + ")"
}

func publicationTargetByID(targets []model.Target, targetID string) (model.Target, bool) {
	for _, target := range targets {
		if target.ID == targetID {
			return target, true
		}
	}
	return model.Target{}, false
}

func publicationRebindRefusal(accepted, proposed []model.Target) error {
	for _, target := range proposed {
		if target.Root == nil || target.Source != model.SourceFiles {
			continue
		}
		existing, ok := publicationTargetByID(accepted, target.ID)
		if !ok || reflect.DeepEqual(existing, target) {
			continue
		}
		return &PublicationRebindError{TargetID: target.ID, Accepted: existing, Proposed: target}
	}
	return nil
}

type PublicationAccepted struct {
	FloorCID []byte
	Targets  []model.Target
	Paths    PublicationAcceptedPaths
}

type PublicationAcceptedPaths map[string]map[string]struct{}

func publicationAcceptedPathsOfSnapshot(snapshot model.Snapshot) PublicationAcceptedPaths {
	if len(snapshot.Targets) == 0 {
		return nil
	}
	kinds := make(map[string]model.FileRoot, len(snapshot.Targets))
	for _, target := range snapshot.Targets {
		if target.Root != nil {
			kinds[target.ID] = *target.Root
		}
	}
	paths := make(PublicationAcceptedPaths, len(snapshot.Targets))
	for _, entry := range snapshot.Entries {
		if entry.File == nil || entry.File.State != model.FilePresent || entry.File.Kind != model.FileRegular {
			continue
		}
		recordPath := entry.File.Path
		if root, ok := kinds[entry.TargetID]; ok && root.Kind == model.SelectionFile && recordPath == "." {
			recordPath = filepath.Base(root.Path)
		}
		target := paths[entry.TargetID]
		if target == nil {
			target = make(map[string]struct{})
			paths[entry.TargetID] = target
		}
		target[recordPath] = struct{}{}
	}
	return paths
}

func publicationAcceptedPathsAs(paths PublicationAcceptedPaths, targetID string) PublicationAcceptedPaths {
	if len(paths) != 1 || targetID == "" {
		return paths
	}
	if _, ok := paths[targetID]; ok {
		return paths
	}
	for _, present := range paths {
		return PublicationAcceptedPaths{targetID: present}
	}
	return paths
}

func publicationAcceptedSnapshotOfMaterial(
	material publicationstate.AcceptedMaterial,
) (model.Snapshot, error) {
	record, err := publication.DecodeSnapshot(material.SnapshotRecord)
	if err != nil {
		return model.Snapshot{}, err
	}
	return acceptedSnapshotFromSegments(record, material)
}

func publicationAcceptedOfSnapshot(
	floorCID []byte,
	snapshot model.Snapshot,
) *PublicationAccepted {
	return &PublicationAccepted{
		FloorCID: bytes.Clone(floorCID),
		Targets:  snapshot.Targets,
		Paths:    publicationAcceptedPathsOfSnapshot(snapshot),
	}
}

func publicationTargetDropsAcceptedPath(
	accepted PublicationAcceptedPaths,
	targetID string,
	entries []publication.SnapshotEntry,
) bool {
	present := make(map[string]struct{}, len(entries))
	for _, entry := range entries {
		present[entry.Path] = struct{}{}
	}
	for path := range accepted[targetID] {
		if _, ok := present[path]; !ok {
			return true
		}
	}
	return false
}

func publicationSnapshotSameTarget(left, right model.Snapshot, targetID string) bool {
	leftTarget, ok := publicationApplyPublishedTarget(left, targetID)
	if !ok {
		return false
	}
	rightTarget, ok := publicationApplyPublishedTarget(right, targetID)
	if !ok {
		return false
	}
	return reflect.DeepEqual(leftTarget, rightTarget)
}

type publicationCapture struct {
	observations []model.Observation
	complete     bool
}

const (
	publicationCaptureStage publicationReconciliationStage = "capture"

	publicationCaptureReasonInput    publicationReconciliationReason = "request_invalid"
	publicationCaptureReasonBounds   publicationReconciliationReason = "bounds_exceeded"
	publicationCaptureReasonProvider publicationReconciliationReason = "provider_invalid"
	publicationCaptureReasonRoot     publicationReconciliationReason = "root_changed"
	publicationCaptureReasonCanceled publicationReconciliationReason = "canceled"
)

func capturePublicationFiles(ctx context.Context, selection publicationSelection) (publicationCapture, error) {
	if ctx == nil || !validPublicationFileSelection(selection) {
		return publicationCapture{}, publicationCaptureFailure(ctx, publicationCaptureReasonInput, nil)
	}
	if err := ctx.Err(); err != nil {
		return publicationCapture{}, publicationCaptureFailure(ctx, publicationCaptureReasonCanceled, err)
	}
	matcher, err := ignore.Compile(selection.excludes)
	if err != nil {
		return publicationCapture{}, publicationCaptureFailure(ctx, publicationCaptureReasonInput, nil)
	}
	if !publicationCaptureAnchorMatches(selection) {
		return publicationCapture{}, publicationCaptureFailure(ctx, publicationCaptureReasonRoot, nil)
	}
	if selection.provisioningMissingRoot() {
		return publicationCapture{complete: true}, nil
	}

	var result files.Result
	callbackUsed := true
	singleFileDotExcluded := publicationFilePathExcluded(selection.target.Root.Kind, matcher, ".")
	if selection.target.Root.Kind == model.SelectionFile && singleFileDotExcluded {
		callbackUsed = false
	} else {
		target := cloneSelectionTarget(selection.target)
		result, err = selection.context.files.Capture(ctx, target, selection.resolvedPath)
		if err != nil {
			return publicationCapture{}, publicationCaptureFailure(ctx, publicationCaptureReasonProvider, err)
		}
	}
	if err := ctx.Err(); err != nil {
		return publicationCapture{}, publicationCaptureFailure(ctx, publicationCaptureReasonCanceled, err)
	}
	if !publicationCaptureAnchorMatches(selection) {
		return publicationCapture{}, publicationCaptureFailure(ctx, publicationCaptureReasonRoot, nil)
	}
	adapted, reason := adaptPublicationFileCapture(selection, matcher, result, callbackUsed)
	if reason != "" {
		return publicationCapture{}, publicationCaptureFailure(ctx, reason, nil)
	}
	if err := ctx.Err(); err != nil {
		return publicationCapture{}, publicationCaptureFailure(ctx, publicationCaptureReasonCanceled, err)
	}
	return adapted, nil
}

func validPublicationFileSelection(selection publicationSelection) bool {
	if selection.context == nil || selection.context.affinity == nil || selection.context.files == nil ||
		!validPublicationContextPaths(selection.context.paths) ||
		selection.target.Source != model.SourceFiles ||
		selection.target.Root == nil ||
		selection.anchorInfo == nil {
		return false
	}
	portable, err := selection.target.Model()
	if err != nil || !reflect.DeepEqual(portable, selection.portable) || portable.Validate() != nil {
		return false
	}
	if !samePublicationStrings(selection.target.Root.Exclude, selection.excludes) {
		return false
	}
	if !filepath.IsAbs(selection.resolvedPath) || !filepath.IsAbs(selection.anchorPath) {
		return false
	}
	switch selection.target.Root.Kind {
	case model.SelectionDirectory:
		return selection.anchorName == "" && publicationPathWithin(selection.anchorPath, selection.resolvedPath)
	case model.SelectionFile:
		return selection.anchorName != "" && selection.anchorName != "." && selection.anchorName != ".." &&
			selection.anchorName == filepath.Base(selection.resolvedPath) &&
			publicationPathWithin(selection.anchorPath, filepath.Dir(selection.resolvedPath))
	default:
		return false
	}
}

func samePublicationStrings(left, right []string) bool {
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

func publicationCaptureAnchorMatches(selection publicationSelection) bool {
	anchorInfo, err := os.Lstat(selection.anchorPath)
	if err != nil || anchorInfo.Mode()&os.ModeSymlink != 0 || !anchorInfo.IsDir() ||
		!os.SameFile(selection.anchorInfo, anchorInfo) {
		return false
	}
	if config.CheckAddition(config.Default(), selection.context.paths, selection.target) != nil {
		return false
	}
	resolvedPath, anchorPath, anchorName, currentInfo, _, err := resolvePublicationFileAnchor(
		selection.target,
		selection.context.paths,
		selection.context.provisioning,
	)
	if err != nil || resolvedPath != selection.resolvedPath || anchorPath != selection.anchorPath ||
		anchorName != selection.anchorName ||
		!os.SameFile(selection.anchorInfo, currentInfo) {
		return false
	}
	finalInfo, err := os.Lstat(selection.anchorPath)
	return err == nil && finalInfo.Mode()&os.ModeSymlink == 0 && finalInfo.IsDir() &&
		os.SameFile(selection.anchorInfo, finalInfo)
}

func adaptPublicationFileCapture(
	selection publicationSelection,
	matcher ignore.Matcher,
	result files.Result,
	callbackUsed bool,
) (publicationCapture, publicationReconciliationReason) {
	budget := files.DefaultBudget()
	if len(result.Observations) > budget.MaxEntries ||
		len(result.Skipped) > budget.MaxEntries-len(result.Observations) {
		return publicationCapture{}, publicationCaptureReasonBounds
	}

	var totalBytes int64
	for _, observation := range result.Observations {
		path := observation.Identity.FilePath
		if observation.Identity.Source == model.SourceFiles &&
			(len(path) > model.MaxRelativePathBytes || !publicationCapturePathDepthWithin(path, budget.MaxDepth)) {
			return publicationCapture{}, publicationCaptureReasonBounds
		}
		if observation.Entry != nil && observation.Entry.File != nil &&
			observation.Entry.File.Kind == model.FileRegular {
			size := len(observation.Entry.File.Content)
			if size > budget.MaxFileBytes || int64(size) > int64(budget.MaxTotalBytes)-totalBytes {
				return publicationCapture{}, publicationCaptureReasonBounds
			}
			totalBytes += int64(size)
		}
	}
	for _, skip := range result.Skipped {
		if len(skip.Path) > model.MaxRelativePathBytes ||
			!publicationCapturePathDepthWithin(skip.Path, budget.MaxDepth) {
			return publicationCapture{}, publicationCaptureReasonBounds
		}
	}

	seen := make(map[string]struct{}, len(result.Observations)+len(result.Skipped))
	nonDirectories := make(map[string]struct{}, len(result.Observations)+len(result.Skipped))
	paths := make([]string, 0, len(result.Observations)+len(result.Skipped))
	for _, observation := range result.Observations {
		if !validPublicationFileObservation(selection, observation) {
			return publicationCapture{}, publicationCaptureReasonProvider
		}
		path := observation.Identity.FilePath
		if _, duplicate := seen[path]; duplicate {
			return publicationCapture{}, publicationCaptureReasonProvider
		}
		seen[path] = struct{}{}
		paths = append(paths, path)
		if observation.State == model.ObservationPresent && observation.Entry.File.Kind != model.FileDirectory {
			nonDirectories[path] = struct{}{}
		}
	}
	for _, skip := range result.Skipped {
		key := model.EntryKey{TargetID: selection.target.ID, Source: model.SourceFiles, FilePath: skip.Path}
		if key.Validate() != nil || !publicationCapturePathAllowed(selection, skip.Path) {
			return publicationCapture{}, publicationCaptureReasonProvider
		}
		if _, duplicate := seen[skip.Path]; duplicate {
			return publicationCapture{}, publicationCaptureReasonProvider
		}
		seen[skip.Path] = struct{}{}
		paths = append(paths, skip.Path)
		switch skip.Reason {
		case files.SkipExcluded:
			if selection.target.Root.Kind == model.SelectionDirectory && skip.Path == "." {
				return publicationCapture{}, publicationCaptureReasonProvider
			}
			if !publicationFilePathExcluded(selection.target.Root.Kind, matcher, skip.Path) {
				return publicationCapture{}, publicationCaptureReasonProvider
			}
		case files.SkipSpecialFile, files.SkipExternalLink, files.SkipSymlink:
			if skip.Path != "." {
				nonDirectories[skip.Path] = struct{}{}
			}
		default:
			return publicationCapture{}, publicationCaptureReasonProvider
		}
	}
	for _, path := range paths {
		for parent := publicationCaptureParent(path); parent != "."; parent = publicationCaptureParent(parent) {
			if _, exists := nonDirectories[parent]; exists {
				return publicationCapture{}, publicationCaptureReasonProvider
			}
		}
	}

	byPath := make(map[string]model.Observation, len(paths))
	complete := true
	for _, observation := range result.Observations {
		path := observation.Identity.FilePath
		if observation.State == model.ObservationUnknown && path == "." {
			byPath[path] = model.Observation{State: model.ObservationUnknown, Identity: observation.Identity}
			complete = false
			continue
		}
		if publicationFilePathExcluded(selection.target.Root.Kind, matcher, path) {
			continue
		}
		if observation.State == model.ObservationUnknown {
			byPath[path] = model.Observation{State: model.ObservationUnknown, Identity: observation.Identity}
			complete = false
			continue
		}
		file := observation.Entry.File
		if file.Kind == model.FileSymlink {
			parent := publicationCaptureParent(path)
			if _, external := files.LexicalResolve(parent, file.LinkTarget); external {
				byPath[path] = model.Observation{State: model.ObservationUnknown, Identity: observation.Identity}
				complete = false
				continue
			}
		}
		byPath[path] = clonePublicationCaptureObservation(observation)
	}
	for _, skip := range result.Skipped {
		if skip.Reason == files.SkipExcluded {
			continue
		}
		if skip.Path != "." && publicationFilePathExcluded(selection.target.Root.Kind, matcher, skip.Path) {
			continue
		}
		identity := model.EntryKey{TargetID: selection.target.ID, Source: model.SourceFiles, FilePath: skip.Path}
		byPath[skip.Path] = model.Observation{State: model.ObservationUnknown, Identity: identity}
		complete = false
	}
	if singleFileTargetObservedNothing(selection, callbackUsed, result) {
		identity := model.EntryKey{TargetID: selection.target.ID, Source: model.SourceFiles, FilePath: "."}
		byPath["."] = model.Observation{State: model.ObservationUnknown, Identity: identity}
		complete = false
	}

	observations := make([]model.Observation, 0, len(byPath))
	for _, observation := range byPath {
		observations = append(observations, observation)
	}
	sort.Slice(observations, func(left, right int) bool {
		return publicationCapturePathLess(observations[left].Identity.FilePath, observations[right].Identity.FilePath)
	})
	return publicationCapture{observations: observations, complete: complete}, publicationReconciliationReason("")
}

func validPublicationFileObservation(selection publicationSelection, observation model.Observation) bool {
	if observation.Identity.TargetID != selection.target.ID || observation.Identity.Source != model.SourceFiles ||
		observation.Identity.Validate() != nil ||
		observation.Validate() != nil {
		return false
	}
	if !publicationCapturePathAllowed(selection, observation.Identity.FilePath) {
		return false
	}
	switch observation.State {
	case model.ObservationUnknown:
		return observation.Entry == nil
	case model.ObservationPresent:
		if observation.Entry == nil || observation.Entry.File == nil || observation.Entry.Setting != nil {
			return false
		}
		file := observation.Entry.File
		if file.State != model.FilePresent {
			return false
		}
		if selection.target.Root.Kind == model.SelectionFile {
			return file.Path == "." && file.Kind == model.FileRegular
		}
		return file.Path != "."
	default:
		return false
	}
}

func publicationCapturePathAllowed(selection publicationSelection, path string) bool {
	key := model.EntryKey{TargetID: selection.target.ID, Source: model.SourceFiles, FilePath: path}
	if key.Validate() != nil {
		return false
	}
	if selection.target.Root.Kind == model.SelectionFile {
		return path == "."
	}
	return selection.target.Root.Kind == model.SelectionDirectory
}

func publicationCapturePathDepthWithin(path string, maximum int) bool {
	if path == "." || path == "" {
		return true
	}
	return strings.Count(path, "/")+1 <= maximum
}

func publicationCaptureParent(path string) string {
	before, _, ok := strings.CutLast(path, "/")
	if !ok {
		return "."
	}
	return before
}

func publicationFilePathExcluded(kind model.SelectionKind, matcher ignore.Matcher, path string) bool {
	switch kind {
	case model.SelectionDirectory:
		if path == "." {
			return false
		}
	case model.SelectionFile:
		if path == "." {
			_, excluded := matcher.Exclude(path)
			return excluded
		}
	default:
		return true
	}
	for candidate := path; candidate != "."; candidate = publicationCaptureParent(candidate) {
		if _, excluded := matcher.Exclude(candidate); excluded {
			return true
		}
	}
	return false
}

func publicationCapturePathLess(left, right string) bool {
	leftDepth := publicationCapturePathDepth(left)
	rightDepth := publicationCapturePathDepth(right)
	if leftDepth != rightDepth {
		return leftDepth < rightDepth
	}
	return left < right
}

func publicationCapturePathDepth(path string) int {
	if path == "." {
		return 0
	}
	return strings.Count(path, "/") + 1
}

func clonePublicationCaptureObservation(observation model.Observation) model.Observation {
	out := observation
	if observation.Entry != nil {
		entry := *observation.Entry
		if observation.Entry.File != nil {
			file := *observation.Entry.File
			file.Content = bytes.Clone(observation.Entry.File.Content)
			entry.File = &file
		}
		out.Entry = &entry
	}
	return out
}

func publicationCaptureFailure(ctx context.Context, reason publicationReconciliationReason, cause error) error {
	if ctx != nil && ctx.Err() != nil {
		reason = publicationCaptureReasonCanceled
	}
	return publicationReconciliationFailure(ctx, publicationCaptureStage, reason, cause)
}

func singleFileTargetObservedNothing(
	selection publicationSelection,
	callbackUsed bool,
	result files.Result,
) bool {
	if selection.target.Root.Kind != model.SelectionFile || !callbackUsed {
		return false
	}
	return len(result.Observations) == 0 && len(result.Skipped) == 0
}

func (selection publicationSelection) provisioningMissingRoot() bool {
	if selection.context == nil || !selection.context.provisioning || selection.target.Root == nil {
		return false
	}
	_, err := os.Lstat(selection.resolvedPath)
	return errors.Is(err, os.ErrNotExist)
}

type publicationProjection struct {
	entries   []model.Entry
	untracked []model.EntryKey
}

const publicationProjectionMaxTargets = 20000

const (
	publicationProjectionStage publicationReconciliationStage = "projection"

	publicationProjectionReasonInput     publicationReconciliationReason = "request_invalid"
	publicationProjectionReasonBounds    publicationReconciliationReason = "bounds_exceeded"
	publicationProjectionReasonSnapshot  publicationReconciliationReason = "snapshot_invalid"
	publicationProjectionReasonSelection publicationReconciliationReason = "selection_mismatch"
)

func projectPublicationSnapshot(
	selection publicationSelection,
	snapshot model.Snapshot,
) (publicationProjection, error) {
	if !publicationProjectionWithinBounds(snapshot) {
		return publicationProjection{}, publicationProjectionFailure(publicationProjectionReasonBounds)
	}
	if snapshot.Validate() != nil {
		return publicationProjection{}, publicationProjectionFailure(publicationProjectionReasonSnapshot)
	}

	var validSelection bool
	switch selection.portable.Source {
	case model.SourceFiles:
		validSelection = validPublicationFileSelection(selection)
	case model.SourceGNOME:
		validSelection = validPublicationProjectionGNOMESelection(selection)
	}
	if !validSelection {
		return publicationProjection{}, publicationProjectionFailure(publicationProjectionReasonInput)
	}

	var selected *model.Target
	for index := range snapshot.Targets {
		if snapshot.Targets[index].ID == selection.portable.ID {
			selected = &snapshot.Targets[index]
			break
		}
	}
	if selected == nil || !reflect.DeepEqual(*selected, selection.portable) {
		return publicationProjection{}, publicationProjectionFailure(publicationProjectionReasonSelection)
	}

	switch selection.portable.Source {
	case model.SourceFiles:
		return projectPublicationFileEntries(selection, snapshot)
	case model.SourceGNOME:
		return projectPublicationGNOMEEntries(selection, snapshot)
	default:
		return publicationProjection{}, publicationProjectionFailure(publicationProjectionReasonInput)
	}
}

func projectPublicationFileEntries(
	selection publicationSelection,
	snapshot model.Snapshot,
) (publicationProjection, error) {
	matcher, err := ignore.Compile(selection.excludes)
	if err != nil {
		return publicationProjection{}, publicationProjectionFailure(publicationProjectionReasonInput)
	}

	projection := publicationProjection{entries: make([]model.Entry, 0), untracked: make([]model.EntryKey, 0)}
	for _, entry := range snapshot.Entries {
		if entry.TargetID != selection.portable.ID {
			continue
		}
		file := entry.File
		path := file.Path
		kind := selection.portable.Root.Kind
		if kind == model.SelectionDirectory && path == "." {
			return publicationProjection{}, publicationProjectionFailure(publicationProjectionReasonSnapshot)
		}
		if kind == model.SelectionFile {
			if path != "." || file.State == model.FilePresent && file.Kind != model.FileRegular {
				return publicationProjection{}, publicationProjectionFailure(publicationProjectionReasonSnapshot)
			}
		}
		if publicationFilePathExcluded(kind, matcher, path) {
			continue
		}
		if file.State == model.FilePresent && file.Kind == model.FileSymlink {
			parent := publicationCaptureParent(path)
			if _, external := files.LexicalResolve(parent, file.LinkTarget); external {
				return publicationProjection{}, publicationProjectionFailure(publicationProjectionReasonSnapshot)
			}
		}
		projection.entries = append(projection.entries, clonePublicationProjectionEntry(entry))
	}
	sort.Slice(projection.entries, func(left, right int) bool {
		return publicationProjectionEntryLess(projection.entries[left], projection.entries[right])
	})
	return projection, nil
}

func validPublicationProjectionGNOMESelection(selection publicationSelection) bool {
	if !validPublicationGNOMESelection(selection) {
		return false
	}
	policy := selection.target.GNOMEPolicy
	if policy.Approval != config.GNOMEApprovalApproved || policy.MatrixVersion != matrix.Version {
		return false
	}
	keys, err := matrix.SelectCategories(policy.Categories)
	if err != nil || len(keys) == 0 || len(keys) > matrix.MaxKeys {
		return false
	}
	digest, err := matrix.KeySetDigest(keys)
	if err != nil || hex.EncodeToString(digest[:]) != policy.KeyDigest {
		return false
	}
	refs, ok := publicationGNOMESelectedRefs(selection)
	if !ok || len(refs) != len(keys) {
		return false
	}

	type schemaSetting struct {
		schema string
		key    string
	}
	multiplicity := make(map[schemaSetting]int, len(keys))
	for _, key := range keys {
		identity := schemaSetting{schema: key.SchemaID, key: key.Key}
		multiplicity[identity]++
	}
	for _, ref := range refs {
		identity := schemaSetting{schema: ref.SchemaID, key: ref.Key}
		if multiplicity[identity] == 0 {
			return false
		}
		multiplicity[identity]--
	}
	for _, count := range multiplicity {
		if count != 0 {
			return false
		}
	}
	return true
}

func projectPublicationGNOMEEntries(
	selection publicationSelection,
	snapshot model.Snapshot,
) (publicationProjection, error) {
	refs, ok := publicationGNOMESelectedRefs(selection)
	if !ok || len(refs) > matrix.MaxKeys {
		return publicationProjection{}, publicationProjectionFailure(publicationProjectionReasonInput)
	}
	approved := make(map[model.EntryKey]struct{}, len(refs))
	for _, ref := range refs {
		approved[model.EntryKey{TargetID: selection.portable.ID, Source: model.SourceGNOME, SchemaID: ref.SchemaID, SettingsPath: ref.Path, SettingKey: ref.Key}] = struct{}{}
	}

	projection := publicationProjection{entries: make([]model.Entry, 0), untracked: make([]model.EntryKey, 0)}
	for _, entry := range snapshot.Entries {
		if entry.TargetID != selection.portable.ID {
			continue
		}
		key := entry.Identity()
		if _, ok := approved[key]; !ok {
			projection.untracked = append(projection.untracked, clonePublicationProjectionKey(key))
			continue
		}
		projection.entries = append(projection.entries, clonePublicationProjectionEntry(entry))
	}
	sort.Slice(projection.entries, func(left, right int) bool {
		return publicationProjectionEntryLess(projection.entries[left], projection.entries[right])
	})
	sort.Slice(projection.untracked, func(left, right int) bool {
		return publicationProjectionKeyLess(projection.untracked[left], projection.untracked[right])
	})
	return projection, nil
}

func publicationProjectionWithinBounds(snapshot model.Snapshot) bool {
	limits := packed.DefaultPackedLimits()
	fileBudget := files.DefaultBudget()
	if len(snapshot.Entries) > limits.MaxEntries || len(snapshot.Targets) > publicationProjectionMaxTargets {
		return false
	}

	var metadataBytes int64
	addMetadata := func(value string) bool {
		remaining := limits.MaxManifestBytes - metadataBytes
		if remaining < 0 || int64(len(value)) > remaining {
			return false
		}
		metadataBytes += int64(len(value))
		return true
	}
	for _, target := range snapshot.Targets {
		if len(target.ID) > model.MaxTargetIDBytes || len(target.Source) > len(string(model.SourceFiles)) ||
			!addMetadata(target.ID) ||
			!addMetadata(string(target.Source)) {
			return false
		}
		if target.Root == nil {
			continue
		}
		if len(target.Root.Base) > len(string(model.RootXDGConfig)) ||
			len(target.Root.Path) > model.MaxRelativePathBytes ||
			len(target.Root.Kind) > len(string(model.SelectionDirectory)) ||
			!addMetadata(string(target.Root.Base)) ||
			!addMetadata(target.Root.Path) ||
			!addMetadata(string(target.Root.Kind)) {
			return false
		}
	}

	var fileBytes int64
	for _, entry := range snapshot.Entries {
		if len(entry.TargetID) > model.MaxTargetIDBytes || !addMetadata(entry.TargetID) {
			return false
		}
		if entry.File != nil {
			file := entry.File
			if len(file.Path) > model.MaxRelativePathBytes ||
				!publicationProjectionDepthWithin(file.Path, limits.MaxDepth) ||
				len(file.LinkTarget) > model.MaxSymlinkTargetBytes ||
				len(file.State) > len(string(model.FileDeleted)) ||
				len(file.Kind) > len(string(model.FileDirectory)) {
				return false
			}
			if !addMetadata(file.Path) || !addMetadata(string(file.State)) || !addMetadata(string(file.Kind)) ||
				!addMetadata(file.LinkTarget) {
				return false
			}
			contentBytes := int64(len(file.Content))
			if contentBytes > int64(fileBudget.MaxFileBytes) ||
				contentBytes > int64(fileBudget.MaxTotalBytes)-fileBytes {
				return false
			}
			fileBytes += contentBytes
		}
		if entry.Setting != nil {
			setting := entry.Setting
			if len(setting.SchemaID) > model.MaxSettingSchemaIDBytes ||
				len(setting.Path) > model.MaxRelativePathBytes ||
				!publicationProjectionSettingDepthWithin(setting.Path, limits.MaxDepth) ||
				len(setting.Key) > model.MaxSettingKeyBytes ||
				len(setting.State) > len(string(model.SettingPresent)) {
				return false
			}
			if !addMetadata(setting.SchemaID) || !addMetadata(setting.Path) || !addMetadata(setting.Key) ||
				!addMetadata(string(setting.State)) {
				return false
			}
			if setting.Value != nil {
				if len(setting.Value.Type) > model.MaxVariantTypeBytes ||
					len(setting.Value.Text) > model.MaxVariantTextBytes ||
					!addMetadata(setting.Value.Type) ||
					!addMetadata(setting.Value.Text) {
					return false
				}
			}
		}
	}
	return true
}

func publicationProjectionDepthWithin(path string, maximum int) bool {
	if path == "." {
		return true
	}
	return strings.Count(path, "/")+1 <= maximum
}

func publicationProjectionSettingDepthWithin(path string, maximum int) bool {
	components := strings.Trim(path, "/")
	if components == "" {
		return true
	}
	return strings.Count(components, "/")+1 <= maximum
}

func clonePublicationProjectionEntry(entry model.Entry) model.Entry {
	out := entry
	out.TargetID = strings.Clone(entry.TargetID)
	if entry.File != nil {
		file := *entry.File
		file.Path = strings.Clone(entry.File.Path)
		file.State = model.FileState(strings.Clone(string(entry.File.State)))
		file.Kind = model.FileKind(strings.Clone(string(entry.File.Kind)))
		file.Content = bytes.Clone(entry.File.Content)
		file.LinkTarget = strings.Clone(entry.File.LinkTarget)
		out.File = &file
	}
	if entry.Setting != nil {
		setting := *entry.Setting
		setting.SchemaID = strings.Clone(entry.Setting.SchemaID)
		setting.Path = strings.Clone(entry.Setting.Path)
		setting.Key = strings.Clone(entry.Setting.Key)
		setting.State = model.SettingState(strings.Clone(string(entry.Setting.State)))
		if entry.Setting.Value != nil {
			value := *entry.Setting.Value
			value.Type = strings.Clone(entry.Setting.Value.Type)
			value.Text = strings.Clone(entry.Setting.Value.Text)
			setting.Value = &value
		}
		out.Setting = &setting
	}
	return out
}

func clonePublicationProjectionKey(key model.EntryKey) model.EntryKey {
	return model.EntryKey{
		TargetID: strings.Clone(key.TargetID), Source: model.SourceKind(strings.Clone(string(key.Source))),
		FilePath: strings.Clone(key.FilePath), SchemaID: strings.Clone(key.SchemaID),
		SettingsPath: strings.Clone(key.SettingsPath), SettingKey: strings.Clone(key.SettingKey),
	}
}

func publicationProjectionEntryLess(left, right model.Entry) bool {
	return publicationProjectionKeyLess(left.Identity(), right.Identity())
}

func publicationProjectionKeyLess(left, right model.EntryKey) bool {
	if left.TargetID != right.TargetID {
		return left.TargetID < right.TargetID
	}
	if left.Source != right.Source {
		return left.Source < right.Source
	}
	if left.FilePath != right.FilePath {
		return left.FilePath < right.FilePath
	}
	if left.SchemaID != right.SchemaID {
		return left.SchemaID < right.SchemaID
	}
	if left.SettingsPath != right.SettingsPath {
		return left.SettingsPath < right.SettingsPath
	}
	return left.SettingKey < right.SettingKey
}

func publicationProjectionFailure(reason publicationReconciliationReason) error {
	//nolint:staticcheck // a projection refusal has no caller context to carry; the nil is the value, not an omission
	return publicationReconciliationFailure(nil, publicationProjectionStage, reason, nil)
}

var ErrFileSetTarget = errors.New("file-set publication requires the sole local files target")

const fileSetProjectionDirectoryMode uint32 = 0o755

func fileSetSingleFileTarget(snapshot model.Snapshot) (model.Target, bool) {
	if len(snapshot.Targets) != 1 {
		return model.Target{}, false
	}
	target := snapshot.Targets[0]
	if target.Root == nil || target.Root.Kind != model.SelectionFile {
		return model.Target{}, false
	}
	return target, true
}

func fileSetSyntheticPath(target model.Target) (string, bool) {
	base := path.Base(target.Root.Path)
	if base == "" || base == "." || base == ".." || base == "/" {
		return "", false
	}
	return base, true
}

func fileSetSnapshotEntries(snapshot model.Snapshot) ([]publication.SnapshotEntry, error) {
	target, single := fileSetSingleFileTarget(snapshot)
	if !single {
		return publication.SnapshotEntries(snapshot)
	}
	synthetic, ok := fileSetSyntheticPath(target)
	if !ok {
		return nil, publication.ErrInvalidRecord
	}
	entries := make([]model.Entry, 0, len(snapshot.Entries))
	for _, entry := range snapshot.Entries {
		if entry.File == nil {
			return nil, publication.ErrInvalidRecord
		}
		file := *entry.File
		file.Path = synthetic
		entries = append(entries, model.Entry{TargetID: entry.TargetID, File: &file})
	}
	return publication.SnapshotEntries(model.Snapshot{Version: snapshot.Version, Entries: entries})
}

func fileSetPayloadEntries(
	snapshot model.Snapshot,
	entries []publication.SnapshotEntry,
) ([]publication.PayloadEntry, error) {
	target, single := fileSetSingleFileTarget(snapshot)
	synthetic := ""
	if single {
		var valid bool
		synthetic, valid = fileSetSyntheticPath(target)
		if !valid {
			return nil, publication.ErrInvalidRecord
		}
	}
	published := make(map[string][]byte, len(snapshot.Entries))
	for _, entry := range snapshot.Entries {
		if entry.File == nil || entry.File.State != model.FilePresent ||
			entry.File.Kind != model.FileRegular || entry.File.Mode == 0 {
			return nil, publication.ErrInvalidRecord
		}
		entryPath := entry.File.Path
		if single {
			entryPath = synthetic
		}
		published[entryPath] = entry.File.Content
	}
	payload := make([]publication.PayloadEntry, 0, len(entries))
	for _, entry := range entries {
		content, present := published[entry.Path]
		if !present {
			return nil, publication.ErrInvalidRecord
		}
		payload = append(payload, publication.PayloadEntry{
			Path: entry.Path, Mode: entry.Mode, Size: entry.Size, Content: bytes.Clone(content),
		})
	}
	return payload, nil
}

func publicationSnapshotHasDescendant(paths map[string]struct{}, directory string) bool {
	prefix := directory + "/"
	for path := range paths {
		if strings.HasPrefix(path, prefix) {
			return true
		}
	}
	return false
}

func publicationSnapshotPaths(entries []model.Entry) map[string]struct{} {
	paths := make(map[string]struct{}, len(entries))
	for _, entry := range entries {
		if entry.File != nil && entry.File.State == model.FilePresent {
			paths[entry.File.Path] = struct{}{}
		}
	}
	return paths
}

func fileSetPublicationTarget(configuration config.Config) (config.Target, model.Target, error) {
	files := make([]config.Target, 0, len(configuration.Targets))
	for _, candidate := range configuration.Targets {
		if candidate.Source == model.SourceFiles {
			files = append(files, candidate)
		}
	}
	if len(files) != 1 {
		return config.Target{}, model.Target{}, ErrFileSetTarget
	}
	target := files[0]
	if target.Root == nil ||
		(target.Root.Kind != model.SelectionDirectory && target.Root.Kind != model.SelectionFile) {
		return config.Target{}, model.Target{}, ErrFileSetTarget
	}
	portable, err := target.Model()
	if err != nil {
		return config.Target{}, model.Target{}, ErrFileSetTarget
	}
	return cloneSelectionTarget(target), cloneSelectionTargetModel(portable), nil
}

func fileSetProjection(
	portable model.Target,
	entries []publication.PayloadEntry,
) (model.Snapshot, error) {
	if portable.Source != model.SourceFiles || portable.Root == nil || portable.Validate() != nil {
		return model.Snapshot{}, ErrFileSetTarget
	}
	switch portable.Root.Kind {
	case model.SelectionDirectory:
		return fileSetDirectoryProjection(portable, entries)
	case model.SelectionFile:
		return fileSetSingleFileProjection(portable, entries)
	default:
		return model.Snapshot{}, ErrFileSetTarget
	}
}

func fileSetSingleFileProjection(
	portable model.Target,
	entries []publication.PayloadEntry,
) (model.Snapshot, error) {
	if len(entries) != 1 {
		return model.Snapshot{}, publication.ErrInvalidRecord
	}
	entry := entries[0]
	if entry.Path == "" || entry.Path == "." {
		return model.Snapshot{}, publication.ErrInvalidRecord
	}
	snapshot := model.Snapshot{
		Version: model.SnapshotVersion,
		Targets: []model.Target{cloneSelectionTargetModel(portable)},
		Entries: []model.Entry{{
			TargetID: portable.ID,
			File: &model.FileEntry{
				Path: ".", State: model.FilePresent, Kind: model.FileRegular,
				Content: bytes.Clone(entry.Content), Mode: entry.Mode,
			},
		}},
	}
	if err := snapshot.Validate(); err != nil {
		return model.Snapshot{}, err
	}
	return snapshot, nil
}

func fileSetDirectoryProjection(
	portable model.Target,
	entries []publication.PayloadEntry,
) (model.Snapshot, error) {
	byPath := make(map[string]publication.PayloadEntry, len(entries))
	directories := make(map[string]struct{})
	for _, entry := range entries {
		if entry.Path == "" || entry.Path == "." {
			return model.Snapshot{}, publication.ErrInvalidRecord
		}
		if _, duplicate := byPath[entry.Path]; duplicate {
			return model.Snapshot{}, publication.ErrInvalidRecord
		}
		if _, duplicate := directories[entry.Path]; duplicate {
			return model.Snapshot{}, publication.ErrInvalidRecord
		}
		byPath[entry.Path] = entry
		for parent := publicationFileSetParent(entry.Path); parent != "."; parent = publicationFileSetParent(parent) {
			if _, conflict := byPath[parent]; conflict {
				return model.Snapshot{}, publication.ErrInvalidRecord
			}
			directories[parent] = struct{}{}
		}
	}
	if len(directories) != 0 {
		for path := range directories {
			if _, conflict := byPath[path]; conflict {
				return model.Snapshot{}, publication.ErrInvalidRecord
			}
		}
	}
	projected := make([]model.Entry, 0, len(byPath)+len(directories))
	for path, entry := range byPath {
		projected = append(projected, model.Entry{
			TargetID: portable.ID,
			File: &model.FileEntry{
				Path: path, State: model.FilePresent, Kind: model.FileRegular,
				Content: bytes.Clone(entry.Content), Mode: entry.Mode,
			},
		})
	}
	for path := range directories {
		projected = append(projected, model.Entry{
			TargetID: portable.ID,
			File: &model.FileEntry{
				Path: path, State: model.FilePresent, Kind: model.FileDirectory,
				Mode: fileSetProjectionDirectoryMode,
			},
		})
	}
	sort.Slice(projected, func(left, right int) bool {
		return publicationFileSetPathLess(
			projected[left].File.Path,
			projected[right].File.Path,
		)
	})
	snapshot := model.Snapshot{
		Version: model.SnapshotVersion,
		Targets: []model.Target{cloneSelectionTargetModel(portable)},
		Entries: projected,
	}
	if err := snapshot.Validate(); err != nil {
		return model.Snapshot{}, err
	}
	return snapshot, nil
}

func publicationFileSetParent(path string) string {
	parent, _, found := strings.CutLast(path, "/")
	if !found {
		return "."
	}
	return parent
}

func publicationFileSetPathLess(left, right string) bool {
	leftDepth := strings.Count(left, "/")
	rightDepth := strings.Count(right, "/")
	if leftDepth != rightDepth {
		return leftDepth < rightDepth
	}
	return left < right
}

func acceptedPublicationSnapshot(
	material publicationstate.AcceptedMaterial,
) (model.Snapshot, publication.PayloadForm, error) {
	if len(material.SnapshotRecord) == 0 {
		return model.Snapshot{}, "", publication.ErrInvalidRecord
	}
	record, err := publication.DecodeSnapshot(material.SnapshotRecord)
	if err != nil {
		return model.Snapshot{}, "", err
	}
	snapshot, err := acceptedSnapshotFromSegments(record, material)
	if err != nil {
		return model.Snapshot{}, "", err
	}
	return snapshot, record.PayloadForm(), nil
}

func publicationPayloadSnapshot(payload publication.Payload) (model.Snapshot, error) {
	return payload.Snapshot, nil
}

func FileSetPublicationTarget(configuration config.Config) (config.Target, model.Target, error) {
	return fileSetPublicationTarget(configuration)
}

func ProjectFileSetSnapshot(portable model.Target, entries []publication.PayloadEntry) (model.Snapshot, error) {
	return fileSetProjection(portable, entries)
}

func AcceptedPublicationSnapshot(
	material publicationstate.AcceptedMaterial,
) (model.Snapshot, publication.PayloadForm, error) {
	return acceptedPublicationSnapshot(material)
}

func PublicationPayloadSnapshot(payload publication.Payload) (model.Snapshot, error) {
	return publicationPayloadSnapshot(payload)
}

func EncodePublicationCandidateWithCarry(
	binding publicationstate.Binding,
	snapshot model.Snapshot,
	floor publicationstate.Floor,
	present bool,
	accepted model.Snapshot,
	carry PublicationCarry,
	publicationID [16]byte,
) (publicationstate.CandidateInput, error) {
	return encodePublicationCandidateWithCarry(
		binding, snapshot, floor, present, publicationAcceptedPathsOfSnapshot(accepted),
		carry, publicationID,
	)
}

var ErrPushBlocked = errors.New("push refused because reconciliation has unresolved entries")

type PushBlockedError struct {
	Identities []model.EntryKey
}

func (e *PushBlockedError) Error() string {
	return fmt.Sprintf("%v: %s", ErrPushBlocked, formatEntryIdentities(e.Identities))
}

func (e *PushBlockedError) Unwrap() error { return ErrPushBlocked }

type publicationBaseSource func(ctx context.Context, target config.Target, portable model.Target) ([]model.Entry, syncengine.BaseStatus, []model.EntryKey, error)

type publicationRemoteSource func(target config.Target) ([]model.Entry, []model.EntryKey)

type publicationLocalSource func(target config.Target, entries []model.Entry) []model.Entry

func (coordinator *Coordinator) composePublicationSnapshot(
	ctx context.Context,
	configuration config.Config,
	base publicationBaseSource,
	remote publicationRemoteSource,
	blocked []model.EntryKey,
) (model.Snapshot, []config.Target, error) {
	return coordinator.composePublicationSnapshotWithLocal(ctx, configuration, base, remote, nil, blocked)
}

func (coordinator *Coordinator) composePublicationSnapshotWithLocal(
	ctx context.Context,
	configuration config.Config,
	base publicationBaseSource,
	remote publicationRemoteSource,
	local publicationLocalSource,
	blocked []model.EntryKey,
) (model.Snapshot, []config.Target, error) {
	candidate := model.Snapshot{
		Version: model.SnapshotVersion,
		Targets: make([]model.Target, 0, len(configuration.Targets)),
	}
	composed := make([]config.Target, 0, len(configuration.Targets))
	blocked = append([]model.EntryKey(nil), blocked...)
	for _, target := range configuration.Targets {
		portable, err := targetFromConfig(target)
		if err != nil {
			return model.Snapshot{}, nil, err
		}
		candidate.Targets = append(candidate.Targets, portable)
		_, localEntries, unknown, coverage, err := coordinator.captureLocal(ctx, target)
		if err != nil {
			return model.Snapshot{}, nil, err
		}
		if local != nil {
			localEntries = local(target, localEntries)
		}
		baseEntries, baseStatus, baseUntracked, err := base(ctx, target, portable)
		if err != nil {
			return model.Snapshot{}, nil, err
		}
		untracked := baseUntracked
		remoteEntries, remoteUntracked := remote(target)
		untracked = append(untracked, remoteUntracked...)
		binding, err := syncengine.NewTargetBinding(portable)
		if err != nil {
			return model.Snapshot{}, nil, err
		}
		plan, err := syncengine.Reconcile(syncengine.BaseView{Entries: baseEntries, Status: baseStatus},
			syncengine.LocalView{Entries: localEntries, Unknown: unknown, Untracked: untracked, Coverage: coverage},
			remoteEntries, syncengine.Options{Bindings: []syncengine.TargetBinding{binding}})
		if err != nil {
			return model.Snapshot{}, nil, err
		}
		composed = append(composed, target)
		for _, decision := range plan.Decisions {
			switch decision.Action {
			case syncengine.ActionConflict, syncengine.ActionBlocked:
				blocked = append(blocked, decision.Key)
			case syncengine.ActionUpload, syncengine.ActionUnchanged:
				if decision.Local != nil && !entryIsFileTombstone(*decision.Local) {
					candidate.Entries = append(candidate.Entries, *decision.Local)
				}
			case syncengine.ActionDownload:
				if decision.Remote != nil && !entryIsFileTombstone(*decision.Remote) {
					candidate.Entries = append(candidate.Entries, *decision.Remote)
				}
			case syncengine.ActionDeleteLocal, syncengine.ActionDeleteRemote:
			default:
				return model.Snapshot{}, nil, errors.New("reconciliation produced an unsupported push action")
			}
		}
	}
	if len(blocked) != 0 {
		return model.Snapshot{}, nil, newPushBlockedError(blocked)
	}
	if err := candidate.Validate(); err != nil {
		return model.Snapshot{}, nil, fmt.Errorf("validate publication snapshot: %w", err)
	}
	return candidate, composed, nil
}

func entryIsFileTombstone(entry model.Entry) bool {
	return entry.File != nil && entry.File.State == model.FileDeleted
}

func newPushBlockedError(identities []model.EntryKey) error {
	unique := make(map[model.EntryKey]struct{}, len(identities))
	ordered := make([]model.EntryKey, 0, len(identities))
	for _, identity := range identities {
		if _, exists := unique[identity]; exists {
			continue
		}
		unique[identity] = struct{}{}
		ordered = append(ordered, identity)
	}
	sort.Slice(ordered, func(i, j int) bool {
		left := identitySortKey(ordered[i])
		right := identitySortKey(ordered[j])
		return left < right
	})
	return &PushBlockedError{Identities: ordered}
}

func identitySortKey(identity model.EntryKey) string {
	return identity.TargetID + "\x00" + string(
		identity.Source,
	) + "\x00" + identity.FilePath + "\x00" + identity.SchemaID + "\x00" + identity.SettingsPath + "\x00" + identity.SettingKey
}

func formatEntryIdentities(identities []model.EntryKey) string {
	parts := make([]string, 0, len(identities))
	for _, identity := range identities {
		parts = append(parts, formatEntryIdentity(identity))
	}
	return fmt.Sprintf("%v", parts)
}

func formatEntryIdentity(identity model.EntryKey) string {
	if identity.Source == model.SourceFiles {
		return fmt.Sprintf("%s/%s:%s", identity.TargetID, identity.Source, identity.FilePath)
	}
	return fmt.Sprintf(
		"%s/%s:%s:%s:%s",
		identity.TargetID,
		identity.Source,
		identity.SchemaID,
		identity.SettingsPath,
		identity.SettingKey,
	)
}

var (
	ErrPublicationHeadInput    = errors.New("publication head configuration is incomplete")
	ErrPublicationHeadIdentity = errors.New("publication head reader refuses the configured identity")
	ErrPublicationHeadAbsent   = errors.New("the account publishes no v2 publication position")
)

type PublicationHeadConfig struct {
	DID     string
	Session *atproto.Session
	Reader  atproto.RevisionReader
}

func ReadPublishedHead(ctx context.Context, config PublicationHeadConfig) (publication.HeadRecord, error) {
	if ctx == nil || config.DID == "" || config.Session == nil || config.Reader.Transport == nil {
		return publication.HeadRecord{}, ErrPublicationHeadInput
	}
	if config.Reader.DIDDocumentID != config.DID || config.Session.DID != config.DID {
		return publication.HeadRecord{}, ErrPublicationHeadIdentity
	}
	if err := config.Session.RequirePublicationScopes(); err != nil {
		return publication.HeadRecord{}, err
	}
	if err := ctx.Err(); err != nil {
		return publication.HeadRecord{}, err
	}
	revision, err := config.Reader.Read(ctx, config.DID)
	if err != nil {
		return publication.HeadRecord{}, err
	}
	head, present, err := atprotoMaterialHead(revision)
	if err != nil {
		return publication.HeadRecord{}, err
	}
	if !present {
		return publication.HeadRecord{}, ErrPublicationHeadAbsent
	}
	return head, nil
}
