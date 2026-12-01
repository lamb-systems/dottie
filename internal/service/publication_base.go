package service

import (
	"context"

	"github.com/lamb-systems/dottie/internal/model"
	"github.com/lamb-systems/dottie/internal/syncengine"
)

type publicationBaseReason publicationReconciliationReason

const (
	publicationBaseStage       publicationReconciliationStage = "base"
	publicationBaseReasonInput publicationBaseReason          = "request_invalid"

	publicationBaseMaxUnionKeys  = 20000
	publicationBaseMaxFileBytes  = 8 << 20
	publicationBaseMaxTotalBytes = 256 << 20
)

func publicationBaseFailure(
	ctx context.Context,
	stage publicationReconciliationStage,
	reason publicationBaseReason,
	cause error,
) error {
	return publicationReconciliationFailure(ctx, stage, publicationReconciliationReason(reason), cause)
}

func capturePublicationTarget(ctx context.Context, selection publicationSelection) (publicationCapture, error) {
	switch selection.portable.Source {
	case model.SourceFiles:
		return capturePublicationFiles(ctx, selection)
	case model.SourceGNOME:
		return capturePublicationGNOME(ctx, selection)
	default:
		return publicationCapture{}, publicationBaseFailure(ctx, publicationBaseStage, publicationBaseReasonInput, nil)
	}
}

func publicationBaseLocalEntries(captured publicationCapture) ([]model.Entry, []model.EntryKey) {
	entries := make([]model.Entry, 0, len(captured.observations))
	unknown := make([]model.EntryKey, 0)
	for _, observation := range captured.observations {
		switch observation.State {
		case model.ObservationPresent:
			if observation.Entry != nil {
				entries = append(entries, *observation.Entry)
			}
		case model.ObservationUnknown:
			unknown = append(unknown, observation.Identity)
		case model.ObservationMissing, model.ObservationUntracked:
			continue
		}
	}
	return entries, unknown
}

func publicationBaseWithinBounds(
	base []model.Entry,
	local syncengine.LocalView,
	remote []model.Entry,
	untracked []model.EntryKey,
) bool {
	views := [][]model.Entry{base, local.Entries, remote}
	occurrences := []int{
		len(base),
		len(local.Entries),
		len(remote),
		len(local.Unknown),
		len(local.Untracked),
		len(untracked),
	}
	totalOccurrences := 0
	for _, count := range occurrences {
		if count < 0 || count > publicationBaseMaxUnionKeys || totalOccurrences > int(^uint(0)>>1)-count {
			return false
		}
		totalOccurrences += count
	}

	capacity := min(totalOccurrences, publicationBaseMaxUnionKeys)
	keys := make(map[model.EntryKey]struct{}, capacity)
	addKey := func(key model.EntryKey) bool {
		keys[key] = struct{}{}
		return len(keys) <= publicationBaseMaxUnionKeys
	}
	for _, view := range views {
		for _, entry := range view {
			if !addKey(entry.Identity()) {
				return false
			}
		}
	}
	for _, key := range local.Unknown {
		if !addKey(key) {
			return false
		}
	}
	for _, key := range local.Untracked {
		if !addKey(key) {
			return false
		}
	}
	for _, key := range untracked {
		if !addKey(key) {
			return false
		}
	}

	var contentBytes uint64
	for _, view := range views {
		for _, entry := range view {
			if entry.File == nil || entry.File.Kind != model.FileRegular {
				continue
			}
			size := uint64(len(entry.File.Content))
			if size > publicationBaseMaxFileBytes || size > publicationBaseMaxTotalBytes-contentBytes {
				return false
			}
			contentBytes += size
		}
	}
	return true
}
