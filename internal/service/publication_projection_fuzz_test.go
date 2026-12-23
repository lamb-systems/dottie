package service

import (
	"context"
	"database/sql"
	"encoding/binary"
	"encoding/hex"
	"errors"
	"maps"
	"net/url"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/lamb-systems/dottie/internal/config"
	"github.com/lamb-systems/dottie/internal/model"
	"github.com/lamb-systems/dottie/internal/platform"
	"github.com/lamb-systems/dottie/internal/publication"
	"github.com/lamb-systems/dottie/internal/publicationstate"
	"github.com/lamb-systems/dottie/internal/remote/atproto"
	"github.com/lamb-systems/dottie/internal/remote/atproto/atprototest"
	"github.com/lamb-systems/dottie/internal/source/gnome/matrix"
	"github.com/lamb-systems/dottie/internal/state"
	"github.com/lamb-systems/dottie/internal/syncengine"
)

const (
	publicationProjectionFuzzMaxInputBytes = 128 << 10
	publicationProjectionFuzzMaxEntries    = 16
	publicationProjectionFuzzMaxValueBytes = 4 << 10
	publicationProjectionFuzzMaxTextBytes  = publicationProjectionFuzzMaxValueBytes - 2
)

type publicationProjectionFuzzSettings struct{}

func (publicationProjectionFuzzSettings) Resolve(context.Context, string, string, string) (string, error) {
	return "/synthetic/", nil
}

func (publicationProjectionFuzzSettings) Capture(context.Context, string, []SettingRef) (SettingsCapture, error) {
	return SettingsCapture{}, nil
}

func (publicationProjectionFuzzSettings) Backend() syncengine.SettingsBackend { return nil }

func FuzzProjectPublicationSnapshotBoundary(f *testing.F) {
	f.Add([]byte{})
	f.Add([]byte{1, 0, 1, 0, 0})
	f.Add([]byte{1, 1, 0, 0, 0})
	f.Add([]byte{4, 1, 1, 0, 1, 'b', 0, 1, 0, 1, 'a', 0x80, 1, 0, 1, 'c', 0x81, 1, 0, 1, 'd'})
	f.Add([]byte{2, 0, 0, 0, 0, 0, 0, 0, 0})
	f.Add([]byte{1, 0, 4, 0, 0})
	f.Add([]byte{1, 0x82, 0, 0, 0})
	f.Add([]byte{1, 0x83, 0, 0, 0})
	f.Add([]byte{0x81, 0, 1, 0, 1, 'x'})

	f.Fuzz(func(t *testing.T, input []byte) {
		if len(input) > publicationProjectionFuzzMaxInputBytes {
			return
		}

		selection, refs := publicationProjectionFuzzSelection(t)
		generated := publicationProjectionFuzzSnapshot(t, input, selection, refs)
		before := publicationProjectionFuzzCloneSnapshot(generated.snapshot)
		projected, err := projectPublicationSnapshot(selection, generated.snapshot)
		assert.Equal(t, before, generated.snapshot)

		if generated.reason != "" {
			assert.Equal(t, publicationProjection{}, projected)
			publicationProjectionFuzzAssertError(t, err, generated.reason)
			return
		}

		require.NoError(t, err)
		assert.Equal(t, generated.entries, projected.entries)
		assert.Equal(t, generated.untracked, projected.untracked)

		reversed := publicationProjectionFuzzCloneSnapshot(generated.snapshot)
		for left, right := 0, len(reversed.Entries)-1; left < right; left, right = left+1, right-1 {
			reversed.Entries[left], reversed.Entries[right] = reversed.Entries[right], reversed.Entries[left]
		}
		reversedBefore := publicationProjectionFuzzCloneSnapshot(reversed)
		reversedProjection, reverseErr := projectPublicationSnapshot(selection, reversed)
		assert.Equal(t, reversedBefore, reversed)
		require.NoError(t, reverseErr)
		assert.Equal(t, generated.entries, reversedProjection.entries)
		assert.Equal(t, generated.untracked, reversedProjection.untracked)

		for index := range generated.snapshot.Entries {
			entry := &generated.snapshot.Entries[index]
			if entry.Setting == nil {
				continue
			}
			entry.Setting.SchemaID = "org.example.Mutated"
			entry.Setting.Path = "/mutated/"
			entry.Setting.Key = "mutated"
			if entry.Setting.Value != nil {
				entry.Setting.Value.Type = "b"
				entry.Setting.Value.Text = "true"
			}
		}
		for index := range reversed.Entries {
			entry := &reversed.Entries[index]
			if entry.Setting == nil {
				continue
			}
			entry.Setting.SchemaID = "org.example.ReverseMutation"
			entry.Setting.Path = "/reverse/"
			entry.Setting.Key = "reverse"
			if entry.Setting.Value != nil {
				entry.Setting.Value.Type = "b"
				entry.Setting.Value.Text = "false"
			}
		}
		assert.Equal(t, generated.entries, projected.entries)
		assert.Equal(t, generated.untracked, projected.untracked)
		assert.Equal(t, generated.entries, reversedProjection.entries)
		assert.Equal(t, generated.untracked, reversedProjection.untracked)
	})
}

func publicationProjectionFuzzSelection(t *testing.T) (publicationSelection, []SettingRef) {
	t.Helper()
	categories := []string{"clock"}
	keys, err := matrix.SelectCategories(categories)
	require.NoError(t, err)
	require.GreaterOrEqual(t, len(keys), 2)
	digest, err := matrix.KeySetDigest(keys)
	require.NoError(t, err)
	target := config.Target{
		ID: "synthetic-desktop", Source: model.SourceGNOME,
		GNOMEPolicy: &config.GNOMEPolicy{
			Approval: config.GNOMEApprovalApproved, Categories: categories,
			MatrixVersion: matrix.Version, KeyDigest: hex.EncodeToString(digest[:]),
		},
	}
	portable, err := target.Model()
	require.NoError(t, err)
	paths := platform.Paths{
		Home: "/synthetic/home", ConfigHome: "/synthetic/config", StateHome: "/synthetic/state",
		CacheHome: "/synthetic/cache", DataHome: "/synthetic/data",
	}
	local, err := NewPublicationLocalContext(paths, nil, publicationProjectionFuzzSettings{})
	require.NoError(t, err)
	refs := make([]SettingRef, 0, len(keys))
	for _, key := range keys {
		refs = append(refs, SettingRef{SchemaID: key.SchemaID, Path: "/synthetic/", Key: key.Key})
	}
	sort.Slice(refs, func(left, right int) bool {
		if refs[left].SchemaID != refs[right].SchemaID {
			return refs[left].SchemaID < refs[right].SchemaID
		}
		if refs[left].Path != refs[right].Path {
			return refs[left].Path < refs[right].Path
		}
		return refs[left].Key < refs[right].Key
	})
	return publicationSelection{
		context: local, target: target, portable: portable,
		mode: config.Review, settingRefs: refs,
	}, refs
}

type publicationProjectionFuzzSnapshotResult struct {
	snapshot  model.Snapshot
	entries   []model.Entry
	untracked []model.EntryKey
	reason    publicationReconciliationReason
}

func publicationProjectionFuzzSnapshot(
	t *testing.T,
	input []byte,
	selection publicationSelection,
	refs []SettingRef,
) publicationProjectionFuzzSnapshotResult {
	t.Helper()
	result := publicationProjectionFuzzSnapshotResult{
		entries: make([]model.Entry, 0), untracked: make([]model.EntryKey, 0),
	}
	mismatch := len(input) > 0 && input[0]&0x80 != 0
	count := 0
	if len(input) > 0 {
		count = int(input[0]&0x7f) % (publicationProjectionFuzzMaxEntries + 1)
	}
	targetID := selection.portable.ID
	if mismatch {
		targetID = "synthetic-desktop-mismatch"
	}
	target := selection.portable
	target.ID = targetID
	result.snapshot = model.Snapshot{
		Version: model.SnapshotVersion,
		Targets: []model.Target{target},
		Entries: make([]model.Entry, 0, count),
	}
	seen := make(map[model.EntryKey]struct{}, count)
	malformed := false
	cursor := 1
	for range count {
		if len(input)-cursor < 4 {
			break
		}
		selector := input[cursor]
		shape := input[cursor+1]
		requested := int(binary.BigEndian.Uint16(input[cursor+2 : cursor+4]))
		cursor += 4
		valueBytes := min(requested, publicationProjectionFuzzMaxTextBytes, len(input)-cursor)
		valueText := publicationProjectionFuzzText(input[cursor : cursor+valueBytes])
		cursor += valueBytes

		ref, identityKind := publicationProjectionFuzzIdentity(selector, refs)
		key := model.EntryKey{
			TargetID: targetID, Source: model.SourceGNOME,
			SchemaID: ref.SchemaID, SettingsPath: ref.Path, SettingKey: ref.Key,
		}
		setting := &model.SettingEntry{SchemaID: ref.SchemaID, Path: ref.Path, Key: ref.Key}
		switch shape % 5 {
		case 0:
			setting.State = model.SettingReset
		case 1:
			setting.State = model.SettingPresent
			setting.Value = &model.VariantValue{Type: "s", Text: valueText}
		case 2:
			setting.State = model.SettingReset
			setting.Value = &model.VariantValue{Type: "s", Text: valueText}
			malformed = true
		case 3:
			setting.State = model.SettingPresent
			malformed = true
		case 4:
			setting.State = model.SettingState("unknown")
			malformed = true
		}
		entry := model.Entry{TargetID: targetID, Setting: setting}
		result.snapshot.Entries = append(result.snapshot.Entries, entry)
		if _, duplicate := seen[key]; duplicate {
			malformed = true
		}
		seen[key] = struct{}{}

		switch identityKind {
		case publicationProjectionFuzzApproved:
			result.entries = append(result.entries, publicationProjectionFuzzCloneEntry(entry))
		case publicationProjectionFuzzUntracked:
			result.untracked = append(result.untracked, publicationProjectionFuzzCloneKey(key))
		case publicationProjectionFuzzMalformed:
			malformed = true
		default:
			require.FailNow(t, "unknown projection fuzz identity kind")
		}
	}
	if malformed {
		result.reason = publicationProjectionReasonSnapshot
		return result
	}
	if mismatch {
		result.reason = publicationProjectionReasonSelection
		return result
	}
	sort.Slice(result.entries, func(left, right int) bool {
		return publicationProjectionFuzzKeyLess(
			publicationProjectionFuzzEntryKey(result.entries[left]),
			publicationProjectionFuzzEntryKey(result.entries[right]),
		)
	})
	sort.Slice(result.untracked, func(left, right int) bool {
		return publicationProjectionFuzzKeyLess(result.untracked[left], result.untracked[right])
	})
	return result
}

const (
	publicationProjectionFuzzApproved = iota
	publicationProjectionFuzzUntracked
	publicationProjectionFuzzMalformed
)

func publicationProjectionFuzzIdentity(selector byte, refs []SettingRef) (SettingRef, int) {
	switch selector {
	case 0x80:
		ref := refs[0]
		ref.Path = "/wrong-path/"
		return ref, publicationProjectionFuzzUntracked
	case 0x81:
		return SettingRef{
			SchemaID: "org.example.Foreign",
			Path:     "/synthetic/",
			Key:      "foreign",
		}, publicationProjectionFuzzUntracked
	case 0x82:
		ref := refs[0]
		ref.Path = "relative/"
		return ref, publicationProjectionFuzzMalformed
	case 0x83:
		ref := refs[0]
		ref.Key = "invalid/key"
		return ref, publicationProjectionFuzzMalformed
	default:
		return refs[int(selector)%len(refs)], publicationProjectionFuzzApproved
	}
}

func publicationProjectionFuzzText(input []byte) string {
	text := make([]byte, len(input)+2)
	text[0] = '\''
	for index, value := range input {
		text[index+1] = 'a' + value%26
	}
	text[len(text)-1] = '\''
	return string(text)
}

func publicationProjectionFuzzCloneSnapshot(snapshot model.Snapshot) model.Snapshot {
	out := snapshot
	out.Targets = append([]model.Target(nil), snapshot.Targets...)
	out.Entries = make([]model.Entry, len(snapshot.Entries))
	for index, entry := range snapshot.Entries {
		out.Entries[index] = publicationProjectionFuzzCloneEntry(entry)
	}
	return out
}

func publicationProjectionFuzzCloneEntry(entry model.Entry) model.Entry {
	out := entry
	if entry.Setting != nil {
		setting := *entry.Setting
		setting.SchemaID = string([]byte(entry.Setting.SchemaID))
		setting.Path = string([]byte(entry.Setting.Path))
		setting.Key = string([]byte(entry.Setting.Key))
		if entry.Setting.Value != nil {
			value := *entry.Setting.Value
			value.Type = string([]byte(entry.Setting.Value.Type))
			value.Text = string([]byte(entry.Setting.Value.Text))
			setting.Value = &value
		}
		out.Setting = &setting
	}
	return out
}

func publicationProjectionFuzzCloneKey(key model.EntryKey) model.EntryKey {
	return model.EntryKey{
		TargetID: string([]byte(key.TargetID)), Source: key.Source,
		FilePath: string([]byte(key.FilePath)), SchemaID: string([]byte(key.SchemaID)),
		SettingsPath: string([]byte(key.SettingsPath)), SettingKey: string([]byte(key.SettingKey)),
	}
}

func publicationProjectionFuzzEntryKey(entry model.Entry) model.EntryKey {
	key := model.EntryKey{TargetID: entry.TargetID}
	if entry.Setting != nil {
		key.Source = model.SourceGNOME
		key.SchemaID = entry.Setting.SchemaID
		key.SettingsPath = entry.Setting.Path
		key.SettingKey = entry.Setting.Key
	}
	return key
}

func publicationProjectionFuzzKeyLess(left, right model.EntryKey) bool {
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

func publicationProjectionFuzzAssertError(t *testing.T, err error, reason publicationReconciliationReason) {
	t.Helper()
	require.ErrorIs(t, err, ErrPublicationReconciliation)
	var classified *publicationReconciliationError
	require.ErrorAs(t, err, &classified)
	assert.Equal(t, string(publicationProjectionStage), classified.Stage())
	assert.Equal(t, string(reason), classified.Reason())
	assert.Equal(t, "publication reconciliation: "+string(publicationProjectionStage)+"/"+string(reason), err.Error())
	assert.NoError(t, errors.Unwrap(err))
}

func TestATProtoMaterialApplyStatusMarksOnlyADefiniteProviderRefusal(t *testing.T) {
	ambiguous := map[string]struct {
		status   int
		response []byte
	}{
		"no body":           {status: 400},
		"empty body":        {status: 400, response: []byte("")},
		"unparseable body":  {status: 400, response: []byte("synthetic refusal")},
		"no error field":    {status: 400, response: []byte(`{"message":"synthetic refusal"}`)},
		"unsafe error name": {status: 400, response: []byte(`{"error":"not a code"}`)},
		"oversized name":    {status: 400, response: []byte(`{"error":"` + strings.Repeat("A", 65) + `"}`)},
		"unknown code":      {status: 422, response: []byte(`{"error":"SomethingElse"}`)},
		"unknown auth code": {status: 400, response: []byte(`{"error":"AuthRequired"}`)},
		"foreign account":   {status: 401, response: []byte(`{"error":"AuthRequired"}`)},
		"forbidden":         {status: 403, response: []byte(`{"error":"AuthRequired"}`)},
		"server fault":      {status: 500, response: []byte(`{"error":"QuotaExceeded"}`)},
		"gateway fault":     {status: 502, response: []byte(`{"error":"QuotaExceeded"}`)},
	}
	for name, value := range ambiguous {
		t.Run(name, func(t *testing.T) {
			failure := atprotoMaterialApplyStatus(value.status, value.response)
			require.NotErrorIs(t, failure, ErrMaterialSubmissionRejected)
			assert.ErrorIs(t, failure, atproto.ErrCandidateMayBeDisclosed)
		})
	}

	definite := map[string]struct {
		status   int
		response []byte
		class    error
	}{
		"quota": {
			status:   400,
			response: []byte(`{"error":"QuotaExceeded"}`),
			class:    atproto.ErrPublicationQuota,
		},
		"storage quota": {
			status:   400,
			response: []byte(`{"error":"StorageQuotaExceeded"}`),
			class:    atproto.ErrPublicationQuota,
		},
		"rate limited": {
			status:   429,
			response: []byte(`{"error":"RateLimitExceeded"}`),
			class:    atproto.ErrPublicationRateLimited,
		},
		"payload too large": {
			status:   400,
			response: []byte(`{"error":"PayloadTooLarge"}`),
			class:    atproto.ErrPublicationBatchTooLarge,
		},
		"request too large": {
			status:   413,
			response: []byte(`{"error":"RequestTooLarge"}`),
			class:    atproto.ErrPublicationBatchTooLarge,
		},
		"invalid request": {
			status:   400,
			response: []byte(`{"error":"InvalidRequest"}`),
			class:    atproto.ErrBatchRejected,
		},
		"invalid record": {
			status:   400,
			response: []byte(`{"error":"InvalidRecord"}`),
			class:    atproto.ErrBatchRejected,
		},
		"invalid mime type": {
			status:   400,
			response: []byte(`{"error":"InvalidMimeType"}`),
			class:    atproto.ErrBatchRejected,
		},
		"fence lost": {status: 409, response: []byte(`{"error":"InvalidSwap"}`), class: atproto.ErrFenceLost},
	}
	for name, value := range definite {
		t.Run(name, func(t *testing.T) {
			failure := atprotoMaterialApplyStatus(value.status, value.response)
			require.ErrorIs(t, failure, ErrMaterialSubmissionRejected)
			require.ErrorIs(t, failure, value.class)
			require.ErrorIs(t, failure, atproto.ErrCandidateMayBeDisclosed)
			assert.NotErrorIs(t, failure, atproto.ErrAmbiguousTransport)
		})
	}
	assert.Equal(
		t,
		"dispatch_rejected:400:QuotaExceeded",
		atprotoMaterialDispatchReason(400, []byte(`{"error":"QuotaExceeded"}`)),
	)
	assert.Equal(
		t,
		"dispatch_rejected:400:InvalidRecord",
		atprotoMaterialDispatchReason(400, []byte(`{"error":"InvalidRecord"}`)),
	)
	assert.Equal(
		t,
		"dispatch_rejected:422:unrecognized",
		atprotoMaterialDispatchReason(422, []byte(`{"error":"SomethingElse"}`)),
	)
}

func TestATProtoMaterialUnrecognisedProviderCodeCannotDiscloseCandidateText(t *testing.T) {
	canary := "PRIVATE_CANDIDATE_123"
	reason := atprotoMaterialDispatchReason(422, []byte(`{"error":"`+canary+`"}`))
	assert.Equal(t, "dispatch_rejected:422:unrecognized", reason)
	assert.NotContains(t, reason, canary)

	failure := atprotoMaterialApplyStatus(422, []byte(`{"error":"`+canary+`"}`))
	require.NotErrorIs(t, failure, ErrMaterialSubmissionRejected)
	assert.NotContains(t, failure.Error(), canary)
}

func TestDefiniteSubmissionRejectionRetiresTheAttemptAndAmbiguityDoesNot(t *testing.T) {
	cases := map[string]struct {
		failure   error
		outcome   publicationstate.AttemptOutcome
		lifecycle publicationstate.AttemptLifecycle
		blocking  bool
	}{
		"definite refusal": {
			failure:   atprotoMaterialApplyStatus(400, []byte(`{"error":"QuotaExceeded"}`)),
			outcome:   publicationstate.OutcomeRejected,
			lifecycle: publicationstate.AttemptRetiredAbandoned,
			blocking:  false,
		},
		"ambiguous outcome": {
			failure:   errors.Join(atproto.ErrAmbiguousTransport, atproto.ErrCandidateMayBeDisclosed),
			outcome:   publicationstate.OutcomeUnresolved,
			lifecycle: publicationstate.AttemptMayHaveSubmitted,
			blocking:  true,
		},
		"unrecognised provider code": {
			failure:   atprotoMaterialApplyStatus(422, []byte(`{"error":"SomethingElse"}`)),
			outcome:   publicationstate.OutcomeUnresolved,
			lifecycle: publicationstate.AttemptMayHaveSubmitted,
			blocking:  true,
		},
	}
	for name, value := range cases {
		t.Run(name, func(t *testing.T) {
			ctx := context.Background()
			fixture := newPublicationPushFixture(t)
			preparation, err := fixture.coordinator.PreparePublicationPush(
				ctx,
				fixture.request(fixture.publicationID, nil),
			)
			require.NoError(t, err)
			fixture.transport.setSendError(value.failure)
			_, err = fixture.coordinator.ConfirmPublicationPush(
				ctx,
				fixture.request(fixture.publicationID, nil),
				preparation,
				preparation.Proposal.Confirmation,
			)
			require.Error(t, err)
			if value.blocking {
				require.NotErrorIs(t, err, ErrMaterialSubmissionRejected)
			} else {
				require.ErrorIs(t, err, ErrMaterialSubmissionRejected)
			}

			failed, err := fixture.store.LoadAttempt(ctx, preparation.Proposal.Proposal.AttemptID)
			require.NoError(t, err)
			assert.Equal(t, value.outcome, failed.Outcome)
			assert.Equal(t, value.lifecycle, failed.Lifecycle)
			_, blocking, err := fixture.store.ActiveAttempt(ctx)
			require.NoError(t, err)
			assert.Equal(t, value.blocking, blocking)

			_, prepareErr := fixture.coordinator.PreparePublicationPush(ctx, fixture.request([16]byte{0x75, 0x76}, nil))
			if value.blocking {
				assert.ErrorIs(t, prepareErr, ErrPublicationProposalActive)
				return
			}
			require.NoError(t, prepareErr, "a retired rejection still blocks the next review")
			assert.Equal(t, 1, fixture.transport.sendCount(), "a definite refusal dispatched more than one submission")
		})
	}
}

func TestDefiniteSubmissionRejectionKeepsTheDisclosureWarningAndReleasesCustody(t *testing.T) {
	ctx := context.Background()
	fixture := newPublicationPushFixture(t)
	preparation, err := fixture.coordinator.PreparePublicationPush(ctx, fixture.request(fixture.publicationID, nil))
	require.NoError(t, err)
	fixture.transport.setSendError(atprotoMaterialApplyStatus(400, []byte(`{"error":"QuotaExceeded"}`)))
	result, err := fixture.coordinator.ConfirmPublicationPush(
		ctx,
		fixture.request(fixture.publicationID, nil),
		preparation,
		preparation.Proposal.Confirmation,
	)
	require.Error(t, err)
	require.ErrorIs(t, err, ErrMaterialSubmissionRejected)
	require.ErrorIs(t, err, atproto.ErrCandidateMayBeDisclosed)
	require.ErrorIs(t, err, atproto.ErrPublicationQuota)
	require.NotErrorIs(t, err, atproto.ErrAmbiguousTransport)
	var staged interface {
		Stage() string
		Reason() string
	}
	require.ErrorAs(t, err, &staged)
	assert.Equal(t, "submission", staged.Stage())
	assert.Equal(t, "submission_rejected", staged.Reason())
	assert.Equal(t, publicationstate.AttemptRetiredAbandoned, result.Attempt.Lifecycle)
	assert.Equal(t, publicationstate.OutcomeRejected, result.Attempt.Outcome)
	record, found := fixture.records.has(fixture.publicationID)
	require.True(t, found)
	assert.True(t, record.Consumed, "the refused submission rewrote the retained proposal record")
	assert.Equal(t, 1, fixture.transport.sendCount())

	next, err := fixture.coordinator.PreparePublicationPush(ctx, fixture.request([16]byte{0x7d, 0x7e}, nil))
	require.NoError(t, err)
	assert.True(t, next.Issued, "the next review reused a retired proposal")
}

func TestDefiniteSubmissionRejectionDoesNotPublishOrRetainAFloor(t *testing.T) {
	ctx := context.Background()
	fixture := newPublicationPushFixture(t)
	preparation, err := fixture.coordinator.PreparePublicationPush(ctx, fixture.request(fixture.publicationID, nil))
	require.NoError(t, err)
	fixture.transport.setSendError(ErrMaterialSubmissionRejected)
	_, err = fixture.coordinator.ConfirmPublicationPush(
		ctx,
		fixture.request(fixture.publicationID, nil),
		preparation,
		preparation.Proposal.Confirmation,
	)
	require.Error(t, err)

	_, present, err := fixture.store.Load(ctx)
	require.NoError(t, err)
	assert.False(t, present, "a refused submission advanced the accepted floor")
	page, err := fixture.store.AttemptHistory(ctx, [16]byte{}, 10)
	require.NoError(t, err)
	require.Len(t, page.Attempts, 1)
	assert.Equal(t, publicationstate.AttemptRetiredAbandoned, page.Attempts[0].Lifecycle)
	assert.Equal(t, publicationstate.OutcomeRejected, page.Attempts[0].Outcome)
}

func newPublicationApplySettingsTarget(t *testing.T) config.Target {
	t.Helper()
	policy, err := config.ApprovedGNOMEPolicy([]string{"appearance"})
	require.NoError(t, err)
	return config.Target{
		ID: "desktop", Source: model.SourceGNOME, Mode: config.Review, GNOMEPolicy: &policy,
	}
}

func TestPlanPublicationApplyIgnoresAConfiguredUnpublishedTarget(t *testing.T) {
	fixture := newPublicationApplyFixture(t)
	fixture.configuration.Targets = append(fixture.configuration.Targets, newPublicationApplySettingsTarget(t))
	fixture.write(t, "note.ini", "before")

	base := fixture.targetSnapshot(
		publicationPreviewFileEntries(fixture.target.ID, map[string]string{"note.ini": "before"}),
	)
	remote := fixture.targetSnapshot(
		publicationPreviewFileEntries(fixture.target.ID, map[string]string{"note.ini": "content"}),
	)
	request := fixture.request(fixture.local, base, remote)
	plan, err := PlanPublicationApply(context.Background(), request)
	require.NoError(t, err)
	assert.Equal(t, 1, plan.Changes)
	require.Len(t, plan.Entries, 1)
	assert.Equal(t, fixture.target.ID, plan.Entries[0].TargetID)
}

func TestPlanPublicationApplyLeavesAPublishedSettingsTargetToTheSettingsPlanner(t *testing.T) {
	fixture := newPublicationApplyFixture(t)
	settings := newPublicationApplySettingsTarget(t)
	fixture.configuration.Targets = append(fixture.configuration.Targets, settings)

	remote := fixture.targetSnapshot(nil)
	portable, err := settings.Model()
	require.NoError(t, err)
	remote.Targets = append(remote.Targets, portable)

	plan, err := PlanPublicationApply(
		context.Background(), fixture.request(fixture.local, fixture.emptySnapshot(), remote),
	)
	require.NoError(t, err)
	assert.Zero(t, plan.Changes, "the files planner claimed an operation for a settings target")
	assert.Empty(t, plan.Entries)
}

func TestPlanPublicationApplyRefusesAPublishedRootMismatch(t *testing.T) {
	fixture := newPublicationApplyFixture(t)
	require.NoError(t, os.Mkdir(filepath.Join(fixture.paths.Home, "applied", "other"), 0o700))

	remote := model.Snapshot{
		Version: model.SnapshotVersion,
		Targets: []model.Target{{
			ID: fixture.portable.ID, Source: model.SourceFiles, SourceVersion: model.SourceVersion,
			Root: &model.FileRoot{Base: model.RootHome, Path: "applied/other", Kind: model.SelectionDirectory},
		}},
	}
	_, err := PlanPublicationApply(
		context.Background(),
		fixture.request(fixture.local, fixture.emptySnapshot(), remote),
	)
	requirePublicationApplyRefusal(t, err, "apply-plan", "root_mismatch")
}

func TestPlanPublicationApplyIgnoresBaseEntriesFromADifferentRoot(t *testing.T) {
	fixture := newPublicationApplyFixture(t)
	base := model.Snapshot{
		Version: model.SnapshotVersion,
		Targets: []model.Target{{
			ID: fixture.portable.ID, Source: model.SourceFiles, SourceVersion: model.SourceVersion,
			Root: &model.FileRoot{Base: model.RootHome, Path: "applied/elsewhere", Kind: model.SelectionDirectory},
		}},
		Entries: publicationPreviewFileEntries(fixture.target.ID, map[string]string{"kept.ini": "local"}),
	}

	fixture.write(t, "kept.ini", "local")
	plan, err := PlanPublicationApply(
		context.Background(),
		fixture.request(
			fixture.local,
			base,
			fixture.targetSnapshot(
				publicationPreviewFileEntries(fixture.target.ID, map[string]string{"kept.ini": "local"}),
			),
		),
	)
	require.NoError(t, err)
	assert.Equal(t, 0, plan.Changes)
	for _, entry := range plan.Entries {
		assert.NotEqual(t, PublicationApplyDelete, entry.Operation, "a foreign base authorized a deletion")
	}

	require.NoError(t, os.WriteFile(fixture.path("sentinel.ini"), []byte("local"), 0o600))
	_, err = PlanPublicationApply(
		context.Background(),
		fixture.request(fixture.local, base, fixture.targetSnapshot(nil)),
	)
	requirePublicationApplyRefusal(t, err, "apply-plan", "plan_unresolved")
	fixture.assertNoJournalRows(t)
}

func TestPlanPublicationApplySkipsAnUnconfiguredPublishedTarget(t *testing.T) {
	fixture := newPublicationApplyFixture(t)
	require.NoError(t, os.Mkdir(filepath.Join(fixture.paths.Home, "applied", "unused"), 0o700))

	remote := fixture.targetSnapshot(nil)
	remote.Targets = append(remote.Targets, model.Target{
		ID: "unconfigured", Source: model.SourceFiles, SourceVersion: model.SourceVersion,
		Root: &model.FileRoot{Base: model.RootHome, Path: "applied/unused", Kind: model.SelectionDirectory},
	})
	plan, err := PlanPublicationApply(
		context.Background(),
		fixture.request(fixture.local, fixture.emptySnapshot(), remote),
	)
	require.NoError(t, err)
	assert.Equal(t, 0, plan.Changes)
	assert.Empty(t, plan.Entries)
}

func TestResolvePublicationApplyJournalReportsLiveAndUnsettledRows(t *testing.T) {
	fixture := newPublicationApplyFixture(t)
	fixture.write(t, "note.ini", "done")
	postimage := publicationstate.ObservedJournalFile([]byte("done"))
	postimage.Mode = 0o600
	_, err := fixture.journal.BeginJournal(context.Background(), publicationstate.JournalIntent{
		Vault: fixture.vault, Operation: "apply", DestinationDir: fixture.root, DestinationPath: "note.ini",
		Anchor: fixture.anchor(t), Postimage: postimage, SeenFloorRevision: fixture.floor,
	})
	require.NoError(t, err)

	status, err := ResolvePublicationApplyJournal(context.Background(), fixture.journal, fixture.floor, nil)
	require.NoError(t, err)
	assert.Equal(t, 1, status.Live)
	assert.Equal(t, 0, status.Unsettled)
	assert.False(t, status.Blocked)

	status, err = ResolvePublicationApplyJournal(context.Background(), fixture.journal, fixture.floor, nil)
	require.NoError(t, err)
	assert.Equal(t, 0, status.Live, "a resolved row stayed live")
	assert.False(t, status.Blocked)

	fixture.write(t, "note.ini", "third")
	preimage := publicationstate.ObservedJournalFile([]byte("before"))
	preimage.Mode = 0o600
	_, err = fixture.journal.BeginJournal(context.Background(), publicationstate.JournalIntent{
		Vault: fixture.vault, Operation: "apply", DestinationDir: fixture.root, DestinationPath: "note.ini",
		Anchor: fixture.anchor(t), Preimage: &preimage, PreimageBytes: []byte("before"),
		Postimage: postimage, SeenFloorRevision: fixture.floor,
	})
	require.NoError(t, err)

	status, err = ResolvePublicationApplyJournal(context.Background(), fixture.journal, fixture.floor, nil)
	require.NoError(t, err)
	assert.Equal(t, 1, status.Live)
	assert.Equal(t, 1, status.Unsettled)
	assert.True(t, status.Blocked)
}

func TestResolvePublicationApplyJournalRefusesAPendingRollback(t *testing.T) {
	fixture := newPublicationApplyFixture(t)
	fixture.write(t, "note.ini", "after")
	preimage := publicationstate.ObservedJournalFile([]byte("before"))
	preimage.Mode = 0o600
	postimage := publicationstate.ObservedJournalFile([]byte("after"))
	postimage.Mode = 0o600
	entry, err := fixture.journal.BeginJournal(context.Background(), publicationstate.JournalIntent{
		Vault: fixture.vault, Operation: "apply", DestinationDir: fixture.root, DestinationPath: "note.ini",
		Anchor: fixture.anchor(t), Preimage: &preimage, PreimageBytes: []byte("before"), Postimage: postimage,
		SeenFloorRevision: fixture.floor,
	})
	require.NoError(t, err)
	require.NoError(t, fixture.journal.CompleteJournal(context.Background(), entry, postimage))
	require.NoError(t, fixture.journal.BeginRollback(context.Background(), entry))
	fixture.write(t, "note.ini", "in-between")

	status, err := ResolvePublicationApplyJournal(context.Background(), fixture.journal, fixture.floor, nil)
	require.NoError(t, err)
	assert.Equal(t, 1, status.Live)
	assert.Equal(t, 1, status.Unsettled, "a live rollback was treated as settled")
	assert.True(t, status.Blocked)
}

func TestComposePublicationSyncSnapshotKeepsATargetTheRemoteOmits(t *testing.T) {
	fixture := newPublicationPushFixture(t)
	require.NoError(t, os.MkdirAll(filepath.Join(fixture.paths.Home, "other"), 0o700))
	require.NoError(
		t,
		os.WriteFile(filepath.Join(fixture.paths.Home, "other", "kept.conf"), []byte("kept"), 0o600),
	)
	fixture.configuration.Targets = append(fixture.configuration.Targets, config.Target{
		ID: "other", Source: model.SourceFiles, Mode: config.Review,
		Root: &config.Root{Base: model.RootHome, Path: "other", Kind: model.SelectionDirectory},
	})
	filesPortable, err := fixture.configuration.Targets[0].Model()
	require.NoError(t, err)
	otherPortable, err := fixture.configuration.Targets[1].Model()
	require.NoError(t, err)

	floor := model.Snapshot{
		Version: model.SnapshotVersion,
		Targets: []model.Target{filesPortable, otherPortable},
		Entries: append(
			publicationPreviewFileEntries("files", map[string]string{"init.lua": "synthetic push payload"}),
			publicationPreviewFileEntries("other", map[string]string{"kept.conf": "kept"})...,
		),
	}
	remote := model.Snapshot{
		Version: model.SnapshotVersion,
		Targets: []model.Target{filesPortable},
		Entries: publicationPreviewFileEntries("files", map[string]string{"init.lua": "synthetic push payload"}),
	}
	snapshot, err := fixture.coordinator.ComposePublicationSyncSnapshot(
		context.Background(),
		PublicationSyncSnapshotRequest{
			Configuration:  fixture.configuration,
			FloorSnapshot:  floor,
			RemoteSnapshot: remote,
			PublicationID:  [16]byte{0x51, 0x01},
		},
	)
	require.NoError(t, err)
	entries, defined := publicationSnapshotTargetEntries(snapshot, "other")
	require.True(t, defined)
	require.Len(t, entries, 1, "the sync candidate dropped a target the pull does not touch")
	assert.Equal(t, "kept.conf", entries[0].File.Path)
}

type memoryConfig struct {
	value config.Config
	token config.Token
}

func (store *memoryConfig) Load(context.Context) (config.Config, error) { return store.value, nil }

func (store *memoryConfig) Snapshot(context.Context) (config.Snapshot, error) {
	return config.Snapshot{Config: store.value, Token: store.token}, nil
}

func (store *memoryConfig) Update(
	_ context.Context,
	expected config.Token,
	mutate func(config.Config) (config.Config, error),
) (config.Snapshot, error) {
	if store.token != expected {
		return config.Snapshot{}, config.ErrConfigStale
	}
	updated, err := mutate(store.value)
	if err != nil {
		return config.Snapshot{}, err
	}
	if err := updated.Validate(); err != nil {
		return config.Snapshot{}, err
	}
	store.value = updated
	store.token[0]++
	return config.Snapshot{Config: store.value, Token: store.token}, nil
}

func openCoordinatorState(t *testing.T) *state.Store {
	store, _ := openCoordinatorStateWithPaths(t)
	return store
}

func openCoordinatorStateWithPaths(t *testing.T) (*state.Store, platform.Paths) {
	t.Helper()
	root := t.TempDir()
	paths := platform.Paths{Home: root + "/home", StateHome: root + "/state", CacheHome: root + "/cache"}
	store, err := state.Open(paths)
	require.NoError(t, err)
	t.Cleanup(func() { assert.NoError(t, store.Close()) })
	return store, paths
}

func TestStatusReturnsSortedTargetsWithoutRemoteAccess(t *testing.T) {
	store := openCoordinatorState(t)
	configuration := config.Default()
	configuration.Targets = []config.Target{
		{
			ID:     "z-target",
			Source: model.SourceFiles,
			Root:   &config.Root{Base: model.RootHome, Path: "z", Kind: model.SelectionDirectory},
		},
		{
			ID:     "a-target",
			Source: model.SourceFiles,
			Root:   &config.Root{Base: model.RootHome, Path: "a", Kind: model.SelectionDirectory},
		},
	}
	coordinator, err := NewCoordinator(Dependencies{Config: &memoryConfig{value: configuration}, State: store})
	require.NoError(t, err)
	status, err := coordinator.Status(context.Background())
	require.NoError(t, err)
	require.Len(t, status.Targets, 2)
	assert.Equal(t, "a-target", status.Targets[0].ID)
	assert.Equal(t, StatusUnknown, status.Targets[0].State)
	assert.Equal(t, config.Review, status.Targets[0].Mode)
	assert.Equal(t, "z-target", status.Targets[1].ID)
}

func TestVaultSelectionResolvesALocalAliasWithinItsAccount(t *testing.T) {
	store := openCoordinatorState(t)
	coordinator, err := NewCoordinator(Dependencies{Config: &memoryConfig{value: config.Default()}, State: store})
	require.NoError(t, err)
	ctx := context.Background()
	require.NoError(t, store.PutVaultSelection(ctx, state.VaultSelection{
		Vault: [32]byte{1}, DeviceID: "device-a", RecordedAt: 1, Alias: "work", AccountDID: "did:plc:one",
	}))
	require.NoError(t, store.PutVaultSelection(ctx, state.VaultSelection{
		Vault: [32]byte{2}, DeviceID: "device-a", RecordedAt: 2, Alias: "home", AccountDID: "did:plc:one",
	}))

	selected, err := coordinator.selectVault(ctx, VaultSelection{Alias: "work", AccountDID: "did:plc:one"})
	require.NoError(t, err)
	assert.Equal(t, [32]byte{1}, selected.Vault)
	assert.Equal(t, "work", selected.Alias)

	_, err = coordinator.selectVault(ctx, VaultSelection{Alias: "work", AccountDID: "did:plc:two"})
	require.ErrorIs(t, err, ErrNoVaultSelection, "an alias does not cross accounts")

	_, err = coordinator.selectVault(ctx, VaultSelection{Alias: "work"})
	require.ErrorIs(t, err, ErrNoVaultSelection, "an unscoped alias selects nothing")

	_, err = coordinator.selectVault(ctx, VaultSelection{Alias: "missing", AccountDID: "did:plc:one"})
	require.ErrorIs(t, err, ErrNoVaultSelection)

	_, err = coordinator.selectVault(ctx, VaultSelection{
		Alias: "work", AccountDID: "did:plc:one", DeviceID: "device-b",
	})
	require.ErrorIs(t, err, ErrNoVaultSelection, "the device filter applies to an alias")
}

func TestVaultSelectionRequiresExplicitChoiceWhenAmbiguous(t *testing.T) {
	store := openCoordinatorState(t)
	coordinator, err := NewCoordinator(Dependencies{Config: &memoryConfig{value: config.Default()}, State: store})
	require.NoError(t, err)
	require.NoError(
		t,
		store.PutVaultSelection(
			context.Background(),
			state.VaultSelection{Vault: [32]byte{1}, DeviceID: "device-a", RecordedAt: 1},
		),
	)
	require.NoError(
		t,
		store.PutVaultSelection(
			context.Background(),
			state.VaultSelection{Vault: [32]byte{2}, DeviceID: "device-b", RecordedAt: 2},
		),
	)
	_, err = coordinator.selectVault(context.Background(), VaultSelection{})
	require.ErrorIs(t, err, ErrAmbiguousVaultSelection)
	selected, err := coordinator.selectVault(context.Background(), VaultSelection{Vault: [32]byte{2}})
	require.NoError(t, err)
	assert.Equal(t, VaultSelection{Vault: [32]byte{2}, DeviceID: "device-b"}, selected)
}

func TestVaultSelectionScopesTheNoSelectorBranchByAccount(t *testing.T) {
	store := openCoordinatorState(t)
	coordinator, err := NewCoordinator(Dependencies{Config: &memoryConfig{value: config.Default()}, State: store})
	require.NoError(t, err)
	ctx := context.Background()
	require.NoError(t, store.PutVaultSelection(ctx, state.VaultSelection{
		Vault: [32]byte{1}, DeviceID: "device-a", RecordedAt: 1, AccountDID: "did:plc:one",
	}))
	require.NoError(t, store.PutVaultSelection(ctx, state.VaultSelection{
		Vault: [32]byte{2}, DeviceID: "device-b", RecordedAt: 2, AccountDID: "did:plc:two",
	}))

	first, err := coordinator.selectVault(ctx, VaultSelection{AccountDID: "did:plc:one"})
	require.NoError(t, err)
	assert.Equal(t, [32]byte{1}, first.Vault)

	second, err := coordinator.selectVault(ctx, VaultSelection{AccountDID: "did:plc:two"})
	require.NoError(t, err)
	assert.Equal(t, [32]byte{2}, second.Vault)

	_, err = coordinator.selectVault(ctx, VaultSelection{})
	require.ErrorIs(t, err, ErrAmbiguousVaultSelection)
}

func TestVaultSelectionScopesTheExplicitBranchByAccount(t *testing.T) {
	store := openCoordinatorState(t)
	coordinator, err := NewCoordinator(Dependencies{Config: &memoryConfig{value: config.Default()}, State: store})
	require.NoError(t, err)
	ctx := context.Background()
	vault := [32]byte{3}
	require.NoError(t, store.PutVaultSelection(ctx, state.VaultSelection{
		Vault: vault, DeviceID: "device-a", RecordedAt: 1, AccountDID: "did:plc:one",
	}))
	require.NoError(t, store.PutVaultSelection(ctx, state.VaultSelection{
		Vault: vault, DeviceID: "device-b", RecordedAt: 2, AccountDID: "did:plc:two",
	}))

	first, err := coordinator.selectVault(ctx, VaultSelection{Vault: vault, AccountDID: "did:plc:one"})
	require.NoError(t, err)
	assert.Equal(t, "device-a", first.DeviceID)

	second, err := coordinator.selectVault(ctx, VaultSelection{Vault: vault, AccountDID: "did:plc:two"})
	require.NoError(t, err)
	assert.Equal(t, "device-b", second.DeviceID)

	_, err = coordinator.selectVault(ctx, VaultSelection{Vault: vault})
	require.ErrorIs(t, err, ErrAmbiguousVaultSelection)
}

func TestVaultSelectionFallsBackToLegacyUnscopedSelections(t *testing.T) {
	store := openCoordinatorState(t)
	coordinator, err := NewCoordinator(Dependencies{Config: &memoryConfig{value: config.Default()}, State: store})
	require.NoError(t, err)
	ctx := context.Background()
	require.NoError(t, store.PutVaultSelection(ctx, state.VaultSelection{
		Vault: [32]byte{4}, DeviceID: "device-a", RecordedAt: 1,
	}))

	selected, err := coordinator.selectVault(ctx, VaultSelection{AccountDID: "did:plc:one"})
	require.NoError(t, err)
	assert.Equal(t, [32]byte{4}, selected.Vault)

	selected, err = coordinator.selectVault(ctx, VaultSelection{
		Vault: [32]byte{4}, AccountDID: "did:plc:one",
	})
	require.NoError(t, err)
	assert.Equal(t, [32]byte{4}, selected.Vault)
}

func publicationHeadConfig(repository *atprotoMaterialRepository, session *atproto.Session) PublicationHeadConfig {
	return PublicationHeadConfig{DID: atprotoMaterialDID, Session: session, Reader: repository.reader()}
}

func TestReadPublishedHeadReturnsTheVaultTheAccountPublishes(t *testing.T) {
	ctx := context.Background()
	binding := atprotoMaterialBinding(atprotoMaterialDID)
	repository := newATProtoMaterialRepository(t, atprotoMaterialDID)
	repository.setRecords(t, atprotoMaterialGenesisRecords(t, binding))
	session := &atproto.Session{DID: atprotoMaterialDID, Scopes: atproto.VaultScopes()}

	head, err := ReadPublishedHead(ctx, publicationHeadConfig(repository, session))
	require.NoError(t, err)
	assert.Equal(t, binding.Vault, head.Vault)
	assert.Equal(t, uint64(0), head.PublicationSeq)
	assert.Equal(t, publication.SchemaVersion, head.SchemaVersion)
}

func TestReadPublishedHeadRefusesAnAccountWithNoPublication(t *testing.T) {
	ctx := context.Background()
	repository := newATProtoMaterialRepository(t, atprotoMaterialDID)
	repository.setRecords(t, map[atproto.RecordKey][]byte{})
	session := &atproto.Session{DID: atprotoMaterialDID, Scopes: atproto.VaultScopes()}

	head, err := ReadPublishedHead(ctx, publicationHeadConfig(repository, session))
	require.ErrorIs(t, err, ErrPublicationHeadAbsent)
	assert.Equal(t, publication.HeadRecord{}, head)
	assert.Equal(t, 0, repository.uploadCount())
	assert.Equal(t, 0, repository.applyCount())
}

func TestReadPublishedHeadValidatesTheRecordItAdopts(t *testing.T) {
	ctx := context.Background()
	binding := atprotoMaterialBinding(atprotoMaterialDID)
	session := &atproto.Session{DID: atprotoMaterialDID, Scopes: atproto.VaultScopes()}

	legacyRepository := newATProtoMaterialRepository(t, atprotoMaterialDID)
	legacyRecords := atprotoMaterialGenesisRecords(t, binding)
	legacy, err := atprototest.BuildRecord(atproto.VaultHeadNSID, "self", map[string]any{"schemaVersion": int64(1)})
	require.NoError(t, err)
	legacyRecords[atproto.RecordKey{Collection: atproto.VaultHeadNSID, RKey: "self"}] = legacy.Data
	legacyRepository.setRecords(t, legacyRecords)
	legacyHead, legacyErr := ReadPublishedHead(ctx, publicationHeadConfig(legacyRepository, session))
	requireATProtoMaterialRefusal(t, legacyErr, ErrATProtoMaterialView, "legacy_profile")
	assert.Equal(t, publication.HeadRecord{}, legacyHead)

	detachedRepository := newATProtoMaterialRepository(t, atprotoMaterialDID)
	detached := atprotoMaterialGenesisRecords(t, binding)
	delete(detached, atproto.RecordKey{Collection: publication.HeadNSID, RKey: materialHeadKey})
	detachedRepository.setRecords(t, detached)
	_, detachedErr := ReadPublishedHead(ctx, publicationHeadConfig(detachedRepository, session))
	require.ErrorIs(t, detachedErr, ErrPublicationHeadAbsent)

	misplacedRepository := newATProtoMaterialRepository(t, atprotoMaterialDID)
	genesis := atprotoMaterialGenesisRecords(t, binding)
	misplaced := make(map[atproto.RecordKey][]byte, len(genesis))
	maps.Copy(misplaced, genesis)
	misplaced[atproto.RecordKey{Collection: publication.HeadNSID, RKey: "current"}] = genesis[atproto.RecordKey{Collection: publication.HeadNSID, RKey: materialHeadKey}]
	misplacedRepository.setRecords(t, misplaced)
	_, misplacedErr := ReadPublishedHead(ctx, publicationHeadConfig(misplacedRepository, session))
	requireATProtoMaterialRefusal(t, misplacedErr, ErrATProtoMaterialView, "head_key")
}

func TestReadPublishedHeadRefusesAnUnboundIdentityOrScopeSet(t *testing.T) {
	ctx := context.Background()
	binding := atprotoMaterialBinding(atprotoMaterialDID)
	repository := newATProtoMaterialRepository(t, atprotoMaterialDID)
	repository.setRecords(t, atprotoMaterialGenesisRecords(t, binding))

	otherDID := "did:plc:zyxwvutsrqponmlkjihgfedc"
	for _, test := range []struct {
		name    string
		config  PublicationHeadConfig
		class   error
		reason  string
		network bool
	}{
		{name: "session-account-differs", config: PublicationHeadConfig{
			DID: atprotoMaterialDID, Session: &atproto.Session{DID: otherDID, Scopes: atproto.VaultScopes()}, Reader: repository.reader(),
		}, class: ErrPublicationHeadIdentity},
		{name: "document-id-differs", config: PublicationHeadConfig{
			DID: atprotoMaterialDID, Session: &atproto.Session{DID: atprotoMaterialDID, Scopes: atproto.VaultScopes()}, Reader: repository.readerFor(otherDID),
		}, class: ErrPublicationHeadIdentity},
		{name: "incomplete-configuration", config: PublicationHeadConfig{
			DID: atprotoMaterialDID, Session: nil, Reader: repository.reader(),
		}, class: ErrPublicationHeadInput},
	} {
		t.Run(test.name, func(t *testing.T) {
			head, err := ReadPublishedHead(ctx, test.config)
			require.ErrorIs(t, err, test.class)
			assert.Equal(t, publication.HeadRecord{}, head)
		})
	}

	scopeless := make([]string, 0, len(atproto.VaultScopes()))
	for _, scope := range atproto.VaultScopes() {
		if scope == "repo:"+publication.HeadNSID || scope == "repo:"+publication.SnapshotNSID {
			continue
		}
		scopeless = append(scopeless, scope)
	}
	head, err := ReadPublishedHead(ctx, PublicationHeadConfig{
		DID:     atprotoMaterialDID,
		Session: &atproto.Session{DID: atprotoMaterialDID, Scopes: scopeless},
		Reader:  repository.reader(),
	})
	require.Error(t, err)
	require.NotErrorIs(t, err, ErrPublicationHeadAbsent)
	assert.Equal(t, publication.HeadRecord{}, head)
}

type bootstrapTestPreflight struct {
	layout publication.KeyLayout
	err    error
	calls  int
}

func (port *bootstrapTestPreflight) Preflight(context.Context, [32]byte) (publication.KeyLayout, error) {
	port.calls++
	if port.layout == "" {
		return publication.KeyLayoutOriginal, port.err
	}
	return port.layout, port.err
}

func TestCoordinatorPreflightVaultRequiresThePreflightPort(t *testing.T) {
	store, _ := openCoordinatorStateWithPaths(t)
	coordinator, err := NewCoordinator(Dependencies{State: store})
	require.NoError(t, err)
	_, preflightErr := coordinator.PreflightVault(context.Background(), [32]byte{0x01})
	require.Error(t, preflightErr)
}

func TestCoordinatorInitializeVaultRecordsTheSelectionAndPublishesNothing(t *testing.T) {
	store, _ := openCoordinatorStateWithPaths(t)
	preflight := &bootstrapTestPreflight{}
	clock := func() time.Time { return time.Unix(1_800_000_000, 0) }
	coordinator, err := NewCoordinator(
		Dependencies{State: store, GenesisPreflight: preflight, Clock: clock},
	)
	require.NoError(t, err)
	layout, preflightErr := coordinator.PreflightVault(context.Background(), [32]byte{0x01})
	require.NoError(t, preflightErr)
	assert.Equal(t, publication.KeyLayoutOriginal, layout)
	result, err := coordinator.InitializeVault(
		context.Background(),
		BootstrapRequest{VaultName: "bootstrap test", DeviceID: "bootstrap-test-root"},
	)
	require.NoError(t, err)
	assert.Equal(t, BootstrapLocalIdentityRecorded, result.Outcome)
	assert.NotEqual(t, [32]byte{}, result.Vault)
	assert.Equal(t, 1, preflight.calls)
	selections, err := store.VaultSelections(context.Background())
	require.NoError(t, err)
	require.Len(t, selections, 1)
	assert.Equal(t, result.Vault, selections[0].Vault)
	assert.Equal(t, "bootstrap-test-root", selections[0].DeviceID)
	assert.Equal(t, time.Unix(1_800_000_000, 0).Unix(), selections[0].RecordedAt)
	selected, err := coordinator.ResolveSelection(context.Background(), VaultSelection{})
	require.NoError(t, err)
	assert.Equal(t, VaultSelection{Vault: result.Vault, DeviceID: "bootstrap-test-root"}, selected)
}

func TestCoordinatorInitializeVaultRefusesAMissingVaultNameOrDeviceID(t *testing.T) {
	for _, request := range []BootstrapRequest{
		{DeviceID: "nameless-root"},
		{VaultName: "device-less"},
	} {
		store, _ := openCoordinatorStateWithPaths(t)
		coordinator, err := NewCoordinator(Dependencies{State: store, GenesisPreflight: &bootstrapTestPreflight{}})
		require.NoError(t, err)
		result, initializeErr := coordinator.InitializeVault(context.Background(), request)
		require.Error(t, initializeErr)
		assert.NotEqual(t, BootstrapLocalIdentityRecorded, result.Outcome)
		selections, err := store.VaultSelections(context.Background())
		require.NoError(t, err)
		assert.Empty(t, selections)
	}
}

func TestCoordinatorInitializeVaultRecordsNothingWhenTheSelectionCannotBeWritten(t *testing.T) {
	store, paths := openCoordinatorStateWithPaths(t)
	coordinator, err := NewCoordinator(Dependencies{State: store, GenesisPreflight: &bootstrapTestPreflight{}})
	require.NoError(t, err)
	interruptVaultSelectionWrites(t, paths)
	result, initializeErr := coordinator.InitializeVault(context.Background(), BootstrapRequest{
		VaultName: "selection test", DeviceID: "selection-test-root",
	})
	require.Error(t, initializeErr)
	assert.Equal(t, BootstrapNotRecorded, result.Outcome)
	selections, err := store.VaultSelections(context.Background())
	require.NoError(t, err)
	assert.Empty(t, selections)
}

func TestNewLocalVaultIDMintsADistinctIdentityPerBootstrap(t *testing.T) {
	first, err := newLocalVaultID("main")
	require.NoError(t, err)
	second, err := newLocalVaultID("main")
	require.NoError(t, err)
	assert.NotEqual(t, first, second, "each bootstrap mints a fresh local vault identity")
	assert.NotEqual(t, [32]byte{}, first)
	assert.NotEqual(t, [32]byte{}, second)
}

func interruptVaultSelectionWrites(t *testing.T, paths platform.Paths) {
	t.Helper()
	database, err := sql.Open(
		"sqlite",
		(&url.URL{Scheme: "file", Path: filepath.Join(paths.AppStateDir(), "state.db")}).String(),
	)
	require.NoError(t, err)
	defer database.Close()
	_, err = database.Exec(
		`CREATE TRIGGER fail_bootstrap_selection BEFORE INSERT ON vault_selections BEGIN SELECT RAISE(FAIL, 'interrupted write'); END`,
	)
	require.NoError(t, err)
}
