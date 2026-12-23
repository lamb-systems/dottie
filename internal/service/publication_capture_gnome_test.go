package service

import (
	"context"
	"encoding/hex"
	"errors"
	"fmt"
	"maps"
	"os"
	"strings"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/lamb-systems/dottie/internal/config"
	"github.com/lamb-systems/dottie/internal/model"
	"github.com/lamb-systems/dottie/internal/publication"
	"github.com/lamb-systems/dottie/internal/publicationstate"
	"github.com/lamb-systems/dottie/internal/remote/atproto"
	"github.com/lamb-systems/dottie/internal/remote/atproto/atprototest"
	"github.com/lamb-systems/dottie/internal/source/gnome/matrix"
	"github.com/lamb-systems/dottie/internal/syncengine"
)

type publicationCaptureGNOMESettings struct {
	resolveCalls int
	captureCalls int
	backendCalls int
	resolve      func(context.Context, string, string, string, int) (string, error)
	capture      func(context.Context, string, []SettingRef) (SettingsCapture, error)
}

func (settings *publicationCaptureGNOMESettings) Resolve(
	ctx context.Context,
	targetID, schemaID, path string,
) (string, error) {
	settings.resolveCalls++
	if settings.resolve != nil {
		return settings.resolve(ctx, targetID, schemaID, path, settings.resolveCalls)
	}
	return "/synthetic/", nil
}

func (settings *publicationCaptureGNOMESettings) Capture(
	ctx context.Context,
	targetID string,
	refs []SettingRef,
) (SettingsCapture, error) {
	settings.captureCalls++
	if settings.capture == nil {
		return SettingsCapture{}, nil
	}
	return settings.capture(ctx, targetID, refs)
}

func (settings *publicationCaptureGNOMESettings) Backend() syncengine.SettingsBackend {
	settings.backendCalls++
	return nil
}

func publicationCaptureGNOMESelectionFor(
	t *testing.T,
	settings *publicationCaptureGNOMESettings,
	targetID string,
) (publicationSelectionFixture, publicationSelection) {
	t.Helper()
	fixture := newPublicationSelectionFixture(t)
	target := newApprovedPublicationGNOMETarget(t, targetID, []string{"clock"})
	configuration := config.Default()
	configuration.Targets = []config.Target{target}
	local, err := NewPublicationLocalContext(fixture.paths, fixture.capture, settings)
	require.NoError(t, err)
	selection, err := selectPublicationTarget(
		context.Background(),
		local,
		configuration,
		target.ID,
		model.Target{ID: target.ID, Source: model.SourceGNOME, SourceVersion: model.SourceVersion},
	)
	require.NoError(t, err)
	settings.resolveCalls = 0
	settings.captureCalls = 0
	settings.backendCalls = 0
	return fixture, selection
}

func publicationCaptureGNOMEEntry(
	targetID string,
	ref SettingRef,
	state model.SettingState,
	value *model.VariantValue,
) model.Entry {
	return model.Entry{
		TargetID: targetID,
		Setting:  &model.SettingEntry{SchemaID: ref.SchemaID, Path: ref.Path, Key: ref.Key, State: state, Value: value},
	}
}

func publicationCaptureGNOMEUnknown(targetID string, ref SettingRef) model.EntryKey {
	return model.EntryKey{
		TargetID:     targetID,
		Source:       model.SourceGNOME,
		SchemaID:     ref.SchemaID,
		SettingsPath: ref.Path,
		SettingKey:   ref.Key,
	}
}

func assertPublicationCaptureGNOMEError(t *testing.T, err error, reason string) {
	t.Helper()
	require.ErrorIs(t, err, ErrPublicationReconciliation)
	var classified interface {
		Stage() string
		Reason() string
	}
	require.ErrorAs(t, err, &classified)
	assert.Equal(t, "capture", classified.Stage())
	assert.Equal(t, reason, classified.Reason())
}

func TestCapturePublicationGNOMEEmitsCompletePresentAndResetInCanonicalOrder(t *testing.T) {
	settings := &publicationCaptureGNOMESettings{}
	fixture, selection := publicationCaptureGNOMESelectionFor(t, settings, "desktop")
	refs := append([]SettingRef(nil), selection.settingRefs...)
	settings.capture = func(_ context.Context, targetID string, got []SettingRef) (SettingsCapture, error) {
		assert.Equal(t, refs, got)
		entries := []model.Entry{
			publicationCaptureGNOMEEntry(
				targetID,
				refs[0],
				model.SettingPresent,
				&model.VariantValue{Type: "s", Text: "'synthetic'"},
			),
			publicationCaptureGNOMEEntry(targetID, refs[1], model.SettingReset, nil),
		}
		for _, ref := range refs[2:] {
			entries = append(entries, publicationCaptureGNOMEEntry(targetID, ref, model.SettingReset, nil))
		}
		for left, right := 0, len(entries)-1; left < right; left, right = left+1, right-1 {
			entries[left], entries[right] = entries[right], entries[left]
		}
		return SettingsCapture{Entries: entries}, nil
	}

	captured, err := capturePublicationGNOME(context.Background(), selection)
	require.NoError(t, err)
	require.Len(t, captured.observations, len(refs))
	assert.True(t, captured.complete)
	for index, ref := range refs {
		assert.Equal(t, publicationCaptureGNOMEUnknown("desktop", ref), captured.observations[index].Identity)
		assert.Equal(t, model.ObservationPresent, captured.observations[index].State)
		require.NoError(t, captured.observations[index].Validate())
		assert.Equal(
			t,
			SettingRef{
				SchemaID: captured.observations[index].Entry.Setting.SchemaID,
				Path:     captured.observations[index].Entry.Setting.Path,
				Key:      captured.observations[index].Entry.Setting.Key,
			}, ref,
		)
	}
	assert.Equal(t, model.SettingPresent, captured.observations[0].Entry.Setting.State)
	assert.Equal(t, &model.VariantValue{Type: "s", Text: "'synthetic'"}, captured.observations[0].Entry.Setting.Value)
	assert.Equal(t, model.SettingReset, captured.observations[1].Entry.Setting.State)
	assert.Nil(t, captured.observations[1].Entry.Setting.Value)
	assert.Equal(t, 2*len(refs), settings.resolveCalls)
	assert.Equal(t, 1, settings.captureCalls)
	assert.Zero(t, settings.backendCalls)
	assert.Zero(t, fixture.capture.calls)
}

func TestCapturePublicationGNOMEAccountsForUnknownAndOmittedRefs(t *testing.T) {
	for _, test := range []struct {
		name    string
		capture func(string, []SettingRef) SettingsCapture
	}{
		{
			name: "explicit unknown and partial omission",
			capture: func(targetID string, refs []SettingRef) SettingsCapture {
				return SettingsCapture{
					Entries: []model.Entry{publicationCaptureGNOMEEntry(targetID, refs[0], model.SettingReset, nil)},
					Unknown: []model.EntryKey{publicationCaptureGNOMEUnknown(targetID, refs[1])},
				}
			},
		},
		{name: "empty producer output", capture: func(string, []SettingRef) SettingsCapture { return SettingsCapture{} }},
	} {
		t.Run(test.name, func(t *testing.T) {
			settings := &publicationCaptureGNOMESettings{}
			_, selection := publicationCaptureGNOMESelectionFor(t, settings, "desktop")
			refs := append([]SettingRef(nil), selection.settingRefs...)
			settings.capture = func(_ context.Context, targetID string, _ []SettingRef) (SettingsCapture, error) {
				return test.capture(targetID, refs), nil
			}
			captured, err := capturePublicationGNOME(context.Background(), selection)
			require.NoError(t, err)
			require.Len(t, captured.observations, len(refs))
			assert.False(t, captured.complete)
			for index, observation := range captured.observations {
				assert.Equal(t, publicationCaptureGNOMEUnknown("desktop", refs[index]), observation.Identity)
				if index == 0 && test.name == "explicit unknown and partial omission" {
					assert.Equal(t, model.ObservationPresent, observation.State)
					assert.Equal(t, model.SettingReset, observation.Entry.Setting.State)
				} else {
					assert.Equal(t, model.ObservationUnknown, observation.State)
					assert.Nil(t, observation.Entry)
				}
			}
		})
	}
}

func TestCapturePublicationGNOMERejectsMalformedProducerResults(t *testing.T) {
	for _, test := range []struct {
		name   string
		result func(string, []SettingRef) SettingsCapture
	}{
		{name: "duplicate entries", result: func(id string, refs []SettingRef) SettingsCapture {
			entry := publicationCaptureGNOMEEntry(id, refs[0], model.SettingReset, nil)
			return SettingsCapture{Entries: []model.Entry{entry, entry}}
		}},
		{name: "duplicate unknown", result: func(id string, refs []SettingRef) SettingsCapture {
			key := publicationCaptureGNOMEUnknown(id, refs[0])
			return SettingsCapture{Unknown: []model.EntryKey{key, key}}
		}},
		{name: "entry and unknown overlap", result: func(id string, refs []SettingRef) SettingsCapture {
			return SettingsCapture{Entries: []model.Entry{publicationCaptureGNOMEEntry(id, refs[0], model.SettingReset, nil)}, Unknown: []model.EntryKey{publicationCaptureGNOMEUnknown(id, refs[0])}}
		}},
		{name: "foreign target", result: func(_ string, refs []SettingRef) SettingsCapture {
			return SettingsCapture{Entries: []model.Entry{publicationCaptureGNOMEEntry("foreign-target", refs[0], model.SettingReset, nil)}}
		}},
		{name: "wrong source", result: func(id string, _ []SettingRef) SettingsCapture {
			return SettingsCapture{Unknown: []model.EntryKey{{TargetID: id, Source: model.SourceFiles, FilePath: "file"}}}
		}},
		{name: "foreign schema", result: func(id string, refs []SettingRef) SettingsCapture {
			ref := refs[0]
			ref.SchemaID = "org.example.Foreign"
			return SettingsCapture{Entries: []model.Entry{publicationCaptureGNOMEEntry(id, ref, model.SettingReset, nil)}}
		}},
		{name: "foreign key", result: func(id string, refs []SettingRef) SettingsCapture {
			ref := refs[0]
			ref.Key = "foreign-key"
			return SettingsCapture{Unknown: []model.EntryKey{publicationCaptureGNOMEUnknown(id, ref)}}
		}},
		{name: "foreign path", result: func(id string, refs []SettingRef) SettingsCapture {
			ref := refs[0]
			ref.Path = "/foreign/"
			return SettingsCapture{Unknown: []model.EntryKey{publicationCaptureGNOMEUnknown(id, ref)}}
		}},
		{name: "control character locator", result: func(id string, refs []SettingRef) SettingsCapture {
			ref := refs[0]
			ref.Path = "/synthetic/\n"
			return SettingsCapture{Entries: []model.Entry{publicationCaptureGNOMEEntry(id, ref, model.SettingReset, nil)}}
		}},
		{name: "file payload", result: func(id string, _ []SettingRef) SettingsCapture {
			return SettingsCapture{Entries: []model.Entry{{TargetID: id, File: &model.FileEntry{Path: "file", State: model.FilePresent, Kind: model.FileRegular, Content: []byte{}}}}}
		}},
		{name: "present without value", result: func(id string, refs []SettingRef) SettingsCapture {
			return SettingsCapture{Entries: []model.Entry{publicationCaptureGNOMEEntry(id, refs[0], model.SettingPresent, nil)}}
		}},
		{name: "reset with value", result: func(id string, refs []SettingRef) SettingsCapture {
			return SettingsCapture{Entries: []model.Entry{publicationCaptureGNOMEEntry(id, refs[0], model.SettingReset, &model.VariantValue{Type: "s", Text: "'x'"})}}
		}},
	} {
		t.Run(test.name, func(t *testing.T) {
			settings := &publicationCaptureGNOMESettings{}
			_, selection := publicationCaptureGNOMESelectionFor(t, settings, "desktop")
			refs := append([]SettingRef(nil), selection.settingRefs...)
			settings.capture = func(_ context.Context, targetID string, _ []SettingRef) (SettingsCapture, error) {
				return test.result(targetID, refs), nil
			}
			captured, err := capturePublicationGNOME(context.Background(), selection)
			assert.Equal(t, publicationCapture{}, captured)
			assertPublicationCaptureGNOMEError(t, err, string(publicationCaptureReasonProvider))
			assert.Equal(t, 1, settings.captureCalls)
		})
	}
}

func TestCapturePublicationGNOMEUsesPerValueBoundsBeforeAdmission(t *testing.T) {
	for _, test := range []struct {
		name     string
		typeText string
		value    string
		wantErr  bool
	}{
		{name: "maximum type and text", typeText: strings.Repeat("t", model.MaxVariantTypeBytes), value: strings.Repeat("v", model.MaxVariantTextBytes)},
		{name: "type over maximum", typeText: strings.Repeat("t", model.MaxVariantTypeBytes+1), value: "x", wantErr: true},
		{name: "text over maximum", typeText: "s", value: strings.Repeat("v", model.MaxVariantTextBytes+1), wantErr: true},
	} {
		t.Run(test.name, func(t *testing.T) {
			settings := &publicationCaptureGNOMESettings{}
			_, selection := publicationCaptureGNOMESelectionFor(t, settings, "desktop")
			ref := selection.settingRefs[0]
			settings.capture = func(_ context.Context, targetID string, _ []SettingRef) (SettingsCapture, error) {
				entry := publicationCaptureGNOMEEntry(
					targetID,
					ref,
					model.SettingPresent,
					&model.VariantValue{Type: test.typeText, Text: test.value},
				)
				return SettingsCapture{Entries: []model.Entry{entry}}, nil
			}
			captured, err := capturePublicationGNOME(context.Background(), selection)
			if test.wantErr {
				assert.Equal(t, publicationCapture{}, captured)
				assertPublicationCaptureGNOMEError(t, err, string(publicationCaptureReasonBounds))
				return
			}
			require.NoError(t, err)
			assert.False(t, captured.complete)
			assert.Equal(t, test.typeText, captured.observations[0].Entry.Setting.Value.Type)
			assert.Equal(t, test.value, captured.observations[0].Entry.Setting.Value.Text)
		})
	}
}

func TestCapturePublicationGNOMEDetachesCallbackRefsAndReturnedPointers(t *testing.T) {
	settings := &publicationCaptureGNOMESettings{}
	_, selection := publicationCaptureGNOMESelectionFor(t, settings, "desktop")
	originalRefs := append([]SettingRef(nil), selection.settingRefs...)
	producerValue := &model.VariantValue{Type: "s", Text: "'original'"}
	producerSetting := &model.SettingEntry{
		SchemaID: originalRefs[0].SchemaID,
		Path:     originalRefs[0].Path,
		Key:      originalRefs[0].Key,
		State:    model.SettingPresent,
		Value:    producerValue,
	}
	producerEntry := model.Entry{TargetID: "desktop", Setting: producerSetting}
	settings.capture = func(_ context.Context, targetID string, refs []SettingRef) (SettingsCapture, error) {
		refs[0] = SettingRef{SchemaID: "mutated", Path: "/mutated/", Key: "mutated"}
		entry := producerEntry
		entry.TargetID = targetID
		return SettingsCapture{Entries: []model.Entry{entry}}, nil
	}
	first, err := capturePublicationGNOME(context.Background(), selection)
	require.NoError(t, err)
	second, err := capturePublicationGNOME(context.Background(), selection)
	require.NoError(t, err)
	assert.Equal(t, originalRefs, selection.settingRefs)
	assert.Equal(t, originalRefs[0].Key, first.observations[0].Identity.SettingKey)
	assert.NotSame(t, producerEntry.Setting, first.observations[0].Entry.Setting)
	assert.NotSame(t, producerValue, first.observations[0].Entry.Setting.Value)
	assert.NotSame(t, first.observations[0].Entry, second.observations[0].Entry)
	assert.NotSame(t, first.observations[0].Entry.Setting, second.observations[0].Entry.Setting)
	assert.NotSame(t, first.observations[0].Entry.Setting.Value, second.observations[0].Entry.Setting.Value)

	producerValue.Text = "'producer-mutated'"
	producerSetting.Key = "producer-mutated"
	producerEntry.TargetID = "producer-mutated"
	assert.Equal(t, "'original'", first.observations[0].Entry.Setting.Value.Text)
	assert.Equal(t, originalRefs[0].Key, second.observations[0].Entry.Setting.Key)
	first.observations[0].Entry.Setting.Value.Text = "'first-result-mutated'"
	first.observations[0].Entry.Setting.Key = "first-result-mutated"
	assert.Equal(t, "'original'", second.observations[0].Entry.Setting.Value.Text)
	assert.Equal(t, originalRefs[0].Key, second.observations[0].Entry.Setting.Key)
}

func TestCapturePublicationGNOMERevalidatesResolvedRefsBeforeAndAfterCapture(t *testing.T) {
	t.Run("pre-capture drift skips callback", func(t *testing.T) {
		var selectionDone bool
		settings := &publicationCaptureGNOMESettings{
			resolve: func(_ context.Context, _, _, _ string, call int) (string, error) {
				if selectionDone && call > 0 {
					return "/changed/", nil
				}
				return "/synthetic/", nil
			},
		}
		_, selection := publicationCaptureGNOMESelectionFor(t, settings, "desktop")
		selectionDone = true
		captured, err := capturePublicationGNOME(context.Background(), selection)
		assert.Equal(t, publicationCapture{}, captured)
		assertPublicationCaptureGNOMEError(t, err, string(publicationCaptureGNOMESettingsChanged))
		assert.Zero(t, settings.captureCalls)
	})

	t.Run("pre-capture resolver error", func(t *testing.T) {
		fail := false
		settings := &publicationCaptureGNOMESettings{
			resolve: func(context.Context, string, string, string, int) (string, error) {
				if fail {
					return "", errors.New("private-resolver-canary")
				}
				return "/synthetic/", nil
			},
		}
		_, selection := publicationCaptureGNOMESelectionFor(t, settings, "private-target-canary")
		fail = true
		captured, err := capturePublicationGNOME(context.Background(), selection)
		assert.Equal(t, publicationCapture{}, captured)
		assertPublicationCaptureGNOMEError(t, err, string(publicationCaptureGNOMESettingsChanged))
		assert.Zero(t, settings.captureCalls)
		assert.NotContains(t, err.Error(), "private-resolver-canary")
		assert.NotContains(t, err.Error(), "private-target-canary")
		require.NotErrorIs(t, err, context.Canceled)
		assert.NotErrorIs(t, err, context.DeadlineExceeded)
	})

	t.Run("post-capture path drift discards output", func(t *testing.T) {
		changed := false
		settings := &publicationCaptureGNOMESettings{
			resolve: func(_ context.Context, _, _, _ string, _ int) (string, error) {
				if changed {
					return "/changed/", nil
				}
				return "/synthetic/", nil
			},
		}
		_, selection := publicationCaptureGNOMESelectionFor(t, settings, "desktop")
		settings.capture = func(_ context.Context, targetID string, refs []SettingRef) (SettingsCapture, error) {
			changed = true
			return SettingsCapture{
				Entries: []model.Entry{publicationCaptureGNOMEEntry(targetID, refs[0], model.SettingReset, nil)},
			}, nil
		}
		captured, err := capturePublicationGNOME(context.Background(), selection)
		assert.Equal(t, publicationCapture{}, captured)
		assertPublicationCaptureGNOMEError(t, err, string(publicationCaptureGNOMESettingsChanged))
	})

	t.Run("post-capture resolver error", func(t *testing.T) {
		fail := false
		settings := &publicationCaptureGNOMESettings{
			resolve: func(context.Context, string, string, string, int) (string, error) {
				if fail {
					return "", errors.New("private-post-resolver-canary")
				}
				return "/synthetic/", nil
			},
		}
		_, selection := publicationCaptureGNOMESelectionFor(t, settings, "desktop")
		settings.capture = func(_ context.Context, targetID string, refs []SettingRef) (SettingsCapture, error) {
			fail = true
			return SettingsCapture{
				Entries: []model.Entry{publicationCaptureGNOMEEntry(targetID, refs[0], model.SettingReset, nil)},
			}, nil
		}
		captured, err := capturePublicationGNOME(context.Background(), selection)
		assert.Equal(t, publicationCapture{}, captured)
		assertPublicationCaptureGNOMEError(t, err, string(publicationCaptureGNOMESettingsChanged))
		assert.NotContains(t, err.Error(), "private-post-resolver-canary")
		require.NotErrorIs(t, err, context.Canceled)
		assert.NotErrorIs(t, err, context.DeadlineExceeded)
	})
}

func TestCapturePublicationGNOMEResolverCancellationClassifiesSafely(t *testing.T) {
	for _, phase := range []string{"pre", "post"} {
		for _, sentinel := range []error{context.Canceled, context.DeadlineExceeded} {
			for _, wrapped := range []bool{false, true} {
				name := fmt.Sprintf("%s/%s/wrapped-%t", phase, sentinel, wrapped)
				t.Run(name, func(t *testing.T) {
					resolverCanary := "private-resolver-cause-canary"
					var resolverErr error
					settings := &publicationCaptureGNOMESettings{
						resolve: func(ctx context.Context, _, _, _ string, _ int) (string, error) {
							assert.NoError(t, ctx.Err(), "the supplied context remains live during resolver failure")
							if resolverErr != nil {
								return "", resolverErr
							}
							return "/synthetic/", nil
						},
					}
					fixture, selection := publicationCaptureGNOMESelectionFor(t, settings, "private-target-canary")
					cause := sentinel
					if wrapped {
						cause = fmt.Errorf("%s: %w", resolverCanary, sentinel)
					}
					if phase == "pre" {
						resolverErr = cause
					} else {
						settings.capture = func(_ context.Context, targetID string, refs []SettingRef) (SettingsCapture, error) {
							resolverErr = cause
							value := &model.VariantValue{Type: "s", Text: "'resolver-value-canary'"}
							return SettingsCapture{
								Entries: []model.Entry{
									publicationCaptureGNOMEEntry(targetID, refs[0], model.SettingPresent, value),
								},
							}, nil
						}
					}

					ctx := context.Background()
					captured, err := capturePublicationGNOME(ctx, selection)
					assert.Equal(t, publicationCapture{}, captured)
					require.ErrorIs(t, err, sentinel)
					assertPublicationCaptureGNOMEError(t, err, string(publicationCaptureReasonCanceled))
					require.NoError(t, errors.Unwrap(err), "the raw resolver error must not be in the unwrap chain")
					assert.NotContains(t, err.Error(), resolverCanary)
					assert.NotContains(t, err.Error(), "private-target-canary")
					assert.NotContains(t, err.Error(), "resolver-value-canary")
					assert.NotContains(t, err.Error(), selection.settingRefs[0].SchemaID)
					assert.Zero(t, settings.backendCalls)
					assert.Zero(t, fixture.capture.calls)
					if phase == "pre" {
						assert.Zero(t, settings.captureCalls)
						assert.Equal(t, 1, settings.resolveCalls)
					} else {
						assert.Equal(t, 1, settings.captureCalls)
						assert.Equal(t, len(selection.settingRefs)+1, settings.resolveCalls)
					}

					captureCalls := settings.captureCalls
					ordinaryCanary := "private-next-resolver-error-canary"
					resolverErr = errors.New(ordinaryCanary)
					ordinary, ordinaryErr := capturePublicationGNOME(ctx, selection)
					assert.Equal(t, publicationCapture{}, ordinary)
					assertPublicationCaptureGNOMEError(t, ordinaryErr, string(publicationCaptureGNOMESettingsChanged))
					require.NotErrorIs(t, ordinaryErr, context.Canceled)
					require.NotErrorIs(t, ordinaryErr, context.DeadlineExceeded)
					require.NoError(t, errors.Unwrap(ordinaryErr), "ordinary resolver errors must not be exposed")
					assert.NotContains(t, ordinaryErr.Error(), ordinaryCanary)
					assert.NotContains(t, ordinaryErr.Error(), resolverCanary)
					assert.NotContains(t, ordinaryErr.Error(), "private-target-canary")
					assert.NotContains(t, ordinaryErr.Error(), "resolver-value-canary")
					assert.NotContains(t, ordinaryErr.Error(), selection.settingRefs[0].SchemaID)
					assert.Equal(t, captureCalls, settings.captureCalls)
					assert.Zero(t, settings.backendCalls)
					assert.Zero(t, fixture.capture.calls)

					resolverErr = nil
					settings.capture = func(_ context.Context, targetID string, refs []SettingRef) (SettingsCapture, error) {
						entries := make([]model.Entry, 0, len(refs))
						for _, ref := range refs {
							entries = append(
								entries,
								publicationCaptureGNOMEEntry(targetID, ref, model.SettingReset, nil),
							)
						}
						return SettingsCapture{Entries: entries}, nil
					}
					healthy, healthyErr := capturePublicationGNOME(ctx, selection)
					require.NoError(t, healthyErr)
					assert.True(
						t,
						healthy.complete,
						"a safe-cause value from one check must not poison a later healthy operation",
					)
					assert.Len(t, healthy.observations, len(selection.settingRefs))
				})
			}
		}
	}
}

func TestCapturePublicationGNOMEClearsPartialErrorsAndKeepsOnlyCancellation(t *testing.T) {
	t.Run("provider partial output and error canary", func(t *testing.T) {
		settings := &publicationCaptureGNOMESettings{}
		_, selection := publicationCaptureGNOMESelectionFor(t, settings, "private-target-canary")
		settings.capture = func(_ context.Context, targetID string, refs []SettingRef) (SettingsCapture, error) {
			return SettingsCapture{
				Entries: []model.Entry{publicationCaptureGNOMEEntry(targetID, refs[0], model.SettingReset, nil)},
			}, errors.New(
				"private-value-path-provider-canary",
			)
		}
		captured, err := capturePublicationGNOME(context.Background(), selection)
		assert.Equal(t, publicationCapture{}, captured)
		assertPublicationCaptureGNOMEError(t, err, string(publicationCaptureReasonProvider))
		assert.NotContains(t, err.Error(), "private-value-path-provider-canary")
		assert.NotContains(t, err.Error(), "private-target-canary")
	})

	t.Run("provider cancellation", func(t *testing.T) {
		settings := &publicationCaptureGNOMESettings{}
		_, selection := publicationCaptureGNOMESelectionFor(t, settings, "desktop")
		settings.capture = func(_ context.Context, targetID string, refs []SettingRef) (SettingsCapture, error) {
			return SettingsCapture{
				Entries: []model.Entry{publicationCaptureGNOMEEntry(targetID, refs[0], model.SettingReset, nil)},
			}, context.Canceled
		}
		captured, err := capturePublicationGNOME(context.Background(), selection)
		assert.Equal(t, publicationCapture{}, captured)
		require.ErrorIs(t, err, context.Canceled)
		assertPublicationCaptureGNOMEError(t, err, string(publicationCaptureReasonCanceled))
	})

	t.Run("pre-cancellation avoids ports", func(t *testing.T) {
		settings := &publicationCaptureGNOMESettings{}
		_, selection := publicationCaptureGNOMESelectionFor(t, settings, "desktop")
		settings.resolveCalls = 0
		ctx, cancel := context.WithCancel(context.Background())
		cancel()
		captured, err := capturePublicationGNOME(ctx, selection)
		assert.Equal(t, publicationCapture{}, captured)
		assertPublicationCaptureGNOMEError(t, err, string(publicationCaptureReasonCanceled))
		assert.Zero(t, settings.resolveCalls)
		assert.Zero(t, settings.captureCalls)
	})

	t.Run("deadline classification", func(t *testing.T) {
		settings := &publicationCaptureGNOMESettings{}
		_, selection := publicationCaptureGNOMESelectionFor(t, settings, "desktop")
		settings.capture = func(context.Context, string, []SettingRef) (SettingsCapture, error) {
			return SettingsCapture{}, fmt.Errorf("opaque deadline: %w", context.DeadlineExceeded)
		}
		captured, err := capturePublicationGNOME(context.Background(), selection)
		assert.Equal(t, publicationCapture{}, captured)
		require.ErrorIs(t, err, context.DeadlineExceeded)
		assertPublicationCaptureGNOMEError(t, err, string(publicationCaptureReasonCanceled))
	})
}

func TestCapturePublicationGNOMERejectsInvalidSelectedInputs(t *testing.T) {
	for _, test := range []struct {
		name   string
		mutate func(*publicationSelection)
	}{
		{name: "missing context", mutate: func(selection *publicationSelection) { selection.context = nil }},
		{name: "missing settings port", mutate: func(selection *publicationSelection) { selection.context.settings = nil }},
		{name: "missing refs", mutate: func(selection *publicationSelection) { selection.settingRefs = nil }},
		{name: "duplicate refs", mutate: func(selection *publicationSelection) { selection.settingRefs[1] = selection.settingRefs[0] }},
		{name: "portable mismatch", mutate: func(selection *publicationSelection) { selection.portable.ID = "other" }},
		{name: "file source", mutate: func(selection *publicationSelection) { selection.target.Source = model.SourceFiles }},
	} {
		t.Run(test.name, func(t *testing.T) {
			settings := &publicationCaptureGNOMESettings{}
			_, selection := publicationCaptureGNOMESelectionFor(t, settings, "desktop")
			test.mutate(&selection)
			captured, err := capturePublicationGNOME(context.Background(), selection)
			assert.Equal(t, publicationCapture{}, captured)
			assertPublicationCaptureGNOMEError(t, err, string(publicationCaptureReasonInput))
			assert.Zero(t, settings.captureCalls)
		})
	}
}

func TestCapturePublicationGNOMECombinedCountOverageIsBounded(t *testing.T) {
	settings := &publicationCaptureGNOMESettings{}
	_, selection := publicationCaptureGNOMESelectionFor(t, settings, "desktop")
	settings.capture = func(_ context.Context, targetID string, refs []SettingRef) (SettingsCapture, error) {
		unknown := make([]model.EntryKey, 0, len(refs))
		for _, ref := range refs {
			unknown = append(unknown, publicationCaptureGNOMEUnknown(targetID, ref))
		}
		return SettingsCapture{
			Entries: []model.Entry{publicationCaptureGNOMEEntry(targetID, refs[0], model.SettingReset, nil)},
			Unknown: unknown,
		}, nil
	}
	captured, err := capturePublicationGNOME(context.Background(), selection)
	assert.Equal(t, publicationCapture{}, captured)
	assertPublicationCaptureGNOMEError(t, err, string(publicationCaptureReasonBounds))
}

func publicationRegistryConfig(
	repository *atprotoMaterialRepository,
	session *atproto.Session,
) PublicationRegistryConfig {
	return PublicationRegistryConfig{DID: atprotoMaterialDID, Session: session, Reader: repository.reader()}
}

func publicationRegistrySession() *atproto.Session {
	return &atproto.Session{DID: atprotoMaterialDID, Scopes: atproto.RequestedLoginScopes()}
}

func publicationWithoutRegistryScope() *atproto.Session {
	return &atproto.Session{DID: atprotoMaterialDID, Scopes: atproto.VaultScopes()}
}

func TestReadPublishedRegistryVerifiesTheIndexedVault(t *testing.T) {
	ctx := context.Background()
	binding := atprotoMaterialBinding(atprotoMaterialDID)
	repository := newATProtoMaterialRepository(t, atprotoMaterialDID)
	repository.setRecords(t, atprotoMaterialRegistryRecords(t, binding, ""))

	registry, err := ReadPublishedRegistry(ctx, publicationRegistryConfig(repository, publicationRegistrySession()))
	require.NoError(t, err)
	assert.Equal(t, RegistryVerified, registry.Status)
	require.Len(t, registry.Vaults, 1)
	assert.Equal(t, binding.Vault, registry.Vaults[0].Vault)
	assert.Equal(t, atprotoMaterialHeadURI(), registry.Vaults[0].Head)
	assert.Empty(t, registry.Vaults[0].Alias)
	assert.Equal(t, 0, repository.uploadCount())
	assert.Equal(t, 0, repository.applyCount())
}

func TestReadPublishedRegistryKeepsAnUngrantedRegistryApartFromAnAbsentOne(t *testing.T) {
	ctx := context.Background()
	binding := atprotoMaterialBinding(atprotoMaterialDID)

	withoutRecord := newATProtoMaterialRepository(t, atprotoMaterialDID)
	withoutRecord.setRecords(t, atprotoMaterialGenesisRecords(t, binding))
	absent, err := ReadPublishedRegistry(
		ctx,
		publicationRegistryConfig(withoutRecord, publicationRegistrySession()),
	)
	require.NoError(t, err)
	assert.Equal(t, RegistryAbsent, absent.Status)
	assert.Empty(t, absent.Vaults)

	withoutGrant := newATProtoMaterialRepository(t, atprotoMaterialDID)
	withoutGrant.setRecords(t, atprotoMaterialRegistryRecords(t, binding, ""))
	unavailable, err := ReadPublishedRegistry(
		ctx,
		publicationRegistryConfig(withoutGrant, publicationWithoutRegistryScope()),
	)
	require.NoError(t, err)
	assert.Equal(t, RegistryUnavailable, unavailable.Status)
	assert.Empty(t, unavailable.Vaults)
	assert.NotEqual(t, absent.Status, unavailable.Status)

	present, err := ReadPublishedRegistry(
		ctx,
		publicationRegistryConfig(newATProtoMaterialRepository(
			t,
			atprotoMaterialDID,
		), publicationRegistrySession()),
	)
	require.NoError(t, err)
	assert.Equal(t, RegistryAbsent, present.Status)
}

func TestResolvePublishedVaultUsesTheRegistryOnlyWhenItVerifies(t *testing.T) {
	ctx := context.Background()
	binding := atprotoMaterialBinding(atprotoMaterialDID)

	verified := newATProtoMaterialRepository(t, atprotoMaterialDID)
	verified.setRecords(t, atprotoMaterialRegistryRecords(t, binding, "main"))
	resolved, err := ResolvePublishedVault(
		ctx,
		publicationRegistryConfig(verified, publicationRegistrySession()),
	)
	require.NoError(t, err)
	assert.Equal(t, binding.Vault, resolved.Vault)
	assert.Equal(t, publication.KeyLayoutOriginal, resolved.KeyLayout)
	assert.Equal(t, RegistryVerified, resolved.Registry.Status)
	require.Len(t, resolved.Registry.Vaults, 1)
	assert.Equal(t, "main", resolved.Registry.Vaults[0].Alias)

	absent := newATProtoMaterialRepository(t, atprotoMaterialDID)
	absent.setRecords(t, atprotoMaterialGenesisRecords(t, binding))
	resolved, err = ResolvePublishedVault(ctx, publicationRegistryConfig(absent, publicationRegistrySession()))
	require.NoError(t, err)
	assert.Equal(t, binding.Vault, resolved.Vault)
	assert.Equal(t, publication.KeyLayoutOriginal, resolved.KeyLayout)
	assert.Equal(t, RegistryAbsent, resolved.Registry.Status)
	assert.Empty(t, resolved.Registry.Vaults)

	unavailable := newATProtoMaterialRepository(t, atprotoMaterialDID)
	unavailable.setRecords(t, atprotoMaterialRegistryRecords(t, binding, ""))
	resolved, err = ResolvePublishedVault(
		ctx,
		publicationRegistryConfig(unavailable, publicationWithoutRegistryScope()),
	)
	require.NoError(t, err)
	assert.Equal(t, binding.Vault, resolved.Vault)
	assert.Equal(t, RegistryUnavailable, resolved.Registry.Status)
	assert.Empty(t, resolved.Registry.Vaults)

	corrupt := newATProtoMaterialRepository(t, atprotoMaterialDID)
	corrupt.setRecords(t, atprotoMaterialRegistryRecordsWithEntry(
		t,
		binding,
		func(entry *publication.RegistryEntry) {
			entry.Head = publication.HeadNSID + "/current"
		},
	))
	resolved, err = ResolvePublishedVault(ctx, publicationRegistryConfig(corrupt, publicationRegistrySession()))
	requireATProtoMaterialRefusal(t, err, ErrATProtoMaterialView, "registry_head")
	assert.Equal(t, PublishedVault{}, resolved)
}

func TestResolvePublishedVaultCarriesTheExtraLayout(t *testing.T) {
	ctx := context.Background()
	binding := atprotoMaterialBinding(atprotoMaterialDID)
	binding.Vault = [32]byte{0x64, 0x73}
	binding.KeyLayout = publication.KeyLayoutExtra
	records := atprotoMaterialGenesisRecords(t, binding)
	headKey, err := binding.KeyLayout.HeadRKey(binding.Vault)
	require.NoError(t, err)
	snapshotKey, err := binding.KeyLayout.SnapshotRKey(binding.Vault, "0000000000000000")
	require.NoError(t, err)
	records[atproto.RecordKey{Collection: publication.HeadNSID, RKey: headKey}] =
		records[atproto.RecordKey{Collection: publication.HeadNSID, RKey: materialHeadKey}]
	records[atproto.RecordKey{Collection: publication.SnapshotNSID, RKey: snapshotKey}] =
		records[atproto.RecordKey{Collection: publication.SnapshotNSID, RKey: "0000000000000000"}]
	delete(records, atproto.RecordKey{Collection: publication.HeadNSID, RKey: materialHeadKey})
	delete(records, atproto.RecordKey{Collection: publication.SnapshotNSID, RKey: "0000000000000000"})
	records[atprotoMaterialRegistryKey()] = atprotoMaterialRegistryRecord(t, []publication.RegistryEntry{{
		Vault: binding.Vault, Head: publication.HeadNSID + "/" + headKey,
	}})
	repository := newATProtoMaterialRepository(t, atprotoMaterialDID)
	repository.setRecords(t, records)
	resolved, err := ResolvePublishedVault(
		ctx,
		publicationRegistryConfig(repository, publicationRegistrySession()),
	)
	require.NoError(t, err)
	assert.Equal(t, binding.Vault, resolved.Vault)
	assert.Equal(t, publication.KeyLayoutExtra, resolved.KeyLayout)
	assert.Equal(t, RegistryVerified, resolved.Registry.Status)
}

func TestResolvePublishedVaultRefusesAPublicationWithoutAHead(t *testing.T) {
	ctx := context.Background()
	binding := atprotoMaterialBinding(atprotoMaterialDID)

	headless := newATProtoMaterialRepository(t, atprotoMaterialDID)
	records := atprotoMaterialGenesisRecords(t, binding)
	delete(records, atproto.RecordKey{Collection: publication.HeadNSID, RKey: materialHeadKey})
	headless.setRecords(t, records)
	resolved, err := ResolvePublishedVault(ctx, publicationRegistryConfig(headless, publicationRegistrySession()))
	require.ErrorIs(t, err, ErrPublicationHeadAbsent)
	assert.Equal(t, PublishedVault{}, resolved)

	empty := newATProtoMaterialRepository(t, atprotoMaterialDID)
	empty.setRecords(t, map[atproto.RecordKey][]byte{})
	resolved, err = ResolvePublishedVault(ctx, publicationRegistryConfig(empty, publicationRegistrySession()))
	require.ErrorIs(t, err, ErrPublicationHeadAbsent)
	assert.Equal(t, PublishedVault{}, resolved)
}

func TestReadPublishedRegistryRefusesARegistryItCannotVerify(t *testing.T) {
	ctx := context.Background()
	binding := atprotoMaterialBinding(atprotoMaterialDID)
	otherDID := "did:plc:zyxwvutsrqponmlkjihgfedc"
	entryVault := binding.Vault
	cases := []struct {
		name    string
		reason  string
		records func(t *testing.T) map[atproto.RecordKey][]byte
	}{
		{
			name:   "record at another key",
			reason: "registry_key",
			records: func(t *testing.T) map[atproto.RecordKey][]byte {
				t.Helper()
				records := atprotoMaterialRegistryRecords(t, binding, "")
				record := records[atprotoMaterialRegistryKey()]
				delete(records, atprotoMaterialRegistryKey())
				records[atproto.RecordKey{Collection: publication.RegistryNSID, RKey: "current"}] = record
				return records
			},
		},
		{
			name:   "record that does not verify against its own bytes",
			reason: "registry_round_trip",
			records: func(t *testing.T) map[atproto.RecordKey][]byte {
				t.Helper()
				records := atprotoMaterialGenesisRecords(t, binding)
				records[atprotoMaterialRegistryKey()] = atprotoMaterialBareRegistryRecord(t)
				return records
			},
		},
		{
			name:   "entry naming another repository",
			reason: "registry_round_trip",
			records: func(t *testing.T) map[atproto.RecordKey][]byte {
				t.Helper()
				record, err := atprototest.BuildRecord(
					publication.RegistryNSID,
					materialRegistryKey,
					map[string]any{
						"schemaVersion": publication.SchemaVersion,
						"vaults": []any{map[string]any{
							"vault": entryVault[:],
							"head":  "at://" + otherDID + "/" + publication.HeadNSID + "/" + materialHeadKey,
						}},
					},
				)
				require.NoError(t, err)
				records := atprotoMaterialGenesisRecords(t, binding)
				records[atprotoMaterialRegistryKey()] = record.Data
				return records
			},
		},
		{
			name:   "entry naming a head at another key",
			reason: "registry_head",
			records: func(t *testing.T) map[atproto.RecordKey][]byte {
				t.Helper()
				return atprotoMaterialRegistryRecordsWithEntry(t, binding, func(entry *publication.RegistryEntry) {
					entry.Head = publication.HeadNSID + "/current"
				})
			},
		},
		{
			name:   "entry naming another collection",
			reason: "registry_head",
			records: func(t *testing.T) map[atproto.RecordKey][]byte {
				t.Helper()
				return atprotoMaterialRegistryRecordsWithEntry(t, binding, func(entry *publication.RegistryEntry) {
					entry.Head = publication.SnapshotNSID + "/" + materialHeadKey
				})
			},
		},
		{
			name:   "entry naming a different vault than the head",
			reason: "registry_vault",
			records: func(t *testing.T) map[atproto.RecordKey][]byte {
				t.Helper()
				return atprotoMaterialRegistryRecordsWithEntry(t, binding, func(entry *publication.RegistryEntry) {
					entry.Vault = [32]byte{9, 9, 9}
				})
			},
		},
		{
			name:   "registry without a published head",
			reason: "registry_head",
			records: func(t *testing.T) map[atproto.RecordKey][]byte {
				t.Helper()
				records := atprotoMaterialRegistryRecords(t, binding, "")
				delete(records, atproto.RecordKey{Collection: publication.HeadNSID, RKey: materialHeadKey})
				return records
			},
		},
	}
	for _, testCase := range cases {
		t.Run(testCase.name, func(t *testing.T) {
			repository := newATProtoMaterialRepository(t, atprotoMaterialDID)
			repository.setRecords(t, testCase.records(t))
			registry, err := ReadPublishedRegistry(
				ctx,
				publicationRegistryConfig(repository, publicationRegistrySession()),
			)
			requireATProtoMaterialRefusal(t, err, ErrATProtoMaterialView, testCase.reason)
			assert.Equal(t, PublishedRegistry{}, registry)
			assert.Equal(t, 0, repository.applyCount())
		})
	}
}

func TestReadPublishedRegistryCannotVerifyTwoEntriesAgainstOneHead(t *testing.T) {
	ctx := context.Background()
	binding := atprotoMaterialBinding(atprotoMaterialDID)
	vault := binding.Vault
	head := atprotoMaterialHeadURI()
	record, err := atprototest.BuildRecord(
		publication.RegistryNSID,
		materialRegistryKey,
		map[string]any{
			"schemaVersion": publication.SchemaVersion,
			"vaults": []any{
				map[string]any{"vault": vault[:], "head": head},
				map[string]any{"vault": []byte{7, 7, 7, 7, 7, 7, 7, 7, 7, 7, 7, 7, 7, 7, 7, 7,
					7, 7, 7, 7, 7, 7, 7, 7, 7, 7, 7, 7, 7, 7, 7, 7}, "head": head},
			},
		},
	)
	require.NoError(t, err)
	records := atprotoMaterialGenesisRecords(t, binding)
	records[atprotoMaterialRegistryKey()] = record.Data

	repository := newATProtoMaterialRepository(t, atprotoMaterialDID)
	repository.setRecords(t, records)
	registry, err := ReadPublishedRegistry(ctx, publicationRegistryConfig(repository, publicationRegistrySession()))
	requireATProtoMaterialRefusal(t, err, ErrATProtoMaterialView, "registry_round_trip")
	assert.Empty(t, registry.Vaults)
	assert.Equal(t, 0, repository.applyCount())
}

func TestReadPublishedRegistryRefusesAnUnboundIdentityOrScopeSet(t *testing.T) {
	ctx := context.Background()
	binding := atprotoMaterialBinding(atprotoMaterialDID)
	repository := newATProtoMaterialRepository(t, atprotoMaterialDID)
	repository.setRecords(t, atprotoMaterialRegistryRecords(t, binding, ""))
	otherDID := "did:plc:zyxwvutsrqponmlkjihgfedc"

	for _, test := range []struct {
		name   string
		config PublicationRegistryConfig
		class  error
	}{
		{name: "session-account-differs", config: PublicationRegistryConfig{
			DID:     atprotoMaterialDID,
			Session: &atproto.Session{DID: otherDID, Scopes: atproto.RequestedLoginScopes()},
			Reader:  repository.reader(),
		}, class: ErrPublicationRegistryIdentity},
		{name: "document-id-differs", config: PublicationRegistryConfig{
			DID: atprotoMaterialDID, Session: publicationRegistrySession(), Reader: repository.readerFor(otherDID),
		}, class: ErrPublicationRegistryIdentity},
		{name: "incomplete-configuration", config: PublicationRegistryConfig{
			DID: atprotoMaterialDID, Session: nil, Reader: repository.reader(),
		}, class: ErrPublicationRegistryInput},
	} {
		t.Run(test.name, func(t *testing.T) {
			registry, err := ReadPublishedRegistry(ctx, test.config)
			require.ErrorIs(t, err, test.class)
			assert.Equal(t, PublishedRegistry{}, registry)
		})
	}

	withoutPublicationScopes := &atproto.Session{
		DID:    atprotoMaterialDID,
		Scopes: []string{"atproto", "repo:" + publication.RegistryNSID},
	}
	registry, err := ReadPublishedRegistry(ctx, PublicationRegistryConfig{
		DID:     atprotoMaterialDID,
		Session: withoutPublicationScopes,
		Reader:  repository.reader(),
	})
	require.ErrorIs(t, err, atproto.ErrInsufficientPublicationScope)
	assert.Equal(t, PublishedRegistry{}, registry)
}

func atprotoMaterialRegistryRecords(
	t *testing.T,
	binding publicationstate.Binding,
	alias string,
) map[atproto.RecordKey][]byte {
	t.Helper()
	records := atprotoMaterialGenesisRecords(t, binding)
	records[atprotoMaterialRegistryKey()] = atprotoMaterialRegistryRecord(t, []publication.RegistryEntry{{
		Vault: binding.Vault,
		Head:  atprotoMaterialHeadURI(),
		Alias: alias,
	}})
	return records
}

func atprotoMaterialRegistryRecordsWithEntry(
	t *testing.T,
	binding publicationstate.Binding,
	mutate func(*publication.RegistryEntry),
) map[atproto.RecordKey][]byte {
	t.Helper()
	entry := publication.RegistryEntry{Vault: binding.Vault, Head: atprotoMaterialHeadURI()}
	mutate(&entry)
	records := atprotoMaterialGenesisRecords(t, binding)
	records[atprotoMaterialRegistryKey()] = atprotoMaterialRegistryRecord(t, []publication.RegistryEntry{entry})
	return records
}

func atprotoMaterialRegistryRecord(
	t *testing.T,
	entries []publication.RegistryEntry,
) []byte {
	t.Helper()
	encoded, err := publication.EncodeRegistry(publication.RegistryRecord{
		SchemaVersion: publication.SchemaVersion,
		Vaults:        entries,
	})
	require.NoError(t, err)
	return encoded
}

func atprotoMaterialBareRegistryRecord(t *testing.T) []byte {
	t.Helper()
	record, err := atprototest.BuildRecord(
		publication.RegistryNSID,
		materialRegistryKey,
		map[string]any{"schemaVersion": publication.SchemaVersion},
	)
	require.NoError(t, err)
	return record.Data
}

func atprotoMaterialRegistryKey() atproto.RecordKey {
	return atproto.RecordKey{Collection: publication.RegistryNSID, RKey: materialRegistryKey}
}

func atprotoMaterialHeadURI() string {
	return publication.HeadNSID + "/" + materialHeadKey
}

func TestResolvePublishedVaultLeavesAmbiguousHeadFallbackUnselected(t *testing.T) {
	ctx := context.Background()
	original := atprotoMaterialBinding(atprotoMaterialDID)
	extra := original
	extra.Vault = [32]byte{0x65, 0x74}
	extra.KeyLayout = publication.KeyLayoutExtra
	records := atprotoMaterialGenesisRecords(t, original)
	for key, data := range atprotoMaterialGenesisRecords(t, extra) {
		switch key.Collection {
		case publication.SnapshotNSID:
			remote, err := extra.KeyLayout.SnapshotRKey(extra.Vault, key.RKey)
			require.NoError(t, err)
			records[atproto.RecordKey{Collection: publication.SnapshotNSID, RKey: remote}] = data
		case publication.HeadNSID:
			remote, err := extra.KeyLayout.HeadRKey(extra.Vault)
			require.NoError(t, err)
			records[atproto.RecordKey{Collection: publication.HeadNSID, RKey: remote}] = data
		default:
			require.FailNowf(t, "unexpected genesis collection", "%q", key.Collection)
		}
	}

	for name, mutate := range map[string]func(map[atproto.RecordKey][]byte){
		"self-and-extra": func(map[atproto.RecordKey][]byte) {},
		"extra-only": func(caseRecords map[atproto.RecordKey][]byte) {
			delete(caseRecords, atproto.RecordKey{Collection: publication.HeadNSID, RKey: materialHeadKey})
			delete(caseRecords, atproto.RecordKey{Collection: publication.SnapshotNSID, RKey: "0000000000000000"})
		},
	} {
		t.Run(name, func(t *testing.T) {
			caseRecords := make(map[atproto.RecordKey][]byte, len(records))
			maps.Copy(caseRecords, records)
			mutate(caseRecords)
			repository := newATProtoMaterialRepository(t, atprotoMaterialDID)
			repository.setRecords(t, caseRecords)
			resolved, err := ResolvePublishedVault(
				ctx, publicationRegistryConfig(repository, publicationRegistrySession()),
			)
			require.NoError(t, err)
			assert.Equal(t, [32]byte{}, resolved.Vault)
			assert.Equal(t, RegistryAbsent, resolved.Registry.Status)
		})
	}
}

func TestResolvePublishedVaultReturnsTheWholeVerifiedRegistry(t *testing.T) {
	ctx := context.Background()
	original := atprotoMaterialBinding(atprotoMaterialDID)
	extra := original
	extra.Vault = [32]byte{0x66, 0x75}
	extra.KeyLayout = publication.KeyLayoutExtra
	records := atprotoMaterialGenesisRecords(t, original)
	for key, data := range atprotoMaterialGenesisRecords(t, extra) {
		switch key.Collection {
		case publication.SnapshotNSID:
			remote, err := extra.KeyLayout.SnapshotRKey(extra.Vault, key.RKey)
			require.NoError(t, err)
			records[atproto.RecordKey{Collection: publication.SnapshotNSID, RKey: remote}] = data
		case publication.HeadNSID:
			remote, err := extra.KeyLayout.HeadRKey(extra.Vault)
			require.NoError(t, err)
			records[atproto.RecordKey{Collection: publication.HeadNSID, RKey: remote}] = data
		default:
			require.FailNowf(t, "unexpected genesis collection", "%q", key.Collection)
		}
	}
	extraHead, err := extra.KeyLayout.HeadRKey(extra.Vault)
	require.NoError(t, err)
	records[atprotoMaterialRegistryKey()] = atprotoMaterialRegistryRecord(t, []publication.RegistryEntry{
		{Vault: original.Vault, Head: publication.HeadNSID + "/" + publication.HeadRKeySelf},
		{Vault: extra.Vault, Head: publication.HeadNSID + "/" + extraHead},
	})
	repository := newATProtoMaterialRepository(t, atprotoMaterialDID)
	repository.setRecords(t, records)
	resolved, err := ResolvePublishedVault(ctx, publicationRegistryConfig(repository, publicationRegistrySession()))
	require.NoError(t, err)
	assert.Equal(t, [32]byte{}, resolved.Vault)
	assert.Equal(t, publication.KeyLayout(""), resolved.KeyLayout)
	assert.Equal(t, RegistryVerified, resolved.Registry.Status)
	assert.Len(t, resolved.Registry.Vaults, 2)
}

func TestReadPublishedRegistryRefusesABadExtraHeadReference(t *testing.T) {
	ctx := context.Background()
	binding := atprotoMaterialBinding(atprotoMaterialDID)
	binding.Vault = [32]byte{0x69, 0x78}
	binding.KeyLayout = publication.KeyLayoutExtra
	headKey, err := binding.KeyLayout.HeadRKey(binding.Vault)
	require.NoError(t, err)
	snapshotKey, err := binding.KeyLayout.SnapshotRKey(binding.Vault, "0000000000000000")
	require.NoError(t, err)
	base := atprotoMaterialGenesisRecords(t, binding)
	base[atproto.RecordKey{Collection: publication.HeadNSID, RKey: headKey}] =
		base[atproto.RecordKey{Collection: publication.HeadNSID, RKey: materialHeadKey}]
	base[atproto.RecordKey{Collection: publication.SnapshotNSID, RKey: snapshotKey}] =
		base[atproto.RecordKey{Collection: publication.SnapshotNSID, RKey: "0000000000000000"}]
	delete(base, atproto.RecordKey{Collection: publication.HeadNSID, RKey: materialHeadKey})
	delete(base, atproto.RecordKey{Collection: publication.SnapshotNSID, RKey: "0000000000000000"})

	foreign, err := publication.KeyLayoutExtra.HeadRKey([32]byte{0x6a, 0x79})
	require.NoError(t, err)
	for name, entry := range map[string]publication.RegistryEntry{
		"missing": {Vault: binding.Vault, Head: publication.HeadNSID + "/" + headKey},
		"foreign": {Vault: binding.Vault, Head: publication.HeadNSID + "/" + foreign},
	} {
		t.Run(name, func(t *testing.T) {
			records := make(map[atproto.RecordKey][]byte, len(base)+1)
			maps.Copy(records, base)
			if name == "missing" {
				delete(records, atproto.RecordKey{Collection: publication.HeadNSID, RKey: headKey})
			}
			records[atprotoMaterialRegistryKey()] = atprotoMaterialRegistryRecord(
				t, []publication.RegistryEntry{entry},
			)
			repository := newATProtoMaterialRepository(t, atprotoMaterialDID)
			repository.setRecords(t, records)
			_, err := ReadPublishedRegistry(
				ctx, publicationRegistryConfig(repository, publicationRegistrySession()),
			)
			requireATProtoMaterialRefusal(t, err, ErrATProtoMaterialView, "registry_head")
		})
	}
}

func TestResolvePublishedVaultDoesNotInferFromAnIncompleteRegistry(t *testing.T) {
	ctx := context.Background()
	original := atprotoMaterialBinding(atprotoMaterialDID)
	extra := original
	extra.Vault = [32]byte{0x7a, 0x89}
	extra.KeyLayout = publication.KeyLayoutExtra
	records := atprotoMaterialGenesisRecords(t, original)
	for key, data := range atprotoMaterialGenesisRecords(t, extra) {
		switch key.Collection {
		case publication.SnapshotNSID:
			remote, err := extra.KeyLayout.SnapshotRKey(extra.Vault, key.RKey)
			require.NoError(t, err)
			records[atproto.RecordKey{Collection: publication.SnapshotNSID, RKey: remote}] = data
		case publication.HeadNSID:
			remote, err := extra.KeyLayout.HeadRKey(extra.Vault)
			require.NoError(t, err)
			records[atproto.RecordKey{Collection: publication.HeadNSID, RKey: remote}] = data
		default:
			require.FailNowf(t, "unexpected genesis collection", "%q", key.Collection)
		}
	}
	records[atprotoMaterialRegistryKey()] = atprotoMaterialRegistryRecord(t, []publication.RegistryEntry{{
		Vault: original.Vault, Head: publication.HeadNSID + "/" + publication.HeadRKeySelf,
	}})
	repository := newATProtoMaterialRepository(t, atprotoMaterialDID)
	repository.setRecords(t, records)
	resolved, err := ResolvePublishedVault(ctx, publicationRegistryConfig(repository, publicationRegistrySession()))
	require.NoError(t, err)
	assert.Equal(t, [32]byte{}, resolved.Vault)
	assert.Equal(t, RegistryVerified, resolved.Registry.Status)
	assert.Len(t, resolved.Registry.Vaults, 1)
}

func TestResolvePublishedVaultUsesTheRegistryDefault(t *testing.T) {
	ctx := context.Background()
	original := atprotoMaterialBinding(atprotoMaterialDID)
	extra := original
	extra.Vault = [32]byte{0x7d, 0x8c}
	extra.KeyLayout = publication.KeyLayoutExtra
	records := atprotoMaterialGenesisRecords(t, original)
	for key, data := range atprotoMaterialGenesisRecords(t, extra) {
		switch key.Collection {
		case publication.SnapshotNSID:
			remote, err := extra.KeyLayout.SnapshotRKey(extra.Vault, key.RKey)
			require.NoError(t, err)
			records[atproto.RecordKey{Collection: publication.SnapshotNSID, RKey: remote}] = data
		case publication.HeadNSID:
			remote, err := extra.KeyLayout.HeadRKey(extra.Vault)
			require.NoError(t, err)
			records[atproto.RecordKey{Collection: publication.HeadNSID, RKey: remote}] = data
		default:
			require.FailNowf(t, "unexpected genesis collection", "%q", key.Collection)
		}
	}
	extraHead, err := extra.KeyLayout.HeadRKey(extra.Vault)
	require.NoError(t, err)
	records[atprotoMaterialRegistryKey()] = atprotoMaterialRegistryRecord(t, []publication.RegistryEntry{
		{Vault: original.Vault, Head: publication.HeadNSID + "/" + publication.HeadRKeySelf},
		{Vault: extra.Vault, Head: publication.HeadNSID + "/" + extraHead},
	})
	repository := newATProtoMaterialRepository(t, atprotoMaterialDID)
	repository.setRecords(t, records)
	// Re-encode the registry with the extra vault as the default.
	record, err := publication.DecodeRegistry(records[atprotoMaterialRegistryKey()])
	require.NoError(t, err)
	record.Default = extra.Vault
	encoded, err := publication.EncodeRegistry(record)
	require.NoError(t, err)
	records[atprotoMaterialRegistryKey()] = encoded
	repository.setRecords(t, records)
	resolved, err := ResolvePublishedVault(ctx, publicationRegistryConfig(repository, publicationRegistrySession()))
	require.NoError(t, err)
	assert.Equal(t, extra.Vault, resolved.Vault)
	assert.Equal(t, publication.KeyLayoutExtra, resolved.KeyLayout)
}

type settingsTestBackend struct {
	values  map[string]syncengine.SettingValue
	locked  map[string]struct{}
	sets    []string
	resets  []string
	observe error
	mutate  error
	effect  func()
}

func newSettingsTestBackend() *settingsTestBackend {
	return &settingsTestBackend{
		values: make(map[string]syncengine.SettingValue),
		locked: make(map[string]struct{}),
	}
}

func settingsTestIdentity(key model.EntryKey) string {
	return key.SchemaID + "\x00" + key.SettingsPath + "\x00" + key.SettingKey
}

func (backend *settingsTestBackend) Observe(
	_ context.Context,
	key model.EntryKey,
) (syncengine.SettingValue, error) {
	if backend.observe != nil {
		return syncengine.SettingValue{}, backend.observe
	}
	value := backend.values[settingsTestIdentity(key)]
	_, locked := backend.locked[settingsTestIdentity(key)]
	value.Writable = !locked
	return value, nil
}

func (backend *settingsTestBackend) Canonicalize(
	_ context.Context,
	_ model.EntryKey,
	valueType, text string,
) (syncengine.SettingValue, error) {
	return syncengine.SettingValue{Present: true, Type: valueType, Text: text, Writable: true}, nil
}

func (backend *settingsTestBackend) Set(
	_ context.Context,
	key model.EntryKey,
	valueType, text string,
) error {
	if backend.mutate != nil {
		if backend.effect != nil {
			backend.effect()
		}
		return backend.mutate
	}
	backend.sets = append(backend.sets, settingsTestIdentity(key))
	backend.values[settingsTestIdentity(key)] = syncengine.SettingValue{
		Present: true, Type: valueType, Text: text, Writable: true,
	}
	return nil
}

func (backend *settingsTestBackend) Reset(_ context.Context, key model.EntryKey) error {
	if backend.mutate != nil {
		return backend.mutate
	}
	backend.resets = append(backend.resets, settingsTestIdentity(key))
	delete(backend.values, settingsTestIdentity(key))
	return nil
}

func settingsTestPolicy(t *testing.T, categories ...string) config.GNOMEPolicy {
	t.Helper()
	policy, err := config.ApprovedGNOMEPolicy(categories)
	require.NoError(t, err)
	return policy
}

func settingsTestConfiguration(t *testing.T) config.Config {
	t.Helper()
	return config.Config{
		Version: config.Version,
		Targets: []config.Target{{
			ID: "desktop", Source: model.SourceGNOME, Mode: config.Review,
			GNOMEPolicy: func() *config.GNOMEPolicy {
				policy := settingsTestPolicy(t, "appearance")
				return &policy
			}(),
		}},
	}
}

func settingsTestRecord(t *testing.T, settings ...publication.SnapshotSetting) []byte {
	t.Helper()
	record := publication.SnapshotRecord{
		SchemaVersion: publication.SchemaVersion, Vault: settingsTestVault(), PublicationID: [16]byte{0x31},
		Segments: []publication.SnapshotSegment{{
			Target: model.Target{ID: "desktop", Source: model.SourceGNOME, SourceVersion: model.SourceVersion},
			Form:   publication.SegmentFormSettings, Settings: settings,
		}},
	}
	raw, err := publication.EncodeSnapshot(record)
	require.NoError(t, err)
	return raw
}

func settingsTestEntry(t *testing.T, key string, value *model.VariantValue) publication.SnapshotSetting {
	t.Helper()
	keys, err := matrix.SelectCategories([]string{"appearance"})
	require.NoError(t, err)
	for _, candidate := range keys {
		if candidate.Key != key {
			continue
		}
		state := model.SettingPresent
		if value == nil {
			state = model.SettingReset
		}
		return publication.SnapshotSetting{
			SchemaID: candidate.SchemaID, Path: "/org/gnome/desktop/interface/",
			Key: candidate.Key, State: state, Value: value,
		}
	}
	require.FailNow(t, "matrix key not found: "+key)
	return publication.SnapshotSetting{}
}

func settingsTestObservedKey(t *testing.T, key string) string {
	t.Helper()
	setting := settingsTestEntry(t, key, nil)
	return setting.SchemaID + "\x00" + setting.Path + "\x00" + key
}

func TestPlanPublicationSettingsReportsChangedAndUnchangedKeys(t *testing.T) {
	backend := newSettingsTestBackend()
	material := settingsTestRecord(t,
		settingsTestEntry(t, "accent-color", &model.VariantValue{Type: "s", Text: "'blue'"}),
		settingsTestEntry(t, "color-scheme", &model.VariantValue{Type: "s", Text: "'prefer-dark'"}),
	)
	backend.values[settingsTestObservedKey(t, "color-scheme")] =
		syncengine.SettingValue{Present: true, Type: "s", Text: "'prefer-dark'"}

	plan, err := PlanPublicationSettings(context.Background(), PublicationSettingsRequest{
		Vault: settingsTestVault(), FloorRevision: 1, Configuration: settingsTestConfiguration(t),
		Record: material, Backend: backend,
	})
	require.NoError(t, err)
	require.Len(t, plan.Operations, 2)
	assert.Equal(t, 1, plan.Changes)
	assert.NotEqual(t, [32]byte{}, plan.Digest)
}

func TestPlanPublicationSettingsRefusesAnUnapprovedKey(t *testing.T) {
	material := settingsTestRecord(t,
		settingsTestEntry(t, "accent-color", &model.VariantValue{Type: "s", Text: "'24h'"}),
	)
	configuration := settingsTestConfiguration(t)
	policy := settingsTestPolicy(t, "fonts")
	configuration.Targets[0].GNOMEPolicy = &policy

	_, err := PlanPublicationSettings(context.Background(), PublicationSettingsRequest{
		Vault: settingsTestVault(), Configuration: configuration, Record: material,
		Backend: newSettingsTestBackend(),
	})
	require.ErrorIs(t, err, ErrPublicationSettings)
}

func TestApplyPublicationSettingsJournalsAndMutates(t *testing.T) {
	ctx := context.Background()
	backend := newSettingsTestBackend()
	material := settingsTestRecord(t,
		settingsTestEntry(t, "accent-color", &model.VariantValue{Type: "s", Text: "'blue'"}),
		settingsTestEntry(t, "color-scheme", nil),
	)
	backend.values[settingsTestObservedKey(t, "color-scheme")] =
		syncengine.SettingValue{Present: true, Type: "s", Text: "'default'"}
	journal, directory := settingsTestJournal(t)
	_ = directory

	request := PublicationSettingsRequest{
		Vault: settingsTestVault(), FloorRevision: 0, Configuration: settingsTestConfiguration(t),
		Record: material, Backend: backend, Journal: journal,
	}
	plan, err := PlanPublicationSettings(ctx, request)
	require.NoError(t, err)
	request.ExpectedPlan = plan.Digest

	report, err := ApplyPublicationSettings(ctx, request)
	require.NoError(t, err)
	assert.Equal(t, 2, report.Applied)
	assert.Equal(t, 0, report.Unchanged)
	assert.Equal(t, []string{settingsTestObservedKey(t, "accent-color")}, backend.sets)
	assert.Equal(t, []string{settingsTestObservedKey(t, "color-scheme")}, backend.resets)

	count, err := journal.SettingsEntryCount(ctx)
	require.NoError(t, err)
	assert.Equal(t, int64(2), count)
	live, err := journal.LiveSettingsEntries(ctx)
	require.NoError(t, err)
	assert.Empty(t, live)

	replay, err := ApplyPublicationSettings(ctx, request)
	require.NoError(t, err)
	assert.Equal(t, 0, replay.Applied)
	assert.Equal(t, 2, replay.Unchanged)
}

func TestApplyPublicationSettingsRefusesAStalePlan(t *testing.T) {
	backend := newSettingsTestBackend()
	material := settingsTestRecord(t,
		settingsTestEntry(t, "accent-color", &model.VariantValue{Type: "s", Text: "'blue'"}),
	)
	journal, _ := settingsTestJournal(t)
	_, err := ApplyPublicationSettings(context.Background(), PublicationSettingsRequest{
		Vault: settingsTestVault(), Configuration: settingsTestConfiguration(t),
		Record: material, Backend: backend, Journal: journal,
		ExpectedPlan: [32]byte{0x01},
	})
	require.ErrorIs(t, err, ErrPublicationSettings)
	assert.Empty(t, backend.sets)
}

func TestApplyPublicationSettingsSettlesAFailedMutation(t *testing.T) {
	ctx := context.Background()
	backend := newSettingsTestBackend()
	backend.mutate = errors.New("backend refused")
	material := settingsTestRecord(t,
		settingsTestEntry(t, "accent-color", &model.VariantValue{Type: "s", Text: "'blue'"}),
	)
	journal, _ := settingsTestJournal(t)
	_, err := ApplyPublicationSettings(ctx, PublicationSettingsRequest{
		Vault: settingsTestVault(), Configuration: settingsTestConfiguration(t),
		Record: material, Backend: backend, Journal: journal,
	})
	require.ErrorIs(t, err, ErrPublicationSettings)
	count, err := journal.SettingsEntryCount(ctx)
	require.NoError(t, err)
	assert.Equal(t, int64(1), count)
	live, err := journal.LiveSettingsEntries(ctx)
	require.NoError(t, err)
	assert.Empty(t, live, "a failed mutation left a live row")
}

func TestPlanPublicationSettingsReportsAnUnobservableKey(t *testing.T) {
	backend := newSettingsTestBackend()
	backend.observe = errors.New("backend unavailable")
	material := settingsTestRecord(t,
		settingsTestEntry(t, "accent-color", &model.VariantValue{Type: "s", Text: "'blue'"}),
	)
	_, err := PlanPublicationSettings(context.Background(), PublicationSettingsRequest{
		Vault: settingsTestVault(), Configuration: settingsTestConfiguration(t),
		Record: material, Backend: backend,
	})
	require.ErrorIs(t, err, ErrPublicationSettings)
}

func TestPlanPublicationSettingsIgnoresAnUnconfiguredSettingsTarget(t *testing.T) {
	backend := newSettingsTestBackend()
	material := settingsTestRecord(t,
		settingsTestEntry(t, "accent-color", &model.VariantValue{Type: "s", Text: "'blue'"}),
	)
	plan, err := PlanPublicationSettings(context.Background(), PublicationSettingsRequest{
		Vault: settingsTestVault(), Configuration: config.Default(), Record: material, Backend: backend,
	})
	require.NoError(t, err)
	assert.Empty(t, plan.Operations)
	assert.Equal(t, 0, plan.Changes)
}

func TestPublicationSettingsPolicyMatchesTheMatrix(t *testing.T) {
	policy := settingsTestPolicy(t, "appearance")
	keys, err := matrix.SelectCategories([]string{"appearance"})
	require.NoError(t, err)
	approved, err := publicationApprovedSettingKeys(config.Target{
		ID: "desktop", Source: model.SourceGNOME, GNOMEPolicy: &policy,
	})
	require.NoError(t, err)
	require.Len(t, approved, len(keys))
}

func settingsTestJournal(t *testing.T) (*publicationstate.Journal, string) {
	t.Helper()
	directory := t.TempDir()
	require.NoError(t, os.Chmod(directory, 0o700))
	journal, err := publicationstate.OpenJournal(directory)
	require.NoError(t, err)
	t.Cleanup(func() { _ = journal.Close() })
	return journal, directory
}

func settingsTestVault() [32]byte {
	var vault [32]byte
	vault[0] = 0x62
	return vault
}

func TestPlanPublicationSettingsRefusesALockedKey(t *testing.T) {
	backend := newSettingsTestBackend()
	locked := settingsTestObservedKey(t, "color-scheme")
	backend.locked[locked] = struct{}{}
	backend.values[locked] = syncengine.SettingValue{
		Present: true, Type: "s", Text: "'prefer-dark'",
	}
	material := settingsTestRecord(t,
		settingsTestEntry(t, "color-scheme", &model.VariantValue{Type: "s", Text: "'prefer-dark'"}),
	)
	_, err := PlanPublicationSettings(context.Background(), PublicationSettingsRequest{
		Vault: settingsTestVault(), Configuration: settingsTestConfiguration(t),
		Record: material, Backend: backend,
	})
	require.ErrorIs(t, err, ErrPublicationSettings, "a locked key that matches was accepted")
}

func TestApplyPublicationSettingsRefusesALockedKey(t *testing.T) {
	backend := newSettingsTestBackend()
	material := settingsTestRecord(t,
		settingsTestEntry(t, "accent-color", &model.VariantValue{Type: "s", Text: "'blue'"}),
	)
	journal, _ := settingsTestJournal(t)
	request := PublicationSettingsRequest{
		Vault: settingsTestVault(), Configuration: settingsTestConfiguration(t),
		Record: material, Backend: backend, Journal: journal,
	}
	plan, err := PlanPublicationSettings(context.Background(), request)
	require.NoError(t, err)
	require.Equal(t, 1, plan.Changes)
	request.ExpectedPlan = plan.Digest

	backend.locked[settingsTestIdentity(model.EntryKey{
		Source: model.SourceGNOME, SchemaID: plan.Operations[0].SchemaID,
		SettingsPath: plan.Operations[0].Path, SettingKey: plan.Operations[0].Key,
	})] = struct{}{}
	_, err = ApplyPublicationSettings(context.Background(), request)
	require.ErrorIs(t, err, ErrPublicationSettings)
	assert.Empty(t, backend.sets, "a locked key was written")
}

func TestApplyPublicationResolvesAnInterruptedSettingsRowBeforeWriting(t *testing.T) {
	fixture := newPublicationApplyFixture(t)
	fixture.write(t, "note.ini", "synthetic")
	base := fixture.targetSnapshot(publicationPreviewFileEntries(fixture.target.ID, map[string]string{
		"note.ini": "synthetic",
	}))
	remote := fixture.targetSnapshot(publicationPreviewFileEntries(fixture.target.ID, map[string]string{
		"note.ini": "synthetic",
	}))

	settled := settingsJournalIntentFor(t, fixture.vault, "accent-color")
	entry, err := fixture.journal.BeginSettingsJournal(context.Background(), settled)
	require.NoError(t, err)
	require.NoError(t, fixture.journal.FailSettingsJournal(context.Background(), entry))

	backend := newSettingsTestBackend()
	request := fixture.request(fixture.local, base, remote)
	request.Settings = backend
	report, err := ApplyPublication(context.Background(), request)
	require.NoError(t, err)
	for _, entry := range report.Entries {
		assert.Equal(t, PublicationApplyUnchanged, entry.Operation, "the file plan changed something")
	}

	live, err := fixture.journal.LiveSettingsEntries(context.Background())
	require.NoError(t, err)
	assert.Empty(t, live)
}

func TestApplyPublicationRefusesAnIndeterminateSettingsRow(t *testing.T) {
	fixture := newPublicationApplyFixture(t)
	fixture.write(t, "note.ini", "synthetic")
	base := fixture.targetSnapshot(publicationPreviewFileEntries(fixture.target.ID, map[string]string{
		"note.ini": "synthetic",
	}))
	remote := fixture.targetSnapshot(publicationPreviewFileEntries(fixture.target.ID, map[string]string{
		"note.ini": "synthetic",
	}))

	intent := settingsJournalIntentFor(t, fixture.vault, "accent-color")
	entry, err := fixture.journal.BeginSettingsJournal(context.Background(), intent)
	require.NoError(t, err)
	require.NoError(t, fixture.journal.MarkSettingsIndeterminate(context.Background(), entry))

	backend := newSettingsTestBackend()
	backend.values[settingsTestIdentity(model.EntryKey{
		Source: model.SourceGNOME, SchemaID: intent.Anchor.SchemaID,
		SettingsPath: intent.Anchor.Path, SettingKey: intent.Anchor.Key,
	})] = syncengine.SettingValue{Present: true, Type: "s", Text: "'third-party'", Writable: true}

	request := fixture.request(fixture.local, base, remote)
	request.Settings = backend
	_, err = ApplyPublication(context.Background(), request)
	require.ErrorIs(t, err, ErrPublicationApply)
	live, liveErr := fixture.journal.LiveSettingsEntries(context.Background())
	require.NoError(t, liveErr)
	assert.Len(t, live, 1, "the indeterminate settings row was retired")
}

func settingsJournalIntentFor(
	t *testing.T,
	vault [32]byte,
	key string,
) publicationstate.SettingsJournalIntent {
	t.Helper()
	setting := settingsTestEntry(t, key, nil)
	return publicationstate.SettingsJournalIntent{
		Vault: vault,
		Anchor: publicationstate.SettingsJournalAnchor{
			TargetID: "desktop", SchemaID: setting.SchemaID, Path: setting.Path, Key: setting.Key,
		},
		Prior:             publicationstate.SettingsValue{Present: true, Type: "s", Text: "'old'"},
		Written:           publicationstate.SettingsValue{Present: true, Type: "s", Text: "'new'"},
		SeenFloorRevision: 1,
	}
}

func TestApplyPublicationRefusesALockedSettingsRow(t *testing.T) {
	fixture := newPublicationApplyFixture(t)
	fixture.write(t, "note.ini", "synthetic")
	base := fixture.targetSnapshot(publicationPreviewFileEntries(fixture.target.ID, map[string]string{
		"note.ini": "synthetic",
	}))
	remote := fixture.targetSnapshot(publicationPreviewFileEntries(fixture.target.ID, map[string]string{
		"note.ini": "synthetic",
	}))

	intent := settingsJournalIntentFor(t, fixture.vault, "accent-color")
	_, err := fixture.journal.BeginSettingsJournal(context.Background(), intent)
	require.NoError(t, err)

	backend := newSettingsTestBackend()
	backend.locked[settingsTestIdentity(model.EntryKey{
		Source: model.SourceGNOME, SchemaID: intent.Anchor.SchemaID,
		SettingsPath: intent.Anchor.Path, SettingKey: intent.Anchor.Key,
	})] = struct{}{}

	request := fixture.request(fixture.local, base, remote)
	request.Settings = backend
	_, err = ApplyPublication(context.Background(), request)
	require.ErrorIs(t, err, ErrPublicationApply)
	live, liveErr := fixture.journal.LiveSettingsEntries(context.Background())
	require.NoError(t, liveErr)
	assert.Len(t, live, 1, "a locked key classified a settings row")
}

func TestPlanPublicationSettingsAcceptsAnySchemaPathForANonRelocatableKey(t *testing.T) {
	backend := newSettingsTestBackend()
	material := settingsTestRecord(t,
		settingsTestEntry(t, "color-scheme", &model.VariantValue{Type: "s", Text: "'prefer-dark'"}),
	)
	plan, err := PlanPublicationSettings(context.Background(), PublicationSettingsRequest{
		Vault: settingsTestVault(), Configuration: settingsTestConfiguration(t),
		Record: material, Backend: backend,
	})
	require.NoError(t, err, "a non-relocatable key was rejected for carrying the schema's own path")
	assert.Equal(t, 1, plan.Changes)
}

func TestPlanPublicationSettingsRefusesTwoTargetsDisagreeingOnOnePhysicalKey(t *testing.T) {
	setting := settingsTestEntry(t, "color-scheme", &model.VariantValue{Type: "s", Text: "'prefer-dark'"})
	other := setting
	other.Value = &model.VariantValue{Type: "s", Text: "'prefer-light'"}
	desktop := model.Target{ID: "desktop", Source: model.SourceGNOME, SourceVersion: model.SourceVersion}
	laptop := model.Target{ID: "laptop", Source: model.SourceGNOME, SourceVersion: model.SourceVersion}
	record := publication.SnapshotRecord{
		SchemaVersion: publication.SchemaVersion, Vault: settingsTestVault(), PublicationID: [16]byte{0x31},
		Segments: []publication.SnapshotSegment{
			{Target: desktop, Form: publication.SegmentFormSettings, Settings: []publication.SnapshotSetting{setting}},
			{Target: laptop, Form: publication.SegmentFormSettings, Settings: []publication.SnapshotSetting{other}},
		},
	}
	raw, err := publication.EncodeSnapshot(record)
	require.NoError(t, err)

	policy := settingsTestPolicy(t, "appearance")
	configuration := config.Config{Version: config.Version, Targets: []config.Target{
		{ID: "desktop", Source: model.SourceGNOME, Mode: config.Review, GNOMEPolicy: &policy},
		{ID: "laptop", Source: model.SourceGNOME, Mode: config.Review, GNOMEPolicy: &policy},
	}}
	_, err = PlanPublicationSettings(context.Background(), PublicationSettingsRequest{
		Vault: settingsTestVault(), Configuration: configuration, Record: raw,
		Backend: newSettingsTestBackend(),
	})
	require.ErrorIs(t, err, ErrPublicationSettings, "two targets set one physical key to different values")

	record.Segments[1].Settings = []publication.SnapshotSetting{setting}
	raw, err = publication.EncodeSnapshot(record)
	require.NoError(t, err)
	plan, err := PlanPublicationSettings(context.Background(), PublicationSettingsRequest{
		Vault: settingsTestVault(), Configuration: configuration, Record: raw,
		Backend: newSettingsTestBackend(),
	})
	require.NoError(t, err, "identical operations for one physical key were refused")
	assert.Len(t, plan.Operations, 1, "an identical duplicate was not coalesced")
}

func TestApplyPublicationSettingsSettlesAMutationErrorFromObservation(t *testing.T) {
	for _, testCase := range []struct {
		name     string
		after    syncengine.SettingValue
		expected publicationstate.JournalState
	}{
		{
			name:     "the write landed",
			after:    syncengine.SettingValue{Present: true, Type: "s", Text: "'blue'", Writable: true},
			expected: publicationstate.JournalStateApplied,
		},
		{
			name:     "the prior image is still visible",
			after:    syncengine.SettingValue{},
			expected: publicationstate.JournalStateFailed,
		},
		{
			name:     "a third image is visible",
			after:    syncengine.SettingValue{Present: true, Type: "s", Text: "'green'", Writable: true},
			expected: publicationstate.JournalStateIndeterminate,
		},
	} {
		t.Run(testCase.name, func(t *testing.T) {
			backend := newSettingsTestBackend()
			journal, _ := settingsTestJournal(t)
			material := settingsTestRecord(t,
				settingsTestEntry(t, "accent-color", &model.VariantValue{Type: "s", Text: "'blue'"}),
			)
			request := PublicationSettingsRequest{
				Vault: settingsTestVault(), Configuration: settingsTestConfiguration(t),
				Record: material, Backend: backend, Journal: journal,
			}
			plan, err := PlanPublicationSettings(context.Background(), request)
			require.NoError(t, err)
			request.ExpectedPlan = plan.Digest
			backend.mutate = errors.New("synthetic native failure")
			backend.effect = func() {
				backend.values[settingsTestObservedKey(t, "accent-color")] = testCase.after
			}
			_, err = ApplyPublicationSettings(context.Background(), request)
			require.ErrorIs(t, err, ErrPublicationSettings)

			live, liveErr := journal.LiveSettingsEntries(context.Background())
			require.NoError(t, liveErr)
			if testCase.expected == publicationstate.JournalStateIndeterminate {
				require.Len(t, live, 1, "an unclassifiable outcome retired the row")
				return
			}
			assert.Empty(t, live, "a classified outcome left the row live")
			count, countErr := journal.SettingsEntryCount(context.Background())
			require.NoError(t, countErr)
			assert.Equal(t, int64(1), count)
		})
	}
}

func TestApplyPublicationSettingsRefusesWhenThePriorImageMovedBeforeTheWrite(t *testing.T) {
	backend := newSettingsTestBackend()
	journal, _ := settingsTestJournal(t)
	material := settingsTestRecord(t,
		settingsTestEntry(t, "accent-color", &model.VariantValue{Type: "s", Text: "'blue'"}),
	)
	request := PublicationSettingsRequest{
		Vault: settingsTestVault(), Configuration: settingsTestConfiguration(t),
		Record: material, Backend: backend, Journal: journal,
	}
	plan, err := PlanPublicationSettings(context.Background(), request)
	require.NoError(t, err)
	request.ExpectedPlan = plan.Digest
	request.Barrier = func(_ publicationstate.SettingsJournalEntry) error {
		backend.values[settingsTestObservedKey(t, "accent-color")] =
			syncengine.SettingValue{Present: true, Type: "s", Text: "'third-party'", Writable: true}
		return nil
	}
	_, err = ApplyPublicationSettings(context.Background(), request)
	require.ErrorIs(t, err, ErrPublicationSettings)
	assert.Empty(t, backend.sets, "a drifted preimage was overwritten")
	live, liveErr := journal.LiveSettingsEntries(context.Background())
	require.NoError(t, liveErr)
	assert.Empty(t, live, "the unexecuted intent stayed live")
	count, countErr := journal.SettingsEntryCount(context.Background())
	require.NoError(t, countErr)
	assert.Equal(t, int64(1), count, "the refused intent was not journaled")
}

func TestPlanPublicationSettingsBindsTheRecordCIDItWasGiven(t *testing.T) {
	backend := newSettingsTestBackend()
	material := settingsTestRecord(t,
		settingsTestEntry(t, "accent-color", &model.VariantValue{Type: "s", Text: "'blue'"}),
	)
	record, err := publication.DecodeSnapshot(material)
	require.NoError(t, err)
	cid, err := publication.RecordCID(material)
	require.NoError(t, err)

	plan, err := PlanPublicationSettings(context.Background(), PublicationSettingsRequest{
		Vault: settingsTestVault(), Configuration: settingsTestConfiguration(t),
		Record: material, RecordCID: cid, Backend: backend,
	})
	require.NoError(t, err)
	assert.Equal(t, 1, plan.Changes)

	record.PublicationID = [16]byte{0x32}
	other, err := publication.EncodeSnapshot(record)
	require.NoError(t, err)
	_, err = PlanPublicationSettings(context.Background(), PublicationSettingsRequest{
		Vault: settingsTestVault(), Configuration: settingsTestConfiguration(t),
		Record: other, RecordCID: cid, Backend: backend,
	})
	require.ErrorIs(t, err, ErrPublicationSettings, "a record that is not the bound one was planned")
}

type policySettings struct{}

func (policySettings) Resolve(_ context.Context, _, schemaID, _ string) (string, error) {
	if schemaID == "org.gnome.desktop.interface" {
		return "/org/gnome/desktop/interface/", nil
	}
	return "/org/gnome/desktop/calendar/", nil
}

func (policySettings) Capture(context.Context, string, []SettingRef) (SettingsCapture, error) {
	return SettingsCapture{}, nil
}

func (policySettings) Backend() syncengine.SettingsBackend { return nil }

func approvedGNOMETarget(t *testing.T) config.Target {
	t.Helper()
	categories := []string{"appearance"}
	keys, err := matrix.SelectCategories(categories)
	require.NoError(t, err)
	digest, err := matrix.KeySetDigest(keys)
	require.NoError(t, err)
	return config.Target{ID: "desktop", Source: model.SourceGNOME, GNOMEPolicy: &config.GNOMEPolicy{
		Approval:      config.GNOMEApprovalApproved,
		Categories:    categories,
		MatrixVersion: matrix.Version,
		KeyDigest:     hex.EncodeToString(digest[:]),
	}}
}

func TestApprovedSettingsRefusesPendingMatrixDriftAndDigestDrift(t *testing.T) {
	target := approvedGNOMETarget(t)
	refs, err := approvedSettings(context.Background(), policySettings{}, target)
	require.NoError(t, err)
	assert.NotEmpty(t, refs)
	assert.Equal(t, "/org/gnome/desktop/interface/", refs[0].Path)

	pending := target
	pending.GNOMEPolicy = &config.GNOMEPolicy{Approval: config.GNOMEApprovalPending}
	_, err = approvedSettings(context.Background(), policySettings{}, pending)
	require.ErrorIs(t, err, ErrGNOMEReapproval)

	matrixDrift := target
	policyCopy := *target.GNOMEPolicy
	policyCopy.MatrixVersion++
	matrixDrift.GNOMEPolicy = &policyCopy
	_, err = approvedSettings(context.Background(), policySettings{}, matrixDrift)
	require.ErrorIs(t, err, ErrGNOMEReapproval)

	digestDrift := target
	policyCopy = *target.GNOMEPolicy
	policyCopy.KeyDigest = "0000000000000000000000000000000000000000000000000000000000000000"
	digestDrift.GNOMEPolicy = &policyCopy
	_, err = approvedSettings(context.Background(), policySettings{}, digestDrift)
	assert.ErrorIs(t, err, ErrGNOMEReapproval)
}
