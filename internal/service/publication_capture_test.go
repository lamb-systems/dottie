package service

import (
	"context"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/lamb-systems/dottie/internal/config"
	"github.com/lamb-systems/dottie/internal/model"
	"github.com/lamb-systems/dottie/internal/source/files"
	"github.com/lamb-systems/dottie/internal/source/gnome/matrix"
	"github.com/lamb-systems/dottie/internal/syncengine"
)

type publicationCapturePortFunc func(context.Context, config.Target, string) (files.Result, error)

func (capture publicationCapturePortFunc) Capture(
	ctx context.Context,
	target config.Target,
	path string,
) (files.Result, error) {
	return capture(ctx, target, path)
}

func publicationCaptureSelectionFor(
	t *testing.T,
	fixture publicationSelectionFixture,
	target config.Target,
	capture CapturePort,
) publicationSelection {
	t.Helper()
	local, err := NewPublicationLocalContext(fixture.paths, capture, nil)
	require.NoError(t, err)
	configuration := config.Default()
	configuration.Targets = []config.Target{target}
	portable, err := target.Model()
	require.NoError(t, err)
	selection, err := selectPublicationTarget(context.Background(), local, configuration, target.ID, portable)
	require.NoError(t, err)
	return selection
}

func publicationCaptureObservation(
	targetID, path string,
	kind model.FileKind,
	content []byte,
	mode uint32,
) model.Observation {
	entry := model.Entry{
		TargetID: targetID,
		File:     &model.FileEntry{Path: path, State: model.FilePresent, Kind: kind, Content: content, Mode: mode},
	}
	if kind == model.FileDirectory {
		entry.File.Content = nil
	}
	if kind == model.FileSymlink {
		entry.File.Content = nil
		entry.File.Mode = 0
	}
	return model.Observation{State: model.ObservationPresent, Identity: entry.Identity(), Entry: &entry}
}

func publicationCaptureUnknown(targetID, path string) model.Observation {
	return model.Observation{
		State:    model.ObservationUnknown,
		Identity: model.EntryKey{TargetID: targetID, Source: model.SourceFiles, FilePath: path},
	}
}

func assertPublicationCaptureError(t *testing.T, err error, reason string) {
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

func TestCapturePublicationFilesRealDirectoryPreservesEntriesAndExclusionCoverage(t *testing.T) {
	fixture := newPublicationSelectionFixture(t)
	root := filepath.Join(fixture.paths.Home, "selected")
	require.NoError(t, os.WriteFile(filepath.Join(root, "config"), []byte("body"), 0o640))
	require.NoError(t, os.WriteFile(filepath.Join(root, "empty"), []byte{}, 0o600))
	subdir := filepath.Join(root, "sub")
	require.NoError(t, os.Mkdir(subdir, 0o750))
	require.NoError(t, os.WriteFile(filepath.Join(subdir, "nested"), []byte("nested"), 0o600))
	require.NoError(t, os.WriteFile(filepath.Join(subdir, "discard.tmp"), []byte("excluded"), 0o600))
	require.NoError(t, os.MkdirAll(filepath.Join(root, ".cache", "child"), 0o700))
	require.NoError(t, os.WriteFile(filepath.Join(root, ".cache", "child", "hidden"), []byte("hidden"), 0o600))
	require.NoError(t, os.Symlink("config", filepath.Join(root, "internal-link")))

	target := cloneSelectionTarget(fixture.target)
	target.Root.Exclude = []string{".cache", "**/*.tmp"}
	selection := publicationCaptureSelectionFor(t, fixture, target, nil)
	captured, err := capturePublicationFiles(context.Background(), selection)
	require.NoError(t, err)
	assert.True(t, captured.complete)

	paths := make([]string, 0, len(captured.observations))
	entries := make(map[string]model.Entry, len(captured.observations))
	for _, observation := range captured.observations {
		paths = append(paths, observation.Identity.FilePath)
		require.Equal(t, model.ObservationPresent, observation.State)
		require.NotNil(t, observation.Entry)
		entries[observation.Identity.FilePath] = *observation.Entry
	}
	assert.Equal(t, []string{"config", "empty", "internal-link", "sub", "sub/nested"}, paths)
	assert.Equal(t, []byte("body"), entries["config"].File.Content)
	assert.Equal(t, uint32(0o640), entries["config"].File.Mode)
	assert.Equal(t, []byte{}, entries["empty"].File.Content)
	assert.Equal(t, uint32(0o750), entries["sub"].File.Mode)
	assert.Equal(t, model.FileSymlink, entries["internal-link"].File.Kind)
	assert.Equal(t, "config", entries["internal-link"].File.LinkTarget)
	assert.NotContains(t, paths, ".cache")
	assert.NotContains(t, paths, ".cache/child/hidden")
	assert.NotContains(t, paths, "sub/discard.tmp")
	again, err := capturePublicationFiles(context.Background(), selection)
	require.NoError(t, err)
	assert.Equal(t, captured.observations, again.observations)
}

func TestCapturePublicationFilesDirectoryExcludesDoNotMatchSyntheticRoot(t *testing.T) {
	cases := []struct {
		name     string
		pattern  string
		wantPath []string
	}{
		{
			name:    "single character",
			pattern: "?",
			wantPath: []string{
				".hidden", ".hidden-dir", "config", "folder",
				".hidden-dir/child", "folder/.nested-hidden", "folder/config", "folder/.nested-hidden/child",
			},
		},
		{
			name:    "dot prefix",
			pattern: ".*",
			wantPath: []string{
				"config", "folder", "x", "z",
				"folder/.nested-hidden", "folder/config", "x/child",
				"folder/.nested-hidden/child",
			},
		},
		{
			name:    "recursive dot prefix",
			pattern: "**/.*",
			wantPath: []string{
				"config", "folder", "x", "z", "folder/config", "x/child",
			},
		},
	}
	for _, test := range cases {
		t.Run(test.name, func(t *testing.T) {
			fixture := newPublicationSelectionFixture(t)
			root := filepath.Join(fixture.paths.Home, "selected")
			require.NoError(t, os.WriteFile(filepath.Join(root, "config"), []byte("root config"), 0o600))
			require.NoError(t, os.WriteFile(filepath.Join(root, "z"), []byte("single character"), 0o600))
			require.NoError(t, os.MkdirAll(filepath.Join(root, "x"), 0o700))
			require.NoError(
				t,
				os.WriteFile(filepath.Join(root, "x", "child"), []byte("under excluded directory"), 0o600),
			)
			require.NoError(t, os.WriteFile(filepath.Join(root, ".hidden"), []byte("hidden file"), 0o600))
			require.NoError(t, os.MkdirAll(filepath.Join(root, ".hidden-dir"), 0o700))
			require.NoError(t, os.WriteFile(filepath.Join(root, ".hidden-dir", "child"), []byte("hidden child"), 0o600))
			require.NoError(t, os.MkdirAll(filepath.Join(root, "folder", ".nested-hidden"), 0o700))
			require.NoError(
				t,
				os.WriteFile(
					filepath.Join(root, "folder", ".nested-hidden", "child"),
					[]byte("nested hidden child"),
					0o600,
				),
			)
			require.NoError(t, os.WriteFile(filepath.Join(root, "folder", "config"), []byte("nested config"), 0o600))

			target := cloneSelectionTarget(fixture.target)
			target.Root.Exclude = []string{test.pattern}
			selection := publicationCaptureSelectionFor(t, fixture, target, nil)
			captured, err := capturePublicationFiles(context.Background(), selection)
			require.NoError(t, err)
			assert.True(t, captured.complete)
			assert.Equal(t, test.wantPath, publicationCapturePaths(captured.observations))
			assert.Contains(t, publicationCapturePaths(captured.observations), "config")
			assert.Contains(t, publicationCapturePaths(captured.observations), "folder/config")
		})
	}
}

func TestCapturePublicationFilesEmptyDirectoryAndMissingRootDiffer(t *testing.T) {
	fixture := newPublicationSelectionFixture(t)
	root := filepath.Join(fixture.paths.Home, "selected")
	for _, name := range []string{"old-selected", "old-selected-2"} {
		require.NoError(t, os.RemoveAll(filepath.Join(fixture.paths.Home, name)))
	}
	calls := 0
	capture := publicationCapturePortFunc(
		func(ctx context.Context, target config.Target, path string) (files.Result, error) {
			calls++
			return (LocalFilesCapture{}).Capture(ctx, target, path)
		},
	)
	selection := publicationCaptureSelectionFor(t, fixture, fixture.target, capture)
	captured, err := capturePublicationFiles(context.Background(), selection)
	require.NoError(t, err)
	assert.True(t, captured.complete)
	assert.Empty(t, captured.observations)

	old := filepath.Join(fixture.paths.Home, "old-selected")
	require.NoError(t, os.Rename(root, old))
	missing, err := capturePublicationFiles(context.Background(), selection)
	assert.Equal(t, publicationCapture{}, missing)
	assertPublicationCaptureError(t, err, string(publicationCaptureReasonRoot))
	assert.Equal(t, 1, calls, "the changed root is rejected before the capture port")
	assert.True(t, fileExists(old))
}

func TestCapturePublicationFilesSingleFileDotAndOmissionRules(t *testing.T) {
	fixture := newPublicationSelectionFixture(t)
	filePath := filepath.Join(fixture.paths.Home, "single.ini")
	require.NoError(t, os.WriteFile(filePath, []byte("single"), 0o600))
	target := config.Target{
		ID:     "single",
		Source: model.SourceFiles,
		Root:   &config.Root{Base: model.RootHome, Path: "single.ini", Kind: model.SelectionFile},
	}
	selection := publicationCaptureSelectionFor(t, fixture, target, nil)
	captured, err := capturePublicationFiles(context.Background(), selection)
	require.NoError(t, err)
	assert.True(t, captured.complete)
	require.Len(t, captured.observations, 1)
	assert.Equal(t, ".", captured.observations[0].Identity.FilePath)
	assert.Equal(t, []byte("single"), captured.observations[0].Entry.File.Content)

	calls := 0
	omitting := publicationCapturePortFunc(func(context.Context, config.Target, string) (files.Result, error) {
		calls++
		return files.Result{}, nil
	})
	omittedSelection := publicationCaptureSelectionFor(t, fixture, target, omitting)
	omitted, err := capturePublicationFiles(context.Background(), omittedSelection)
	require.NoError(t, err)
	assert.Equal(t, 1, calls)
	assert.False(t, omitted.complete)
	require.Len(t, omitted.observations, 1)
	assert.Equal(t, publicationCaptureUnknown("single", "."), omitted.observations[0])

	dotCalls := 0
	var callbackPath string
	presentDot := publicationCapturePortFunc(
		func(_ context.Context, selected config.Target, path string) (files.Result, error) {
			dotCalls++
			callbackPath = path
			return files.Result{
				Observations: []model.Observation{
					publicationCaptureObservation(selected.ID, ".", model.FileRegular, []byte("captured dot"), 0o600),
				},
			}, nil
		},
	)
	for _, pattern := range []string{"?", ".*", "*", "**", "**/.*"} {
		t.Run("dot-excluded-"+pattern, func(t *testing.T) {
			patterned := cloneSelectionTarget(target)
			patterned.Root.Exclude = []string{pattern}
			selection := publicationCaptureSelectionFor(t, fixture, patterned, presentDot)
			excluded, captureErr := capturePublicationFiles(context.Background(), selection)
			require.NoError(t, captureErr)
			assert.True(t, excluded.complete)
			assert.Empty(t, excluded.observations)
			assert.Zero(t, dotCalls)
			assert.Empty(t, callbackPath)
		})
	}

	nonmatching := cloneSelectionTarget(target)
	nonmatching.Root.Exclude = []string{"*.ini"}
	nonmatchingSelection := publicationCaptureSelectionFor(t, fixture, nonmatching, presentDot)
	included, err := capturePublicationFiles(context.Background(), nonmatchingSelection)
	require.NoError(t, err)
	assert.Equal(t, 1, dotCalls, "matching is against root-relative dot, never the host basename")
	assert.Equal(t, filePath, callbackPath)
	assert.True(t, included.complete)
	require.Len(t, included.observations, 1)
	assert.Equal(t, ".", included.observations[0].Identity.FilePath)
	assert.Equal(t, []byte("captured dot"), included.observations[0].Entry.File.Content)
}

func TestCapturePublicationFilesExcludedSingleFileRejectsReplacedParent(t *testing.T) {
	fixture := newPublicationSelectionFixture(t)
	parent := filepath.Join(fixture.paths.Home, "single-parent")
	oldParent := filepath.Join(fixture.paths.Home, "single-parent-old")
	filePath := filepath.Join(parent, "single.ini")
	require.NoError(t, os.Mkdir(parent, 0o700))
	require.NoError(t, os.WriteFile(filePath, []byte("old selection"), 0o600))
	target := config.Target{ID: "single", Source: model.SourceFiles, Root: &config.Root{
		Base: model.RootHome, Path: "single-parent/single.ini", Kind: model.SelectionFile, Exclude: []string{"**"},
	}}
	calls := 0
	capture := publicationCapturePortFunc(func(context.Context, config.Target, string) (files.Result, error) {
		calls++
		return files.Result{}, nil
	})
	selection := publicationCaptureSelectionFor(t, fixture, target, capture)
	require.NoError(t, os.Rename(parent, oldParent))
	require.NoError(t, os.Mkdir(parent, 0o700))
	require.NoError(t, os.WriteFile(filepath.Join(parent, "single.ini"), []byte("replacement"), 0o600))

	captured, err := capturePublicationFiles(context.Background(), selection)
	assert.Equal(t, publicationCapture{}, captured)
	assertPublicationCaptureError(t, err, string(publicationCaptureReasonRoot))
	assert.Zero(t, calls)
	assert.True(t, fileExists(filepath.Join(oldParent, "single.ini")))
}

func TestCapturePublicationFilesKnownSkipsBecomeUnknownWithoutDetails(t *testing.T) {
	fixture := newPublicationSelectionFixture(t)
	canary := "private-skip-detail-canary"
	capture := publicationCapturePortFunc(func(context.Context, config.Target, string) (files.Result, error) {
		return files.Result{Skipped: []files.Skip{
			{Path: "special", Reason: files.SkipSpecialFile, Detail: canary},
			{Path: "outside", Reason: files.SkipExternalLink, Detail: canary},
			{Path: "legacy", Reason: files.SkipSymlink, Detail: canary},
			{Path: "root-unknown", Reason: files.SkipSpecialFile, Detail: canary},
		}}, nil
	})
	selection := publicationCaptureSelectionFor(t, fixture, fixture.target, capture)
	result, err := capturePublicationFiles(context.Background(), selection)
	require.NoError(t, err)
	assert.False(t, result.complete)
	assert.Equal(
		t,
		[]string{"legacy", "outside", "root-unknown", "special"},
		publicationCapturePaths(result.observations),
	)
	for _, observation := range result.observations {
		assert.Equal(t, model.ObservationUnknown, observation.State)
		assert.Nil(t, observation.Entry)
	}
	assert.NotContains(t, fmt.Sprint(result), canary)

	rootTarget := cloneSelectionTarget(fixture.target)
	rootTarget.Root.Exclude = []string{"**"}
	rootSkip := publicationCapturePortFunc(func(context.Context, config.Target, string) (files.Result, error) {
		return files.Result{Skipped: []files.Skip{{Path: ".", Reason: files.SkipSpecialFile, Detail: canary}}}, nil
	})
	rootSelection := publicationCaptureSelectionFor(t, fixture, rootTarget, rootSkip)
	rootResult, err := capturePublicationFiles(context.Background(), rootSelection)
	require.NoError(t, err)
	assert.False(t, rootResult.complete)
	assert.Equal(t, []model.Observation{publicationCaptureUnknown(fixture.target.ID, ".")}, rootResult.observations)

	rootUnknown := publicationCapturePortFunc(func(context.Context, config.Target, string) (files.Result, error) {
		return files.Result{Observations: []model.Observation{publicationCaptureUnknown(fixture.target.ID, ".")}}, nil
	})
	unknownSelection := publicationCaptureSelectionFor(t, fixture, rootTarget, rootUnknown)
	unknown, err := capturePublicationFiles(context.Background(), unknownSelection)
	require.NoError(t, err)
	assert.False(t, unknown.complete)
	assert.Equal(t, []model.Observation{publicationCaptureUnknown(fixture.target.ID, ".")}, unknown.observations)
}

func TestCapturePublicationFilesKnownSkipsRejectPresentDescendants(t *testing.T) {
	fixture := newPublicationSelectionFixture(t)
	reasons := []files.SkipReason{files.SkipSpecialFile, files.SkipExternalLink, files.SkipSymlink}
	for _, reason := range reasons {
		t.Run(string(reason), func(t *testing.T) {
			capture := publicationCapturePortFunc(func(context.Context, config.Target, string) (files.Result, error) {
				return files.Result{
					Observations: []model.Observation{
						publicationCaptureObservation(
							fixture.target.ID,
							"ancestor/child",
							model.FileRegular,
							[]byte("not reachable"),
							0o600,
						),
					},
					Skipped: []files.Skip{{Path: "ancestor", Reason: reason}},
				}, nil
			})
			selection := publicationCaptureSelectionFor(t, fixture, fixture.target, capture)
			captured, err := capturePublicationFiles(context.Background(), selection)
			assert.Equal(t, publicationCapture{}, captured)
			assertPublicationCaptureError(t, err, string(publicationCaptureReasonProvider))
		})
	}

	tests := []struct {
		name   string
		result files.Result
	}{
		{
			name: "unknown observation descendant",
			result: files.Result{
				Observations: []model.Observation{publicationCaptureUnknown(fixture.target.ID, "ancestor/child")},
				Skipped:      []files.Skip{{Path: "ancestor", Reason: files.SkipExternalLink}},
			},
		},
		{
			name: "skip descendant",
			result: files.Result{Skipped: []files.Skip{
				{Path: "ancestor", Reason: files.SkipSpecialFile},
				{Path: "ancestor/child", Reason: files.SkipExternalLink},
			}},
		},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			capture := publicationCapturePortFunc(
				func(context.Context, config.Target, string) (files.Result, error) { return test.result, nil },
			)
			selection := publicationCaptureSelectionFor(t, fixture, fixture.target, capture)
			captured, err := capturePublicationFiles(context.Background(), selection)
			assert.Equal(t, publicationCapture{}, captured)
			assertPublicationCaptureError(t, err, string(publicationCaptureReasonProvider))
		})
	}
}

func TestCapturePublicationFilesMixedSiblingSkipAndPresentEntryRemainsIncomplete(t *testing.T) {
	fixture := newPublicationSelectionFixture(t)
	canary := "private-mixed-skip-detail"
	capture := publicationCapturePortFunc(func(context.Context, config.Target, string) (files.Result, error) {
		return files.Result{
			Observations: []model.Observation{
				publicationCaptureObservation(
					fixture.target.ID,
					"sibling",
					model.FileRegular,
					[]byte("safe sibling"),
					0o600,
				),
			},
			Skipped: []files.Skip{{Path: "uncertain", Reason: files.SkipExternalLink, Detail: canary}},
		}, nil
	})
	selection := publicationCaptureSelectionFor(t, fixture, fixture.target, capture)
	captured, err := capturePublicationFiles(context.Background(), selection)
	require.NoError(t, err)
	assert.False(t, captured.complete)
	assert.Equal(t, []string{"sibling", "uncertain"}, publicationCapturePaths(captured.observations))
	assert.Equal(t, model.ObservationPresent, captured.observations[0].State)
	assert.Equal(t, []byte("safe sibling"), captured.observations[0].Entry.File.Content)
	assert.Equal(t, model.ObservationUnknown, captured.observations[1].State)
	assert.Nil(t, captured.observations[1].Entry)
	assert.NotContains(t, fmt.Sprint(captured), canary)
}

func TestCapturePublicationFilesEmptyIdentityPathsAreProviderInvalid(t *testing.T) {
	fixture := newPublicationSelectionFixture(t)
	cases := []struct {
		name   string
		result files.Result
	}{
		{
			name: "empty observation path",
			result: files.Result{Observations: []model.Observation{
				publicationCaptureUnknown(fixture.target.ID, ""),
			}},
		},
		{
			name: "empty skip path",
			result: files.Result{Skipped: []files.Skip{
				{Path: "", Reason: files.SkipSpecialFile},
			}},
		},
	}
	for _, test := range cases {
		t.Run(test.name, func(t *testing.T) {
			capture := publicationCapturePortFunc(
				func(context.Context, config.Target, string) (files.Result, error) { return test.result, nil },
			)
			selection := publicationCaptureSelectionFor(t, fixture, fixture.target, capture)
			captured, err := capturePublicationFiles(context.Background(), selection)
			assert.Equal(t, publicationCapture{}, captured)
			assertPublicationCaptureError(t, err, string(publicationCaptureReasonProvider))
		})
	}
}

func TestCapturePublicationFilesExclusionClaimsAreValidatedAndDetailsAreDiscarded(t *testing.T) {
	fixture := newPublicationSelectionFixture(t)
	canary := "private-exclusion-detail-canary"
	known := publicationCapturePortFunc(func(context.Context, config.Target, string) (files.Result, error) {
		return files.Result{Skipped: []files.Skip{{Path: ".cache", Reason: files.SkipExcluded, Detail: canary}}}, nil
	})
	selection := publicationCaptureSelectionFor(t, fixture, fixture.target, known)
	captured, err := capturePublicationFiles(context.Background(), selection)
	require.NoError(t, err)
	assert.True(t, captured.complete)
	assert.Empty(t, captured.observations)
	assert.NotContains(t, fmt.Sprint(captured), canary)

	falseClaim := publicationCapturePortFunc(func(context.Context, config.Target, string) (files.Result, error) {
		return files.Result{Skipped: []files.Skip{{Path: "ordinary", Reason: files.SkipExcluded, Detail: canary}}}, nil
	})
	selection = publicationCaptureSelectionFor(t, fixture, fixture.target, falseClaim)
	captured, err = capturePublicationFiles(context.Background(), selection)
	assert.Equal(t, publicationCapture{}, captured)
	assertPublicationCaptureError(t, err, string(publicationCaptureReasonProvider))
	assert.NotContains(t, err.Error(), canary)

	invalidReason := publicationCapturePortFunc(func(context.Context, config.Target, string) (files.Result, error) {
		return files.Result{
			Skipped: []files.Skip{{Path: "ordinary", Reason: files.SkipReason("future-reason"), Detail: canary}},
		}, nil
	})
	selection = publicationCaptureSelectionFor(t, fixture, fixture.target, invalidReason)
	captured, err = capturePublicationFiles(context.Background(), selection)
	assert.Equal(t, publicationCapture{}, captured)
	assertPublicationCaptureError(t, err, string(publicationCaptureReasonProvider))
}

func TestCapturePublicationFilesRejectsMalformedAndInconsistentProducerShapes(t *testing.T) {
	fixture := newPublicationSelectionFixture(t)
	valid := publicationCaptureObservation(fixture.target.ID, "file", model.FileRegular, []byte("bytes"), 0o600)
	cases := []struct {
		name   string
		result files.Result
	}{
		{
			name: "wrong target",
			result: files.Result{
				Observations: []model.Observation{
					publicationCaptureObservation("other", "file", model.FileRegular, []byte("x"), 0o600),
				},
			},
		},
		{
			name: "wrong source",
			result: files.Result{
				Observations: []model.Observation{
					{
						State: model.ObservationUnknown,
						Identity: model.EntryKey{
							TargetID:     fixture.target.ID,
							Source:       model.SourceGNOME,
							SchemaID:     "org.example.Test",
							SettingsPath: "/test/",
							SettingKey:   "key",
						},
					},
				},
			},
		},
		{
			name: "identity differs from entry",
			result: files.Result{
				Observations: []model.Observation{
					{
						State: model.ObservationPresent,
						Identity: model.EntryKey{
							TargetID: fixture.target.ID,
							Source:   model.SourceFiles,
							FilePath: "other",
						},
						Entry: valid.Entry,
					},
				},
			},
		},
		{name: "duplicate identity", result: files.Result{Observations: []model.Observation{valid, valid}}},
		{
			name: "present file ancestor",
			result: files.Result{
				Observations: []model.Observation{valid, publicationCaptureUnknown(fixture.target.ID, "file/child")},
			},
		},
		{
			name: "missing is not file producer output",
			result: files.Result{
				Observations: []model.Observation{{State: model.ObservationMissing, Identity: valid.Identity}},
			},
		},
		{
			name: "untracked is not file producer output",
			result: files.Result{
				Observations: []model.Observation{{State: model.ObservationUntracked, Identity: valid.Identity}},
			},
		},
		{
			name: "directory dot is not an entry",
			result: files.Result{
				Observations: []model.Observation{
					publicationCaptureObservation(fixture.target.ID, ".", model.FileDirectory, nil, 0o700),
				},
			},
		},
		{
			name: "empty file payload is required",
			result: files.Result{
				Observations: []model.Observation{
					{
						State:    model.ObservationPresent,
						Identity: valid.Identity,
						Entry: &model.Entry{
							TargetID: fixture.target.ID,
							File: &model.FileEntry{
								Path:  "file",
								State: model.FilePresent,
								Kind:  model.FileRegular,
								Mode:  0o600,
							},
						},
					},
				},
			},
		},
		{
			name: "duplicate skip and observation",
			result: files.Result{
				Observations: []model.Observation{valid},
				Skipped:      []files.Skip{{Path: "file", Reason: files.SkipSpecialFile}},
			},
		},
		{
			name:   "invalid skip path",
			result: files.Result{Skipped: []files.Skip{{Path: "../escape", Reason: files.SkipSpecialFile}}},
		},
	}
	for _, test := range cases {
		t.Run(test.name, func(t *testing.T) {
			capture := publicationCapturePortFunc(
				func(context.Context, config.Target, string) (files.Result, error) { return test.result, nil },
			)
			selection := publicationCaptureSelectionFor(t, fixture, fixture.target, capture)
			captured, err := capturePublicationFiles(context.Background(), selection)
			assert.Equal(t, publicationCapture{}, captured)
			assertPublicationCaptureError(t, err, string(publicationCaptureReasonProvider))
		})
	}
}

func TestCapturePublicationFilesDotMatchingPatternsPreserveOrdinaryUnknownAndSkips(t *testing.T) {
	fixture := newPublicationSelectionFixture(t)
	target := cloneSelectionTarget(fixture.target)
	target.Root.Exclude = []string{"?"}
	canary := "private-dot-matching-skip-detail"
	capture := publicationCapturePortFunc(func(context.Context, config.Target, string) (files.Result, error) {
		return files.Result{
			Observations: []model.Observation{publicationCaptureUnknown(target.ID, "config")},
			Skipped:      []files.Skip{{Path: "ordinary/multichar", Reason: files.SkipSpecialFile, Detail: canary}},
		}, nil
	})
	selection := publicationCaptureSelectionFor(t, fixture, target, capture)
	captured, err := capturePublicationFiles(context.Background(), selection)
	require.NoError(t, err)
	assert.False(t, captured.complete)
	assert.Equal(t, []string{"config", "ordinary/multichar"}, publicationCapturePaths(captured.observations))
	for _, observation := range captured.observations {
		assert.Equal(t, model.ObservationUnknown, observation.State)
		assert.Nil(t, observation.Entry)
	}
	assert.NotContains(t, fmt.Sprint(captured), canary)
}

func TestCapturePublicationFilesRejectsRootAndFalseExclusionClaims(t *testing.T) {
	fixture := newPublicationSelectionFixture(t)
	canary := "private-false-exclusion-detail"
	target := cloneSelectionTarget(fixture.target)
	target.Root.Exclude = []string{".*"}
	falseOrdinary := publicationCapturePortFunc(func(context.Context, config.Target, string) (files.Result, error) {
		return files.Result{Skipped: []files.Skip{{Path: "config", Reason: files.SkipExcluded, Detail: canary}}}, nil
	})
	selection := publicationCaptureSelectionFor(t, fixture, target, falseOrdinary)
	captured, err := capturePublicationFiles(context.Background(), selection)
	assert.Equal(t, publicationCapture{}, captured)
	assertPublicationCaptureError(t, err, string(publicationCaptureReasonProvider))
	assert.NotContains(t, err.Error(), canary)

	target.Root.Exclude = []string{"**"}
	falseRoot := publicationCapturePortFunc(func(context.Context, config.Target, string) (files.Result, error) {
		return files.Result{Skipped: []files.Skip{{Path: ".", Reason: files.SkipExcluded, Detail: canary}}}, nil
	})
	selection = publicationCaptureSelectionFor(t, fixture, target, falseRoot)
	captured, err = capturePublicationFiles(context.Background(), selection)
	assert.Equal(t, publicationCapture{}, captured)
	assertPublicationCaptureError(t, err, string(publicationCaptureReasonProvider))
	assert.NotContains(t, err.Error(), canary)
}

func TestCapturePublicationFilesFiltersExcludedObservationsThroughAncestors(t *testing.T) {
	fixture := newPublicationSelectionFixture(t)
	target := cloneSelectionTarget(fixture.target)
	target.Root.Exclude = []string{"blocked"}
	capture := publicationCapturePortFunc(func(context.Context, config.Target, string) (files.Result, error) {
		return files.Result{Observations: []model.Observation{
			publicationCaptureObservation(
				target.ID,
				"blocked/nested/item",
				model.FileRegular,
				[]byte("excluded"),
				0o600,
			),
		}}, nil
	})
	selection := publicationCaptureSelectionFor(t, fixture, target, capture)
	captured, err := capturePublicationFiles(context.Background(), selection)
	require.NoError(t, err)
	assert.True(t, captured.complete)
	assert.Empty(t, captured.observations)
}

func TestCapturePublicationFilesExternalRepresentedLinkBecomesUnknown(t *testing.T) {
	fixture := newPublicationSelectionFixture(t)
	canary := "private-external-link-target"
	observation := publicationCaptureObservation(fixture.target.ID, "link", model.FileSymlink, nil, 0)
	observation.Entry.File.LinkTarget = "../" + canary
	capture := publicationCapturePortFunc(func(context.Context, config.Target, string) (files.Result, error) {
		return files.Result{Observations: []model.Observation{observation}}, nil
	})
	selection := publicationCaptureSelectionFor(t, fixture, fixture.target, capture)
	captured, err := capturePublicationFiles(context.Background(), selection)
	require.NoError(t, err)
	assert.False(t, captured.complete)
	require.Len(t, captured.observations, 1)
	assert.Equal(t, publicationCaptureUnknown(fixture.target.ID, "link"), captured.observations[0])
	assert.NotContains(t, fmt.Sprint(captured), canary)
}

func TestCapturePublicationFilesEnforcesProducerBoundsBeforeCopying(t *testing.T) {
	fixture := newPublicationSelectionFixture(t)
	cases := []struct {
		name   string
		result files.Result
	}{
		{
			name:   "count",
			result: files.Result{Observations: make([]model.Observation, files.DefaultBudget().MaxEntries+1)},
		},
		{
			name: "depth",
			result: files.Result{
				Observations: []model.Observation{
					publicationCaptureUnknown(
						fixture.target.ID,
						strings.Join(strings.Split(strings.Repeat("d/", 32)+"leaf", "/"), "/"),
					),
				},
			},
		},
		{
			name: "file bytes",
			result: files.Result{
				Observations: []model.Observation{
					publicationCaptureObservation(
						fixture.target.ID,
						"large",
						model.FileRegular,
						make([]byte, files.DefaultBudget().MaxFileBytes+1),
						0o600,
					),
				},
			},
		},
	}
	for _, test := range cases {
		t.Run(test.name, func(t *testing.T) {
			capture := publicationCapturePortFunc(
				func(context.Context, config.Target, string) (files.Result, error) { return test.result, nil },
			)
			selection := publicationCaptureSelectionFor(t, fixture, fixture.target, capture)
			captured, err := capturePublicationFiles(context.Background(), selection)
			assert.Equal(t, publicationCapture{}, captured)
			assertPublicationCaptureError(t, err, string(publicationCaptureReasonBounds))
		})
	}

	shared := make([]byte, files.DefaultBudget().MaxFileBytes)
	observations := make([]model.Observation, 33)
	for index := range observations {
		observations[index] = publicationCaptureObservation(
			fixture.target.ID,
			fmt.Sprintf("large-%02d", index),
			model.FileRegular,
			shared,
			0o600,
		)
	}
	capture := publicationCapturePortFunc(func(context.Context, config.Target, string) (files.Result, error) {
		return files.Result{Observations: observations}, nil
	})
	selection := publicationCaptureSelectionFor(t, fixture, fixture.target, capture)
	captured, err := capturePublicationFiles(context.Background(), selection)
	assert.Equal(t, publicationCapture{}, captured)
	assertPublicationCaptureError(t, err, string(publicationCaptureReasonBounds))
}

func TestCapturePublicationFilesBoundsCombinedCountSkipDepthAndObservationPath(t *testing.T) {
	fixture := newPublicationSelectionFixture(t)
	observations := make([]model.Observation, files.DefaultBudget().MaxEntries)
	for index := range observations {
		observations[index] = publicationCaptureUnknown(fixture.target.ID, fmt.Sprintf("unknown-%05d", index))
	}
	result := files.Result{Observations: observations}
	capture := publicationCapturePortFunc(
		func(context.Context, config.Target, string) (files.Result, error) { return result, nil },
	)
	selection := publicationCaptureSelectionFor(t, fixture, fixture.target, capture)
	positive, err := capturePublicationFiles(context.Background(), selection)
	require.NoError(t, err)
	assert.Len(t, positive.observations, files.DefaultBudget().MaxEntries)
	assert.False(t, positive.complete)

	result.Skipped = []files.Skip{{Path: "extra-skip", Reason: files.SkipSpecialFile}}
	overLimit, err := capturePublicationFiles(context.Background(), selection)
	assert.Equal(t, publicationCapture{}, overLimit)
	assertPublicationCaptureError(t, err, string(publicationCaptureReasonBounds))

	tests := []struct {
		name   string
		result files.Result
	}{
		{
			name: "skip depth",
			result: files.Result{Skipped: []files.Skip{{
				Path: strings.Repeat("x/", 32) + "leaf", Reason: files.SkipSpecialFile,
			}}},
		},
		{
			name: "observation path length",
			result: files.Result{Observations: []model.Observation{
				publicationCaptureUnknown(fixture.target.ID, strings.Repeat("p", model.MaxRelativePathBytes+1)),
			}},
		},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			boundedCapture := publicationCapturePortFunc(
				func(context.Context, config.Target, string) (files.Result, error) { return test.result, nil },
			)
			boundedSelection := publicationCaptureSelectionFor(t, fixture, fixture.target, boundedCapture)
			captured, captureErr := capturePublicationFiles(context.Background(), boundedSelection)
			assert.Equal(t, publicationCapture{}, captured)
			assertPublicationCaptureError(t, captureErr, string(publicationCaptureReasonBounds))
		})
	}
}

func TestCapturePublicationFilesDetachesSelectionAndProducerOwnership(t *testing.T) {
	fixture := newPublicationSelectionFixture(t)
	producerContent := []byte("detached")
	producer := files.Result{
		Observations: []model.Observation{
			publicationCaptureObservation(fixture.target.ID, "owned", model.FileRegular, producerContent, 0o600),
		},
	}
	calls := 0
	capture := publicationCapturePortFunc(
		func(_ context.Context, target config.Target, path string) (files.Result, error) {
			calls++
			assert.Equal(t, filepath.Join(fixture.paths.Home, "selected"), path)
			target.Root.Path = "mutated"
			target.Root.Exclude[0] = "mutated"
			return producer, nil
		},
	)
	selection := publicationCaptureSelectionFor(t, fixture, fixture.target, capture)
	first, err := capturePublicationFiles(context.Background(), selection)
	require.NoError(t, err)
	second, err := capturePublicationFiles(context.Background(), selection)
	require.NoError(t, err)
	assert.Equal(t, 2, calls)
	assert.Equal(t, fixture.target.ID, selection.target.ID)
	assert.Equal(t, "selected", selection.target.Root.Path)
	assert.Equal(t, []string{".cache", "*.tmp", ".cache"}, selection.target.Root.Exclude)

	producerContent[0] = 'X'
	assert.Equal(t, []byte("detached"), first.observations[0].Entry.File.Content)
	assert.Equal(t, []byte("detached"), second.observations[0].Entry.File.Content)
	first.observations[0].Entry.File.Content[1] = 'Y'
	assert.Equal(t, []byte("detached"), second.observations[0].Entry.File.Content)
}

func TestCapturePublicationFilesRejectsObservedRootDrift(t *testing.T) {
	fixture := newPublicationSelectionFixture(t)
	root := filepath.Join(fixture.paths.Home, "selected")
	oldRoot := filepath.Join(fixture.paths.Home, "selected-old")
	outside := t.TempDir()
	cases := []struct {
		name string
		port func() CapturePort
	}{
		{name: "replacement directory", port: func() CapturePort {
			return publicationCapturePortFunc(func(context.Context, config.Target, string) (files.Result, error) {
				if err := os.Rename(root, oldRoot); err != nil {
					return files.Result{}, err
				}
				if err := os.Mkdir(root, 0o700); err != nil {
					return files.Result{}, err
				}
				return files.Result{}, nil
			})
		}},
		{name: "final anchor symlink", port: func() CapturePort {
			return publicationCapturePortFunc(func(context.Context, config.Target, string) (files.Result, error) {
				if err := os.Rename(root, oldRoot); err != nil {
					return files.Result{}, err
				}
				if err := os.Symlink(outside, root); err != nil {
					return files.Result{}, err
				}
				return files.Result{}, nil
			})
		}},
	}
	for _, test := range cases {
		t.Run(test.name, func(t *testing.T) {
			require.NoError(t, os.RemoveAll(root))
			require.NoError(t, os.RemoveAll(oldRoot))
			require.NoError(t, os.Mkdir(root, 0o700))
			selection := publicationCaptureSelectionFor(t, fixture, fixture.target, test.port())
			captured, err := capturePublicationFiles(context.Background(), selection)
			assert.Equal(t, publicationCapture{}, captured)
			assertPublicationCaptureError(t, err, string(publicationCaptureReasonRoot))
			assert.True(t, fileExists(oldRoot))
		})
	}
}

func TestCapturePublicationFilesAllowsAtomicSingleFileReplacementInSameParent(t *testing.T) {
	fixture := newPublicationSelectionFixture(t)
	filePath := filepath.Join(fixture.paths.Home, "single.ini")
	require.NoError(t, os.WriteFile(filePath, []byte("old"), 0o600))
	target := config.Target{
		ID:     "single",
		Source: model.SourceFiles,
		Root:   &config.Root{Base: model.RootHome, Path: "single.ini", Kind: model.SelectionFile},
	}
	capture := publicationCapturePortFunc(
		func(ctx context.Context, selected config.Target, path string) (files.Result, error) {
			temporary := filepath.Join(fixture.paths.Home, "single-new")
			if err := os.WriteFile(temporary, []byte("new"), 0o640); err != nil {
				return files.Result{}, err
			}
			if err := os.Rename(temporary, path); err != nil {
				return files.Result{}, err
			}
			return (LocalFilesCapture{}).Capture(ctx, selected, path)
		},
	)
	selection := publicationCaptureSelectionFor(t, fixture, target, capture)
	captured, err := capturePublicationFiles(context.Background(), selection)
	require.NoError(t, err)
	assert.True(t, captured.complete)
	require.Len(t, captured.observations, 1)
	assert.Equal(t, []byte("new"), captured.observations[0].Entry.File.Content)
	assert.Equal(t, uint32(0o640), captured.observations[0].Entry.File.Mode)
}

func TestCapturePublicationFilesPreservesContainedDirectoryAliases(t *testing.T) {
	fixture := newPublicationSelectionFixture(t)
	root := filepath.Join(fixture.paths.Home, "selected")
	require.NoError(t, os.WriteFile(filepath.Join(root, "value"), []byte("inside"), 0o600))
	alias := filepath.Join(fixture.paths.Home, "selected-alias")
	require.NoError(t, os.Symlink(root, alias))
	target := config.Target{
		ID:     "aliased",
		Source: model.SourceFiles,
		Root:   &config.Root{Base: model.RootHome, Path: "selected-alias", Kind: model.SelectionDirectory},
	}
	selection := publicationCaptureSelectionFor(t, fixture, target, nil)
	captured, err := capturePublicationFiles(context.Background(), selection)
	require.NoError(t, err)
	assert.True(t, captured.complete)
	require.Len(t, captured.observations, 1)
	assert.Equal(t, "value", captured.observations[0].Identity.FilePath)
	assert.Equal(t, []byte("inside"), captured.observations[0].Entry.File.Content)
}

func TestCapturePublicationFilesClosedFailuresAndCancellation(t *testing.T) {
	fixture := newPublicationSelectionFixture(t)
	canary := "private-provider-error-canary"
	capture := publicationCapturePortFunc(func(context.Context, config.Target, string) (files.Result, error) {
		return files.Result{
			Observations: []model.Observation{
				publicationCaptureObservation(
					fixture.target.ID,
					"partial",
					model.FileRegular,
					[]byte("partial"),
					0o600,
				),
			},
		}, errors.New(
			canary,
		)
	})
	selection := publicationCaptureSelectionFor(t, fixture, fixture.target, capture)
	captured, err := capturePublicationFiles(context.Background(), selection)
	assert.Equal(t, publicationCapture{}, captured)
	assertPublicationCaptureError(t, err, string(publicationCaptureReasonProvider))
	assert.NotContains(t, err.Error(), canary)
	assert.NotContains(t, err.Error(), fixture.paths.Home)

	calls := 0
	cancelledPort := publicationCapturePortFunc(func(context.Context, config.Target, string) (files.Result, error) {
		calls++
		return files.Result{}, nil
	})
	selection = publicationCaptureSelectionFor(t, fixture, fixture.target, cancelledPort)
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	captured, err = capturePublicationFiles(ctx, selection)
	assert.Equal(t, publicationCapture{}, captured)
	require.ErrorIs(t, err, context.Canceled)
	assertPublicationCaptureError(t, err, string(publicationCaptureReasonCanceled))
	assert.Zero(t, calls)
}

func publicationCapturePaths(observations []model.Observation) []string {
	paths := make([]string, 0, len(observations))
	for _, observation := range observations {
		paths = append(paths, observation.Identity.FilePath)
	}
	return paths
}

func fileExists(path string) bool {
	_, err := os.Lstat(path)
	return err == nil
}

func TestCapturePublicationFilesProvisioningMissingSingleFileIsComplete(t *testing.T) {
	fixture := newPublicationSelectionFixture(t)
	parent := filepath.Join(fixture.paths.Home, "ghostty")
	require.NoError(t, os.Mkdir(parent, 0o700))
	selected := filepath.Join(parent, "config")
	target := config.Target{
		ID:     "ghostty",
		Source: model.SourceFiles,
		Root:   &config.Root{Base: model.RootHome, Path: "ghostty/config", Kind: model.SelectionFile},
	}
	configuration := config.Default()
	configuration.Targets = []config.Target{target}
	portable, err := target.Model()
	require.NoError(t, err)
	local, err := NewProvisioningLocalContext(fixture.paths, LocalFilesCapture{}, nil)
	require.NoError(t, err)
	selection, err := selectPublicationTarget(
		context.Background(),
		local,
		configuration,
		target.ID,
		portable,
	)
	require.NoError(t, err)

	captured, err := capturePublicationFiles(context.Background(), selection)
	require.NoError(t, err)
	assert.True(t, captured.complete)
	assert.Empty(t, captured.observations)

	require.NoError(t, os.WriteFile(selected, []byte("published"), 0o600))
	present, err := selectPublicationTarget(
		context.Background(),
		local,
		configuration,
		target.ID,
		portable,
	)
	require.NoError(t, err)
	captured, err = capturePublicationFiles(context.Background(), present)
	require.NoError(t, err)
	assert.True(t, captured.complete)
	require.Len(t, captured.observations, 1)
	assert.Equal(t, ".", captured.observations[0].Identity.FilePath)
	assert.Equal(t, []byte("published"), captured.observations[0].Entry.File.Content)
}

func TestCapturePublicationFilesProvisioningMissingDirectoryRootIsComplete(t *testing.T) {
	fixture := newPublicationSelectionFixture(t)
	target := config.Target{
		ID:     "nvim",
		Source: model.SourceFiles,
		Root:   &config.Root{Base: model.RootHome, Path: "nvim", Kind: model.SelectionDirectory},
	}
	configuration := config.Default()
	configuration.Targets = []config.Target{target}
	portable, err := target.Model()
	require.NoError(t, err)
	local, err := NewProvisioningLocalContext(fixture.paths, LocalFilesCapture{}, nil)
	require.NoError(t, err)
	selection, err := selectPublicationTarget(
		context.Background(),
		local,
		configuration,
		target.ID,
		portable,
	)
	require.NoError(t, err)
	assert.Equal(t, fixture.paths.Home, selection.anchorPath)
	assert.Equal(t, filepath.Join(fixture.paths.Home, "nvim"), selection.resolvedPath)

	captured, err := capturePublicationFiles(context.Background(), selection)
	require.NoError(t, err)
	assert.True(t, captured.complete)
	assert.Empty(t, captured.observations)
}

func assertPublicationProjectionError(t *testing.T, err error, reason publicationReconciliationReason) {
	t.Helper()
	require.ErrorIs(t, err, ErrPublicationReconciliation)
	var classified interface {
		Stage() string
		Reason() string
	}
	require.ErrorAs(t, err, &classified)
	assert.Equal(t, string(publicationProjectionStage), classified.Stage())
	assert.Equal(t, string(reason), classified.Reason())
}

func publicationProjectionSnapshot(selection publicationSelection, entries []model.Entry) model.Snapshot {
	return model.Snapshot{Version: model.SnapshotVersion, Targets: []model.Target{selection.portable}, Entries: entries}
}

func publicationProjectionFile(targetID, path string, kind model.FileKind, content []byte) model.Entry {
	file := &model.FileEntry{Path: path, State: model.FilePresent, Kind: kind, Content: content, Mode: 0o600}
	if kind == model.FileDirectory {
		file.Content = nil
	}
	if kind == model.FileSymlink {
		file.Content = nil
		file.Mode = 0
	}
	return model.Entry{TargetID: targetID, File: file}
}

func publicationProjectionTombstone(targetID, path string) model.Entry {
	return model.Entry{TargetID: targetID, File: &model.FileEntry{Path: path, State: model.FileDeleted}}
}

func publicationProjectionPaths(entries []model.Entry) []string {
	paths := make([]string, 0, len(entries))
	for _, entry := range entries {
		paths = append(paths, entry.File.Path)
	}
	sort.Strings(paths)
	return paths
}

func TestProjectPublicationSnapshotMatchesLocalFileExclusionPolicy(t *testing.T) {
	for _, test := range []struct {
		name    string
		pattern string
		files   []string
		want    []string
	}{
		{name: "question mark", pattern: "?", files: []string{"x", "stay"}, want: []string{"stay"}},
		{name: "dot star root only", pattern: ".*", files: []string{".root", "stay", "nested/.hidden"}, want: []string{"nested", "nested/.hidden", "stay"}},
		{name: "recursive dot star", pattern: "**/.*", files: []string{".root", "stay", "nested/.hidden"}, want: []string{"nested", "stay"}},
		{name: "single star tmp", pattern: "*.tmp", files: []string{"root.tmp", "nested/deep.tmp", "keep"}, want: []string{"keep", "nested", "nested/deep.tmp"}},
		{name: "recursive tmp", pattern: "**/*.tmp", files: []string{"root.tmp", "nested/deep.tmp", "keep"}, want: []string{"keep", "nested"}},
	} {
		t.Run(test.name, func(t *testing.T) {
			fixture := newPublicationSelectionFixture(t)
			root := filepath.Join(fixture.paths.Home, "selected")
			for _, path := range test.files {
				fullPath := filepath.Join(root, filepath.FromSlash(path))
				require.NoError(t, os.MkdirAll(filepath.Dir(fullPath), 0o700))
				require.NoError(t, os.WriteFile(fullPath, []byte(path), 0o600))
			}
			target := cloneSelectionTarget(fixture.target)
			target.Root.Exclude = []string{test.pattern}
			selection := publicationCaptureSelectionFor(t, fixture, target, nil)

			capture, err := capturePublicationFiles(context.Background(), selection)
			require.NoError(t, err)
			assert.True(t, capture.complete)
			capturedPaths := make([]string, 0, len(capture.observations))
			for _, observation := range capture.observations {
				capturedPaths = append(capturedPaths, observation.Identity.FilePath)
			}
			sort.Strings(capturedPaths)
			assert.Equal(t, test.want, capturedPaths)

			entries := make([]model.Entry, 0, len(test.files)*2)
			directories := make(map[string]struct{})
			for _, path := range test.files {
				parts := strings.Split(path, "/")
				for index := 1; index < len(parts); index++ {
					directories[strings.Join(parts[:index], "/")] = struct{}{}
				}
			}
			for directory := range directories {
				entries = append(
					entries,
					publicationProjectionFile(selection.portable.ID, directory, model.FileDirectory, nil),
				)
			}
			for _, path := range test.files {
				entries = append(
					entries,
					publicationProjectionFile(selection.portable.ID, path, model.FileRegular, []byte(path)),
				)
			}
			projected, projectErr := projectPublicationSnapshot(
				selection,
				publicationProjectionSnapshot(selection, entries),
			)
			require.NoError(t, projectErr)
			assert.Equal(t, test.want, publicationProjectionPaths(projected.entries))
		})
	}
}

func TestProjectPublicationSnapshotPrunesExcludedAncestorsAndPreservesIncludedFileData(t *testing.T) {
	fixture := newPublicationSelectionFixture(t)
	target := cloneSelectionTarget(fixture.target)
	target.Root.Exclude = []string{"excluded"}
	selection := publicationCaptureSelectionFor(t, fixture, target, nil)
	root := filepath.Join(fixture.paths.Home, "selected")
	require.NoError(t, os.WriteFile(filepath.Join(root, "keep"), []byte("kept"), 0o600))
	require.NoError(t, os.Symlink("keep", filepath.Join(root, "internal")))
	excludedRoot := filepath.Join(root, "excluded")
	require.NoError(t, os.Mkdir(excludedRoot, 0o700))
	require.NoError(t, os.WriteFile(filepath.Join(excludedRoot, "child"), []byte("omitted"), 0o600))
	captured, captureErr := capturePublicationFiles(context.Background(), selection)
	require.NoError(t, captureErr)
	require.True(t, captured.complete)
	require.Len(t, captured.observations, 2)
	require.NotNil(t, captured.observations[0].Entry)
	require.NotNil(t, captured.observations[0].Entry.File)
	require.NotNil(t, captured.observations[1].Entry)
	require.NotNil(t, captured.observations[1].Entry.File)
	assert.Equal(t, []model.EntryKey{
		{TargetID: selection.portable.ID, Source: model.SourceFiles, FilePath: "internal"},
		{TargetID: selection.portable.ID, Source: model.SourceFiles, FilePath: "keep"},
	}, []model.EntryKey{captured.observations[0].Identity, captured.observations[1].Identity})
	assert.Equal(t, model.ObservationPresent, captured.observations[0].State)
	assert.Equal(t, model.FileSymlink, captured.observations[0].Entry.File.Kind)
	assert.Equal(t, "keep", captured.observations[0].Entry.File.LinkTarget)
	assert.Equal(t, model.ObservationPresent, captured.observations[1].State)
	assert.Equal(t, []byte("kept"), captured.observations[1].Entry.File.Content)

	entries := []model.Entry{
		publicationProjectionFile(selection.portable.ID, "keep", model.FileRegular, []byte("kept")),
		publicationProjectionFile(selection.portable.ID, "excluded/child", model.FileRegular, []byte("omitted")),
		publicationProjectionTombstone(selection.portable.ID, "excluded/gone"),
		publicationProjectionFile(selection.portable.ID, "internal", model.FileSymlink, nil),
		publicationProjectionTombstone(selection.portable.ID, "deleted"),
	}
	entries[3].File.LinkTarget = "keep"
	projected, err := projectPublicationSnapshot(selection, publicationProjectionSnapshot(selection, entries))
	require.NoError(t, err)
	require.Len(t, projected.entries, 3)
	for _, entry := range projected.entries {
		require.NotNil(t, entry.File)
	}
	require.Equal(t, []string{"deleted", "internal", "keep"}, publicationProjectionPaths(projected.entries))
	assert.Equal(t, "keep", projected.entries[1].File.LinkTarget)
	assert.Equal(t, []byte("kept"), projected.entries[2].File.Content)
	assert.Empty(t, projected.untracked)

	malformedExcluded := model.Entry{
		TargetID: selection.portable.ID,
		File:     &model.FileEntry{Path: "excluded/malformed", State: model.FilePresent, Kind: model.FileRegular},
	}
	refused, refusalErr := projectPublicationSnapshot(
		selection,
		publicationProjectionSnapshot(selection, []model.Entry{malformedExcluded}),
	)
	assert.Equal(t, publicationProjection{}, refused)
	assertPublicationProjectionError(t, refusalErr, publicationProjectionReasonSnapshot)
}

func TestProjectPublicationSnapshotAppliesSingleFileDotExcludesLikeCapture(t *testing.T) {
	fixture := newPublicationSelectionFixture(t)
	parent := filepath.Join(fixture.paths.Home, "single-parent")
	require.NoError(t, os.Mkdir(parent, 0o700))
	filePath := filepath.Join(parent, "selected.ini")
	require.NoError(t, os.WriteFile(filePath, []byte("selected"), 0o600))
	for _, test := range []struct {
		name    string
		pattern string
		want    bool
	}{
		{name: "dot matching", pattern: ".*", want: false},
		{name: "dot nonmatching", pattern: "*.ini", want: true},
	} {
		t.Run(test.name, func(t *testing.T) {
			target := config.Target{
				ID:     "single-file",
				Source: model.SourceFiles,
				Root: &config.Root{
					Base:    model.RootHome,
					Path:    "single-parent/selected.ini",
					Kind:    model.SelectionFile,
					Exclude: []string{test.pattern},
				},
			}
			selection := publicationCaptureSelectionFor(t, fixture, target, nil)
			captured, captureErr := capturePublicationFiles(context.Background(), selection)
			require.NoError(t, captureErr)
			if test.want {
				require.Len(t, captured.observations, 1)
				require.NotNil(t, captured.observations[0].Entry)
				require.NotNil(t, captured.observations[0].Entry.File)
				assert.Equal(t, ".", captured.observations[0].Identity.FilePath)
			} else {
				assert.Empty(t, captured.observations)
			}

			entry := publicationProjectionFile(selection.portable.ID, ".", model.FileRegular, []byte("selected"))
			projected, projectErr := projectPublicationSnapshot(
				selection,
				publicationProjectionSnapshot(selection, []model.Entry{entry}),
			)
			require.NoError(t, projectErr)
			if test.want {
				require.Len(t, projected.entries, 1)
				require.NotNil(t, projected.entries[0].File)
				assert.Equal(t, []byte("selected"), projected.entries[0].File.Content)
			} else {
				assert.Empty(t, projected.entries)
			}
		})
	}
}

func TestProjectPublicationSnapshotRejectsRootAndUnsafeLinkShapes(t *testing.T) {
	fixture := newPublicationSelectionFixture(t)
	selection := publicationCaptureSelectionFor(t, fixture, fixture.target, nil)
	for _, test := range []struct {
		name    string
		entries []model.Entry
	}{
		{name: "directory dot", entries: []model.Entry{publicationProjectionFile(selection.portable.ID, ".", model.FileDirectory, nil)}},
		{name: "directory dot tombstone", entries: []model.Entry{publicationProjectionTombstone(selection.portable.ID, ".")}},
		{name: "included external link", entries: []model.Entry{{TargetID: selection.portable.ID, File: &model.FileEntry{Path: "link", State: model.FilePresent, Kind: model.FileSymlink, LinkTarget: "../outside"}}}},
	} {
		t.Run(test.name, func(t *testing.T) {
			projected, err := projectPublicationSnapshot(
				selection,
				publicationProjectionSnapshot(selection, test.entries),
			)
			assert.Equal(t, publicationProjection{}, projected)
			assertPublicationProjectionError(t, err, publicationProjectionReasonSnapshot)
		})
	}

	excludedTarget := cloneSelectionTarget(fixture.target)
	excludedTarget.Root.Exclude = []string{"link"}
	excludedSelection := publicationCaptureSelectionFor(t, fixture, excludedTarget, nil)
	external := model.Entry{
		TargetID: excludedSelection.portable.ID,
		File: &model.FileEntry{
			Path:       "link",
			State:      model.FilePresent,
			Kind:       model.FileSymlink,
			LinkTarget: "../outside",
		},
	}
	projected, err := projectPublicationSnapshot(
		excludedSelection,
		publicationProjectionSnapshot(excludedSelection, []model.Entry{external}),
	)
	require.NoError(t, err)
	assert.Empty(t, projected.entries)
	assert.Empty(t, projected.untracked)

	fileTarget := config.Target{
		ID:     "single-file",
		Source: model.SourceFiles,
		Root:   &config.Root{Base: model.RootHome, Path: "single.ini", Kind: model.SelectionFile},
	}
	require.NoError(t, os.WriteFile(filepath.Join(fixture.paths.Home, "single.ini"), []byte("selected"), 0o600))
	fileSelection := publicationCaptureSelectionFor(t, fixture, fileTarget, nil)
	badSymlink := publicationProjectionFile(fileSelection.portable.ID, ".", model.FileSymlink, nil)
	badSymlink.File.LinkTarget = "inside"
	belowRoot := publicationProjectionFile(
		fileSelection.portable.ID,
		"child",
		model.FileRegular,
		[]byte("not in a single-file target"),
	)
	for _, entry := range []model.Entry{
		publicationProjectionFile(fileSelection.portable.ID, ".", model.FileDirectory, nil),
		badSymlink,
		belowRoot,
	} {
		projected, projectErr := projectPublicationSnapshot(
			fileSelection,
			publicationProjectionSnapshot(fileSelection, []model.Entry{entry}),
		)
		assert.Equal(t, publicationProjection{}, projected)
		assertPublicationProjectionError(t, projectErr, publicationProjectionReasonSnapshot)
	}
	tombstone := publicationProjectionTombstone(fileSelection.portable.ID, ".")
	projected, err = projectPublicationSnapshot(
		fileSelection,
		publicationProjectionSnapshot(fileSelection, []model.Entry{tombstone}),
	)
	require.NoError(t, err)
	assert.Equal(t, []string{"."}, publicationProjectionPaths(projected.entries))
}

func TestProjectPublicationSnapshotRefusesMissingMismatchedAndMalformedDescriptors(t *testing.T) {
	fixture := newPublicationSelectionFixture(t)
	selection := publicationCaptureSelectionFor(t, fixture, fixture.target, nil)
	missing := model.Snapshot{Version: model.SnapshotVersion}
	projected, err := projectPublicationSnapshot(selection, missing)
	assert.Equal(t, publicationProjection{}, projected)
	assertPublicationProjectionError(t, err, publicationProjectionReasonSelection)

	mismatched := selection.portable
	mismatched.Root = &model.FileRoot{Base: model.RootHome, Path: "different", Kind: model.SelectionDirectory}
	projected, err = projectPublicationSnapshot(
		selection,
		model.Snapshot{Version: model.SnapshotVersion, Targets: []model.Target{mismatched}},
	)
	assert.Equal(t, publicationProjection{}, projected)
	assertPublicationProjectionError(t, err, publicationProjectionReasonSelection)

	other := model.Target{ID: "other", Source: model.SourceGNOME, SourceVersion: model.SourceVersion}
	entries := []model.Entry{
		publicationProjectionFile(selection.portable.ID, "keep", model.FileRegular, []byte("kept")),
		{
			TargetID: other.ID,
			File: &model.FileEntry{
				Path:    "wrong",
				State:   model.FilePresent,
				Kind:    model.FileRegular,
				Content: []byte("bad"),
			},
		},
	}
	snapshot := model.Snapshot{
		Version: model.SnapshotVersion,
		Targets: []model.Target{selection.portable, other},
		Entries: entries,
	}
	projected, err = projectPublicationSnapshot(selection, snapshot)
	assert.Equal(t, publicationProjection{}, projected)
	assertPublicationProjectionError(t, err, publicationProjectionReasonSnapshot)

	otherFile := model.Target{
		ID:            "other-files",
		Source:        model.SourceFiles,
		SourceVersion: model.SourceVersion,
		Root:          &model.FileRoot{Base: model.RootHome, Path: "other", Kind: model.SelectionDirectory},
	}
	validOther := model.Snapshot{
		Version: model.SnapshotVersion,
		Targets: []model.Target{selection.portable, otherFile},
		Entries: []model.Entry{
			publicationProjectionFile(selection.portable.ID, "keep", model.FileRegular, []byte("kept")),
			publicationProjectionFile(otherFile.ID, "foreign", model.FileRegular, []byte("ignored")),
		},
	}
	projected, err = projectPublicationSnapshot(selection, validOther)
	require.NoError(t, err)
	assert.Equal(t, []string{"keep"}, publicationProjectionPaths(projected.entries))

	duplicate := publicationProjectionSnapshot(
		selection,
		[]model.Entry{
			publicationProjectionFile(selection.portable.ID, "same", model.FileRegular, []byte("a")),
			publicationProjectionFile(selection.portable.ID, "same", model.FileRegular, []byte("b")),
		},
	)
	projected, err = projectPublicationSnapshot(selection, duplicate)
	assert.Equal(t, publicationProjection{}, projected)
	assertPublicationProjectionError(t, err, publicationProjectionReasonSnapshot)

	invalidTree := publicationProjectionSnapshot(
		selection,
		[]model.Entry{
			publicationProjectionFile(selection.portable.ID, "node", model.FileRegular, []byte("a")),
			publicationProjectionFile(selection.portable.ID, "node/child", model.FileRegular, []byte("b")),
		},
	)
	projected, err = projectPublicationSnapshot(selection, invalidTree)
	assert.Equal(t, publicationProjection{}, projected)
	assertPublicationProjectionError(t, err, publicationProjectionReasonSnapshot)
}

func TestProjectPublicationSnapshotReturnsGNOMEUntrackedBarrierAndDetachedValues(t *testing.T) {
	settings := &publicationCaptureGNOMESettings{}
	_, selection := publicationCaptureGNOMESelectionFor(t, settings, "desktop")
	refs := selection.settingRefs
	require.GreaterOrEqual(t, len(refs), 2)
	present := publicationCaptureGNOMEEntry(
		selection.portable.ID,
		refs[0],
		model.SettingPresent,
		&model.VariantValue{Type: "s", Text: "'synthetic'"},
	)
	reset := publicationCaptureGNOMEEntry(selection.portable.ID, refs[1], model.SettingReset, nil)
	wrongPathRef := refs[0]
	wrongPathRef.Path = "/unapproved/"
	wrongPath := publicationCaptureGNOMEEntry(
		selection.portable.ID,
		wrongPathRef,
		model.SettingPresent,
		&model.VariantValue{Type: "s", Text: "'untracked'"},
	)
	unapprovedRef := SettingRef{SchemaID: "org.example.Unapproved", Path: "/", Key: "foreign"}
	unapproved := publicationCaptureGNOMEEntry(
		selection.portable.ID,
		unapprovedRef,
		model.SettingPresent,
		&model.VariantValue{Type: "s", Text: "'untracked'"},
	)
	snapshot := publicationProjectionSnapshot(selection, []model.Entry{unapproved, reset, wrongPath, present})
	resolveCalls := settings.resolveCalls
	captureCalls := settings.captureCalls
	backendCalls := settings.backendCalls
	projected, err := projectPublicationSnapshot(selection, snapshot)
	require.NoError(t, err)
	require.Len(t, projected.entries, 2)
	require.NotNil(t, projected.entries[0].Setting)
	require.NotNil(t, projected.entries[0].Setting.Value)
	require.NotNil(t, projected.entries[1].Setting)
	require.Equal(t, []model.Entry{present, reset}, projected.entries)
	expectedUntracked := []model.EntryKey{wrongPath.Identity(), unapproved.Identity()}
	sort.Slice(expectedUntracked, func(left, right int) bool {
		return publicationProjectionKeyLess(expectedUntracked[left], expectedUntracked[right])
	})
	assert.Equal(t, expectedUntracked, projected.untracked)
	assert.Equal(t, resolveCalls, settings.resolveCalls)
	assert.Equal(t, captureCalls, settings.captureCalls)
	assert.Equal(t, backendCalls, settings.backendCalls)

	require.Len(t, snapshot.Entries, 4)
	require.NotNil(t, snapshot.Entries[3].Setting)
	require.NotNil(t, snapshot.Entries[3].Setting.Value)
	*snapshot.Entries[3].Setting.Value = model.VariantValue{Type: "s", Text: "'changed'"}
	assert.Equal(t, "'synthetic'", projected.entries[0].Setting.Value.Text)
	require.NotNil(t, snapshot.Entries[0].Setting)
	require.NotNil(t, snapshot.Entries[0].Setting.Value)
	*snapshot.Entries[0].Setting.Value = model.VariantValue{Type: "s", Text: "'changed untracked'"}
	assert.Equal(t, expectedUntracked, projected.untracked)
}

func clonePublicationProjectionSelection(selection publicationSelection) publicationSelection {
	out := selection
	out.target = cloneSelectionTarget(selection.target)
	out.portable = cloneSelectionTargetModel(selection.portable)
	out.excludes = append([]string(nil), selection.excludes...)
	out.settingRefs = append([]SettingRef(nil), selection.settingRefs...)
	return out
}

func TestProjectPublicationSnapshotRequiresApprovedGNOMEPolicyAndMatchingRefs(t *testing.T) {
	settings := &publicationCaptureGNOMESettings{}
	fixture, original := publicationCaptureGNOMESelectionFor(t, settings, "desktop")
	keys, err := matrix.SelectCategories(original.target.GNOMEPolicy.Categories)
	require.NoError(t, err)
	require.Len(t, keys, len(original.settingRefs))
	require.NotEmpty(t, keys)
	require.NotEmpty(t, original.settingRefs)
	assert.NotEqual(t, keys[0].Path, original.settingRefs[0].Path)
	entry := publicationCaptureGNOMEEntry(original.portable.ID, original.settingRefs[0], model.SettingReset, nil)
	snapshot := publicationProjectionSnapshot(original, []model.Entry{entry})

	assertUnchanged := func(t *testing.T, selection publicationSelection, target config.Target, portable model.Target, excludes []string, refs []SettingRef) {
		t.Helper()
		assert.Equal(t, target, selection.target)
		assert.Equal(t, portable, selection.portable)
		assert.Equal(t, excludes, selection.excludes)
		assert.Equal(t, refs, selection.settingRefs)
	}

	healthy := clonePublicationProjectionSelection(original)
	healthyTarget := cloneSelectionTarget(healthy.target)
	healthyPortable := cloneSelectionTargetModel(healthy.portable)
	healthyExcludes := append([]string(nil), healthy.excludes...)
	healthyRefs := append([]SettingRef(nil), healthy.settingRefs...)
	projected, err := projectPublicationSnapshot(healthy, snapshot)
	require.NoError(t, err)
	assert.Equal(t, []model.Entry{entry}, projected.entries)
	assert.Empty(t, projected.untracked)
	assertUnchanged(t, healthy, healthyTarget, healthyPortable, healthyExcludes, healthyRefs)
	assert.Zero(t, settings.resolveCalls)
	assert.Zero(t, settings.captureCalls)
	assert.Zero(t, settings.backendCalls)
	assert.Zero(t, fixture.capture.calls)

	tests := []struct {
		name   string
		mutate func(*publicationSelection)
	}{
		{name: "pending approval", mutate: func(selection *publicationSelection) {
			selection.target.GNOMEPolicy.Approval = config.GNOMEApprovalPending
		}},
		{
			name:   "stale matrix",
			mutate: func(selection *publicationSelection) { selection.target.GNOMEPolicy.MatrixVersion++ },
		},
		{name: "invalid category", mutate: func(selection *publicationSelection) {
			selection.target.GNOMEPolicy.Categories = []string{"unknown-category"}
		}},
		{name: "category digest mismatch", mutate: func(selection *publicationSelection) {
			selection.target.GNOMEPolicy.Categories = []string{"appearance"}
		}},
		{
			name:   "malformed digest",
			mutate: func(selection *publicationSelection) { selection.target.GNOMEPolicy.KeyDigest = "not-a-digest" },
		},
		{name: "forged retained schema key", mutate: func(selection *publicationSelection) {
			selection.settingRefs[len(selection.settingRefs)-1].Key = "zzzz-forged"
		}},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			selection := clonePublicationProjectionSelection(original)
			test.mutate(&selection)
			beforeTarget := cloneSelectionTarget(selection.target)
			beforePortable := cloneSelectionTargetModel(selection.portable)
			beforeExcludes := append([]string(nil), selection.excludes...)
			beforeRefs := append([]SettingRef(nil), selection.settingRefs...)
			refused, refusalErr := projectPublicationSnapshot(selection, snapshot)
			assert.Equal(t, publicationProjection{}, refused)
			assertPublicationProjectionError(t, refusalErr, publicationProjectionReasonInput)
			assertUnchanged(t, selection, beforeTarget, beforePortable, beforeExcludes, beforeRefs)
			assert.Zero(t, settings.resolveCalls)
			assert.Zero(t, settings.captureCalls)
			assert.Zero(t, settings.backendCalls)
			assert.Zero(t, fixture.capture.calls)
		})
	}
}

func TestProjectPublicationSnapshotAcceptsEmptySelectedDirectory(t *testing.T) {
	fixture := newPublicationSelectionFixture(t)
	selection := publicationCaptureSelectionFor(t, fixture, fixture.target, nil)
	capture, err := capturePublicationFiles(context.Background(), selection)
	require.NoError(t, err)
	assert.True(t, capture.complete)
	assert.Empty(t, capture.observations)
	projected, err := projectPublicationSnapshot(selection, publicationProjectionSnapshot(selection, nil))
	require.NoError(t, err)
	assert.Empty(t, projected.entries)
	assert.Empty(t, projected.untracked)
}

func TestProjectPublicationSnapshotEnforcesWholeInputBoundsBeforeFiltering(t *testing.T) {
	fixture := newPublicationSelectionFixture(t)
	selection := publicationCaptureSelectionFor(t, fixture, fixture.target, nil)
	valid := publicationProjectionSnapshot(
		selection,
		[]model.Entry{publicationProjectionFile(selection.portable.ID, "keep", model.FileRegular, []byte("ok"))},
	)
	for _, test := range []struct {
		name     string
		snapshot model.Snapshot
	}{
		{
			name: "entry count",
			snapshot: func() model.Snapshot {
				entries := make([]model.Entry, 20001)
				for index := range entries {
					entries[index] = publicationProjectionFile(selection.portable.ID, fmt.Sprintf("f-%05d", index), model.FileRegular, []byte{})
				}
				result := valid
				result.Entries = entries
				return result
			}(),
		},
		{
			name: "target count",
			snapshot: func() model.Snapshot {
				targets := make([]model.Target, 20001)
				for index := range targets {
					targets[index] = model.Target{ID: fmt.Sprintf("other-%05d", index), Source: model.SourceGNOME, SourceVersion: model.SourceVersion}
				}
				return model.Snapshot{Version: model.SnapshotVersion, Targets: targets}
			}(),
		},
		{
			name: "path depth",
			snapshot: func() model.Snapshot {
				path := strings.Repeat("a/", 32) + "leaf"
				return publicationProjectionSnapshot(selection, []model.Entry{publicationProjectionFile(selection.portable.ID, path, model.FileRegular, []byte{})})
			}(),
		},
		{
			name: "aggregate content",
			snapshot: func() model.Snapshot {
				content := make([]byte, 8*1024*1024)
				entries := make([]model.Entry, 33)
				for index := range entries {
					entries[index] = publicationProjectionFile(selection.portable.ID, fmt.Sprintf("large-%02d", index), model.FileRegular, content)
				}
				return publicationProjectionSnapshot(selection, entries)
			}(),
		},
	} {
		t.Run(test.name, func(t *testing.T) {
			projected, err := projectPublicationSnapshot(selection, test.snapshot)
			assert.Equal(t, publicationProjection{}, projected)
			assertPublicationProjectionError(t, err, publicationProjectionReasonBounds)
		})
	}
}

func TestProjectPublicationSnapshotAcceptsMaximumFilePathDepth(t *testing.T) {
	fixture := newPublicationSelectionFixture(t)
	selection := publicationCaptureSelectionFor(t, fixture, fixture.target, nil)
	path := strings.Repeat("a/", 31) + "leaf"
	entry := publicationProjectionFile(selection.portable.ID, path, model.FileRegular, []byte("body"))
	projected, err := projectPublicationSnapshot(
		selection,
		publicationProjectionSnapshot(selection, []model.Entry{entry}),
	)
	require.NoError(t, err)
	assert.Equal(t, []model.Entry{entry}, projected.entries)
}

func TestProjectPublicationSnapshotRejectsExcludedOversizedFileBeforeFiltering(t *testing.T) {
	fixture := newPublicationSelectionFixture(t)
	target := cloneSelectionTarget(fixture.target)
	target.Root.Exclude = []string{"large.tmp"}
	selection := publicationCaptureSelectionFor(t, fixture, target, nil)
	snapshot := publicationProjectionSnapshot(
		selection,
		[]model.Entry{
			publicationProjectionFile(
				selection.portable.ID,
				"large.tmp",
				model.FileRegular,
				make([]byte, 8*1024*1024+1),
			),
		},
	)
	projected, err := projectPublicationSnapshot(selection, snapshot)
	assert.Equal(t, publicationProjection{}, projected)
	assertPublicationProjectionError(t, err, publicationProjectionReasonBounds)
}

func TestProjectPublicationSnapshotEnforcesGNOMEValueAndMetadataBoundsBeforeFiltering(t *testing.T) {
	settings := &publicationCaptureGNOMESettings{}
	_, selection := publicationCaptureGNOMESelectionFor(t, settings, "desktop")
	unapproved := SettingRef{SchemaID: "org.example.Unapproved", Path: "/", Key: "foreign"}
	tests := []struct {
		name    string
		entries []model.Entry
	}{
		{
			name: "oversized excluded identity value",
			entries: []model.Entry{
				publicationCaptureGNOMEEntry(
					selection.portable.ID,
					unapproved,
					model.SettingPresent,
					&model.VariantValue{Type: "s", Text: strings.Repeat("x", model.MaxVariantTextBytes+1)},
				),
			},
		},
		{
			name: "oversized malformed dual payload",
			entries: func() []model.Entry {
				entry := publicationCaptureGNOMEEntry(
					selection.portable.ID,
					unapproved,
					model.SettingPresent,
					&model.VariantValue{Type: "s", Text: strings.Repeat("x", model.MaxVariantTextBytes+1)},
				)
				entry.File = &model.FileEntry{
					Path:    "child",
					State:   model.FilePresent,
					Kind:    model.FileRegular,
					Content: []byte{},
				}
				return []model.Entry{entry}
			}(),
		},
		{
			name: "aggregate logical metadata",
			entries: func() []model.Entry {
				value := &model.VariantValue{Type: "s", Text: strings.Repeat("x", model.MaxVariantTextBytes)}
				entries := make([]model.Entry, 257)
				for index := range entries {
					ref := SettingRef{
						SchemaID: "org.example.Unapproved",
						Path:     "/",
						Key:      fmt.Sprintf("foreign-%03d", index),
					}
					entries[index] = publicationCaptureGNOMEEntry(
						selection.portable.ID,
						ref,
						model.SettingPresent,
						value,
					)
				}
				return entries
			}(),
		},
		{
			name: "settings path depth",
			entries: []model.Entry{
				publicationCaptureGNOMEEntry(
					selection.portable.ID,
					SettingRef{
						SchemaID: "org.example.Unapproved",
						Path:     "/" + strings.Repeat("a/", 32) + "a/",
						Key:      "foreign",
					},
					model.SettingReset,
					nil,
				),
			},
		},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			projected, err := projectPublicationSnapshot(
				selection,
				publicationProjectionSnapshot(selection, test.entries),
			)
			assert.Equal(t, publicationProjection{}, projected)
			assertPublicationProjectionError(t, err, publicationProjectionReasonBounds)
		})
	}
}

func TestProjectPublicationSnapshotSyntheticBaseReconciliationWitnessForFileExclusions(t *testing.T) {
	fixture := newPublicationSelectionFixture(t)
	root := filepath.Join(fixture.paths.Home, "selected")
	require.NoError(t, os.WriteFile(filepath.Join(root, "keep"), []byte("same"), 0o600))
	require.NoError(t, os.WriteFile(filepath.Join(root, "excluded.tmp"), []byte("local"), 0o600))
	target := cloneSelectionTarget(fixture.target)
	target.Root.Exclude = []string{"*.tmp"}
	selection := publicationCaptureSelectionFor(t, fixture, target, nil)
	localCapture, err := capturePublicationFiles(context.Background(), selection)
	require.NoError(t, err)
	require.True(t, localCapture.complete)
	localEntries := make([]model.Entry, 0, len(localCapture.observations))
	for _, observation := range localCapture.observations {
		if observation.State == model.ObservationPresent {
			localEntries = append(localEntries, *observation.Entry)
		}
	}

	baseEntries := []model.Entry{
		publicationProjectionFile(selection.portable.ID, "keep", model.FileRegular, []byte("same")),
		publicationProjectionFile(selection.portable.ID, "excluded.tmp", model.FileRegular, []byte("excluded")),
	}
	currentEntries := []model.Entry{
		publicationProjectionFile(selection.portable.ID, "keep", model.FileRegular, []byte("same")),
		publicationProjectionFile(selection.portable.ID, "excluded.tmp", model.FileRegular, []byte("excluded")),
	}
	binding, err := syncengine.NewTargetBinding(selection.portable)
	require.NoError(t, err)
	unprojectedPlan, err := syncengine.Reconcile(
		syncengine.BaseView{Entries: baseEntries, Status: syncengine.BaseKnown},
		syncengine.LocalView{Entries: localEntries, Coverage: []string{selection.portable.ID}},
		currentEntries,
		syncengine.Options{Bindings: []syncengine.TargetBinding{binding}},
	)
	require.NoError(t, err)
	require.Len(t, unprojectedPlan.Decisions, 2)
	assert.Equal(t, syncengine.ActionDeleteRemote, unprojectedPlan.Decisions[0].Action)
	assert.Equal(t, syncengine.ReasonLocalChanged, unprojectedPlan.Decisions[0].Reason)
	assert.Equal(t, "excluded.tmp", unprojectedPlan.Decisions[0].Key.FilePath)

	base, err := projectPublicationSnapshot(selection, publicationProjectionSnapshot(selection, baseEntries))
	require.NoError(t, err)
	remote, err := projectPublicationSnapshot(selection, publicationProjectionSnapshot(selection, currentEntries))
	require.NoError(t, err)
	plan, err := syncengine.Reconcile(
		syncengine.BaseView{Entries: base.entries, Status: syncengine.BaseKnown},
		syncengine.LocalView{Entries: localEntries, Coverage: []string{selection.portable.ID}},
		remote.entries,
		syncengine.Options{Bindings: []syncengine.TargetBinding{binding}},
	)
	require.NoError(t, err)
	require.Len(t, plan.Decisions, 1)
	assert.Equal(
		t,
		model.EntryKey{TargetID: selection.portable.ID, Source: model.SourceFiles, FilePath: "keep"},
		plan.Decisions[0].Key,
	)
	assert.Equal(t, syncengine.ActionUnchanged, plan.Decisions[0].Action)
	assert.Equal(t, syncengine.ReasonEqual, plan.Decisions[0].Reason)
}

func TestProjectPublicationSnapshotReturnsIndependentDeterministicCopies(t *testing.T) {
	fixture := newPublicationSelectionFixture(t)
	selection := publicationCaptureSelectionFor(t, fixture, fixture.target, nil)
	beforeTarget := cloneSelectionTarget(selection.target)
	beforePortable := cloneSelectionTargetModel(selection.portable)
	beforeExcludes := append([]string(nil), selection.excludes...)
	beforeRefs := append([]SettingRef(nil), selection.settingRefs...)
	z := publicationProjectionFile(selection.portable.ID, "z", model.FileRegular, []byte("z"))
	a := publicationProjectionFile(selection.portable.ID, "a", model.FileRegular, []byte("a"))
	firstSnapshot := publicationProjectionSnapshot(selection, []model.Entry{z, a})
	secondSnapshot := publicationProjectionSnapshot(selection, []model.Entry{a, z})
	first, err := projectPublicationSnapshot(selection, firstSnapshot)
	require.NoError(t, err)
	second, err := projectPublicationSnapshot(selection, secondSnapshot)
	require.NoError(t, err)
	require.Len(t, first.entries, 2)
	require.Len(t, second.entries, 2)
	for _, entry := range first.entries {
		require.NotNil(t, entry.File)
	}
	require.Equal(t, []string{"a", "z"}, publicationProjectionPaths(first.entries))
	require.Equal(t, first.entries, second.entries)
	assert.Equal(t, beforeTarget, selection.target)
	assert.Equal(t, beforePortable, selection.portable)
	assert.Equal(t, beforeExcludes, selection.excludes)
	assert.Equal(t, beforeRefs, selection.settingRefs)
	require.Len(t, firstSnapshot.Entries, 2)
	require.NotNil(t, firstSnapshot.Entries[0].File)
	require.Len(t, firstSnapshot.Entries[0].File.Content, 1)
	firstSnapshot.Entries[0].File.Content[0] = 'x'
	assert.Equal(t, []byte("z"), first.entries[1].File.Content)
	assert.Equal(t, []byte("a"), first.entries[0].File.Content)
}
