package service

import (
	"context"
	"encoding/hex"
	"errors"
	"fmt"
	"maps"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"testing"

	"github.com/bluesky-social/indigo/atproto/atdata"
	"github.com/ipfs/go-cid"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/lamb-systems/dottie/internal/config"
	"github.com/lamb-systems/dottie/internal/model"
	"github.com/lamb-systems/dottie/internal/platform"
	"github.com/lamb-systems/dottie/internal/publication"
	"github.com/lamb-systems/dottie/internal/publicationstate"
	"github.com/lamb-systems/dottie/internal/remote/atproto"
	"github.com/lamb-systems/dottie/internal/remote/atproto/atprototest"
	"github.com/lamb-systems/dottie/internal/source/files"
	"github.com/lamb-systems/dottie/internal/source/gnome/matrix"
	"github.com/lamb-systems/dottie/internal/syncengine"
)

type publicationSelectionCapture struct {
	calls int
}

func (capture *publicationSelectionCapture) Capture(context.Context, config.Target, string) (files.Result, error) {
	capture.calls++
	return files.Result{}, nil
}

type publicationSelectionSettings struct {
	path       string
	resolveErr error
	resolveN   int
	captureN   int
	backendN   int
}

func (settings *publicationSelectionSettings) Resolve(_ context.Context, _, _, _ string) (string, error) {
	settings.resolveN++
	return settings.path, settings.resolveErr
}

func (settings *publicationSelectionSettings) Capture(context.Context, string, []SettingRef) (SettingsCapture, error) {
	settings.captureN++
	return SettingsCapture{}, nil
}

func (settings *publicationSelectionSettings) Backend() syncengine.SettingsBackend {
	settings.backendN++
	return nil
}

type publicationSelectionFixture struct {
	paths         platform.Paths
	configuration config.Config
	target        config.Target
	local         *PublicationLocalContext
	capture       *publicationSelectionCapture
}

func newPublicationSelectionFixture(t *testing.T) publicationSelectionFixture {
	t.Helper()
	home, err := filepath.EvalSymlinks(t.TempDir())
	require.NoError(t, err)
	paths := platform.Paths{
		Home:       home,
		ConfigHome: filepath.Join(home, ".config"),
		StateHome:  filepath.Join(home, ".state"),
		CacheHome:  filepath.Join(home, ".cache"),
		DataHome:   filepath.Join(home, ".data"),
	}
	for _, path := range []string{paths.ConfigHome, paths.StateHome, paths.CacheHome, paths.DataHome} {
		require.NoError(t, os.MkdirAll(path, 0o700))
	}
	targetPath := filepath.Join(home, "selected")
	require.NoError(t, os.Mkdir(targetPath, 0o700))
	target := config.Target{
		ID:     "selected-files",
		Source: model.SourceFiles,
		Root: &config.Root{
			Base:    model.RootHome,
			Path:    "selected",
			Kind:    model.SelectionDirectory,
			Exclude: []string{".cache", "*.tmp", ".cache"},
		},
	}
	configuration := config.Default()
	configuration.Targets = []config.Target{target}
	capture := &publicationSelectionCapture{}
	local, err := NewPublicationLocalContext(paths, capture, nil)
	require.NoError(t, err)
	return publicationSelectionFixture{
		paths:         paths,
		configuration: configuration,
		target:        target,
		local:         local,
		capture:       capture,
	}
}

func publicationSelectionPortable(t *testing.T, target config.Target) model.Target {
	t.Helper()
	portable, err := target.Model()
	require.NoError(t, err)
	return portable
}

func assertPublicationSelectionError(t *testing.T, err error, reason string) {
	t.Helper()
	require.ErrorIs(t, err, ErrPublicationReconciliation)
	var classified interface {
		Stage() string
		Reason() string
	}
	require.ErrorAs(t, err, &classified)
	assert.Equal(t, "selection", classified.Stage())
	assert.Equal(t, reason, classified.Reason())
}

func TestNewPublicationLocalContextRequiresExplicitBoundedPathsAndUniqueAffinity(t *testing.T) {
	fixture := newPublicationSelectionFixture(t)
	other, err := NewPublicationLocalContext(fixture.paths, nil, nil)
	require.NoError(t, err)
	assert.True(t, samePublicationContext(fixture.local, fixture.local))
	assert.False(t, samePublicationContext(fixture.local, other))
	assert.NotNil(t, fixture.local.files)
	assert.Equal(t, 0, fixture.capture.calls)
	var nilCapture *publicationSelectionCapture
	var nilSettings *publicationSelectionSettings
	typedNil, err := NewPublicationLocalContext(fixture.paths, nilCapture, nilSettings)
	require.NoError(t, err)
	_, usesDefaultCapture := typedNil.files.(LocalFilesCapture)
	assert.True(t, usesDefaultCapture)
	assert.Nil(t, typedNil.settings)
	expectedPathBytes := len(
		fixture.paths.Home,
	) + len(
		fixture.paths.ConfigHome,
	) + len(
		fixture.paths.StateHome,
	) + len(
		fixture.paths.CacheHome,
	) + len(
		fixture.paths.DataHome,
	)
	assert.Equal(t, expectedPathBytes, fixture.local.pathBytes)

	invalid := []platform.Paths{
		{},
		{
			Home:       "relative",
			ConfigHome: fixture.paths.ConfigHome,
			StateHome:  fixture.paths.StateHome,
			CacheHome:  fixture.paths.CacheHome,
			DataHome:   fixture.paths.DataHome,
		},
		{
			Home:       fixture.paths.Home,
			ConfigHome: fixture.paths.ConfigHome,
			StateHome:  fixture.paths.StateHome,
			CacheHome:  fixture.paths.CacheHome,
		},
		{
			Home:       fixture.paths.Home + "\x00",
			ConfigHome: fixture.paths.ConfigHome,
			StateHome:  fixture.paths.StateHome,
			CacheHome:  fixture.paths.CacheHome,
			DataHome:   fixture.paths.DataHome,
		},
		{
			Home:       fixture.paths.Home + string([]byte{0xff}),
			ConfigHome: fixture.paths.ConfigHome,
			StateHome:  fixture.paths.StateHome,
			CacheHome:  fixture.paths.CacheHome,
			DataHome:   fixture.paths.DataHome,
		},
		{
			Home:       "/" + strings.Repeat("h", model.MaxRelativePathBytes),
			ConfigHome: fixture.paths.ConfigHome,
			StateHome:  fixture.paths.StateHome,
			CacheHome:  fixture.paths.CacheHome,
			DataHome:   fixture.paths.DataHome,
		},
	}
	for index, paths := range invalid {
		t.Run(fmt.Sprintf("invalid-%d", index), func(t *testing.T) {
			context, contextErr := NewPublicationLocalContext(paths, nil, nil)
			assert.Nil(t, context)
			assertPublicationSelectionError(t, contextErr, string(publicationSelectionReasonInput))
		})
	}
}

func TestSelectPublicationTargetCopiesExactLocalSelectionAndLeavesConfigurationUnchanged(t *testing.T) {
	fixture := newPublicationSelectionFixture(t)
	fixture.target.Mode = config.BackupOnly
	fixture.configuration.Targets = make([]config.Target, 1, 4)
	fixture.configuration.Targets[0] = fixture.target
	before := cloneSelectionTestConfig(fixture.configuration)
	originalExcludes := append([]string(nil), fixture.target.Root.Exclude...)
	portable := publicationSelectionPortable(t, fixture.target)
	selection, err := selectPublicationTarget(
		context.Background(),
		fixture.local,
		fixture.configuration,
		fixture.target.ID,
		portable,
	)
	require.NoError(t, err)
	assert.True(t, samePublicationContext(selection.context, fixture.local))
	assert.Equal(t, portable, selection.portable)
	assert.Equal(t, config.BackupOnly, selection.mode)
	assert.Equal(t, fixture.target.Root.Exclude, selection.excludes)
	assert.Equal(t, before, fixture.configuration)

	fixture.configuration.Targets[0].ID = "changed-after-selection"
	fixture.configuration.Targets[0].Root.Path = "changed"
	fixture.configuration.Targets[0].Root.Exclude[0] = "changed"
	assert.Equal(t, fixture.target.ID, selection.target.ID)
	assert.Equal(t, "selected", selection.target.Root.Path)
	assert.Equal(t, []string{".cache", "*.tmp", ".cache"}, selection.excludes)
	assert.Equal(t, originalExcludes, selection.target.Root.Exclude)
}

func TestSelectPublicationTargetUsesDefaultModeAndDoesNotMutateBackingTargetSlice(t *testing.T) {
	fixture := newPublicationSelectionFixture(t)
	fixture.configuration.Targets = make([]config.Target, 1, 3)
	fixture.configuration.Targets[0] = fixture.target
	before := cloneSelectionTestConfig(fixture.configuration)
	selection, err := selectPublicationTarget(
		context.Background(),
		fixture.local,
		fixture.configuration,
		fixture.target.ID,
		publicationSelectionPortable(t, fixture.target),
	)
	require.NoError(t, err)
	assert.Equal(t, config.Review, selection.mode)
	assert.Equal(t, before, fixture.configuration)
	assert.Equal(t, fixture.target.ID, fixture.configuration.Targets[0].ID)
}

func TestSelectPublicationTargetRejectsZeroContextAndPortableMismatches(t *testing.T) {
	fixture := newPublicationSelectionFixture(t)
	zero, err := selectPublicationTarget(
		context.Background(),
		&PublicationLocalContext{},
		fixture.configuration,
		fixture.target.ID,
		publicationSelectionPortable(t, fixture.target),
	)
	assert.Equal(t, publicationSelection{}, zero)
	assertPublicationSelectionError(t, err, string(publicationSelectionReasonInput))

	tests := []struct {
		name   string
		mutate func(*model.Target)
	}{
		{name: "independent id", mutate: func(target *model.Target) { target.ID = "remote-other" }},
		{name: "source", mutate: func(target *model.Target) { target.Source = model.SourceGNOME; target.Root = nil }},
		{name: "version", mutate: func(target *model.Target) { target.SourceVersion++ }},
		{name: "base", mutate: func(target *model.Target) { target.Root.Base = model.RootXDGConfig }},
		{name: "path", mutate: func(target *model.Target) { target.Root.Path = "other" }},
		{name: "kind", mutate: func(target *model.Target) { target.Root.Kind = model.SelectionFile }},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			expected := publicationSelectionPortable(t, fixture.target)
			test.mutate(&expected)
			selection, selectErr := selectPublicationTarget(
				context.Background(),
				fixture.local,
				fixture.configuration,
				fixture.target.ID,
				expected,
			)
			assert.Equal(t, publicationSelection{}, selection)
			assertPublicationSelectionError(t, selectErr, string(publicationSelectionReasonTarget))
		})
	}
	selection, err := selectPublicationTarget(
		context.Background(),
		fixture.local,
		fixture.configuration,
		"remote-other",
		publicationSelectionPortable(t, fixture.target),
	)
	assert.Equal(t, publicationSelection{}, selection)
	assertPublicationSelectionError(t, err, string(publicationSelectionReasonTarget))
}

func TestSelectPublicationTargetEnforcesConfigVersionAndCountLimits(t *testing.T) {
	fixture := newPublicationSelectionFixture(t)
	configuration := fixture.configuration
	configuration.Version = 1
	selection, err := selectPublicationTarget(
		context.Background(),
		fixture.local,
		configuration,
		fixture.target.ID,
		publicationSelectionPortable(t, fixture.target),
	)
	assert.Equal(t, publicationSelection{}, selection)
	assertPublicationSelectionError(t, err, string(publicationSelectionReasonConfig))

	configuration = config.Default()
	configuration.Targets = make([]config.Target, 0, publicationSelectionMaxTargets+1)
	configuration.Targets = append(configuration.Targets, fixture.target)
	for index := range publicationSelectionMaxTargets {
		id := fmt.Sprintf("target-%03d", index)
		root := fmt.Sprintf("root-%03d", index)
		require.NoError(t, os.Mkdir(filepath.Join(fixture.paths.Home, root), 0o700))
		configuration.Targets = append(
			configuration.Targets,
			config.Target{
				ID:     id,
				Source: model.SourceFiles,
				Root:   &config.Root{Base: model.RootHome, Path: root, Kind: model.SelectionDirectory},
			},
		)
	}
	require.NoError(t, configuration.Validate())
	selection, err = selectPublicationTarget(
		context.Background(),
		fixture.local,
		configuration,
		fixture.target.ID,
		publicationSelectionPortable(t, fixture.target),
	)
	assert.Equal(t, publicationSelection{}, selection)
	assertPublicationSelectionError(t, err, string(publicationSelectionReasonBounds))
}

func TestSelectPublicationTargetAccepts256DistinctTargets(t *testing.T) {
	fixture := newPublicationSelectionFixture(t)
	configuration := config.Default()
	configuration.Targets = make([]config.Target, 0, publicationSelectionMaxTargets)
	for index := range publicationSelectionMaxTargets {
		id := fmt.Sprintf("target-%03d", index)
		root := fmt.Sprintf("root-%03d", index)
		require.NoError(t, os.Mkdir(filepath.Join(fixture.paths.Home, root), 0o700))
		configuration.Targets = append(
			configuration.Targets,
			config.Target{
				ID:     id,
				Source: model.SourceFiles,
				Root:   &config.Root{Base: model.RootHome, Path: root, Kind: model.SelectionDirectory},
			},
		)
	}
	require.NoError(t, configuration.Validate())
	expected, err := configuration.Targets[0].Model()
	require.NoError(t, err)
	selection, err := selectPublicationTarget(
		context.Background(),
		fixture.local,
		configuration,
		"target-000",
		expected,
	)
	require.NoError(t, err)
	assert.Equal(t, "target-000", selection.target.ID)
}

func TestSelectPublicationTargetBoundsAllConfigStringsExcludesAndCategories(t *testing.T) {
	fixture := newPublicationSelectionFixture(t)
	configuration := fixture.configuration
	configuration.Targets = make([]config.Target, publicationSelectionMaxTargets)
	for index := range configuration.Targets {
		configuration.Targets[index] = config.Target{
			ID: fmt.Sprintf("bounded-%03d", index), Source: model.SourceFiles,
			Root: &config.Root{Base: model.RootHome, Path: fmt.Sprintf("r-%03d", index), Kind: model.SelectionDirectory,
				Exclude: []string{strings.Repeat("a", publicationSelectionMaxExcludeBytes)}},
		}
	}
	selection, err := selectPublicationTarget(
		context.Background(),
		fixture.local,
		configuration,
		fixture.target.ID,
		publicationSelectionPortable(t, fixture.target),
	)
	assert.Equal(t, publicationSelection{}, selection)
	assertPublicationSelectionError(t, err, string(publicationSelectionReasonBounds))

	configuration = cloneSelectionTestConfig(fixture.configuration)
	configuration.Targets[0].Root.Exclude = make([]string, publicationSelectionMaxExcludes)
	for index := range configuration.Targets[0].Root.Exclude {
		configuration.Targets[0].Root.Exclude[index] = fmt.Sprintf("exclude-%02d", index)
	}
	selection, err = selectPublicationTarget(
		context.Background(),
		fixture.local,
		configuration,
		fixture.target.ID,
		publicationSelectionPortable(t, fixture.target),
	)
	require.NoError(t, err)
	assert.Len(t, selection.excludes, publicationSelectionMaxExcludes)

	configuration = cloneSelectionTestConfig(fixture.configuration)
	configuration.Targets[0].Root.Exclude = make([]string, publicationSelectionMaxExcludes+1)
	for index := range configuration.Targets[0].Root.Exclude {
		configuration.Targets[0].Root.Exclude[index] = "x"
	}
	selection, err = selectPublicationTarget(
		context.Background(),
		fixture.local,
		configuration,
		fixture.target.ID,
		publicationSelectionPortable(t, fixture.target),
	)
	assert.Equal(t, publicationSelection{}, selection)
	assertPublicationSelectionError(t, err, string(publicationSelectionReasonBounds))

	configuration = cloneSelectionTestConfig(fixture.configuration)
	configuration.Targets[0].Root.Exclude = make([]string, publicationSelectionMaxExcludes+1)
	selection, err = selectPublicationTarget(
		context.Background(),
		fixture.local,
		configuration,
		fixture.target.ID,
		publicationSelectionPortable(t, fixture.target),
	)
	assert.Equal(t, publicationSelection{}, selection)
	assertPublicationSelectionError(t, err, string(publicationSelectionReasonBounds))

	configuration = cloneSelectionTestConfig(fixture.configuration)
	configuration.Targets = append(configuration.Targets, config.Target{
		ID:     "unselected-gnome",
		Source: model.SourceGNOME,
		GNOMEPolicy: &config.GNOMEPolicy{
			Approval:      config.GNOMEApprovalApproved,
			Categories:    make([]string, matrix.MaxKeys+1),
			MatrixVersion: matrix.Version,
			KeyDigest:     strings.Repeat("0", 64),
		},
	})
	selection, err = selectPublicationTarget(
		context.Background(),
		fixture.local,
		configuration,
		fixture.target.ID,
		publicationSelectionPortable(t, fixture.target),
	)
	assert.Equal(t, publicationSelection{}, selection)
	assertPublicationSelectionError(t, err, string(publicationSelectionReasonBounds))

	configuration = cloneSelectionTestConfig(fixture.configuration)
	configuration.Targets[0].Root.Exclude = []string{strings.Repeat("x", publicationSelectionMaxExcludeBytes)}
	_, err = selectPublicationTarget(
		context.Background(),
		fixture.local,
		configuration,
		fixture.target.ID,
		publicationSelectionPortable(t, fixture.target),
	)
	require.NoError(t, err)
	configuration.Targets[0].Root.Exclude[0] += "x"
	selection, err = selectPublicationTarget(
		context.Background(),
		fixture.local,
		configuration,
		fixture.target.ID,
		publicationSelectionPortable(t, fixture.target),
	)
	assert.Equal(t, publicationSelection{}, selection)
	assertPublicationSelectionError(t, err, string(publicationSelectionReasonBounds))

	configuration = cloneSelectionTestConfig(fixture.configuration)
	categories := make([]string, 0, matrix.MaxKeys+1)
	for index := range matrix.MaxKeys {
		categories = append(categories, fmt.Sprintf("category-%03d", index))
	}
	configuration.Targets = append(configuration.Targets, config.Target{
		ID:     "unselected-gnome",
		Source: model.SourceGNOME,
		GNOMEPolicy: &config.GNOMEPolicy{
			Approval:      config.GNOMEApprovalApproved,
			Categories:    categories,
			MatrixVersion: matrix.Version,
			KeyDigest:     strings.Repeat("0", 64),
		},
	})
	_, err = selectPublicationTarget(
		context.Background(),
		fixture.local,
		configuration,
		fixture.target.ID,
		publicationSelectionPortable(t, fixture.target),
	)
	require.NoError(t, err)
	categories = append(categories, "category-256")
	configuration.Targets[1].GNOMEPolicy.Categories = categories
	selection, err = selectPublicationTarget(
		context.Background(),
		fixture.local,
		configuration,
		fixture.target.ID,
		publicationSelectionPortable(t, fixture.target),
	)
	assert.Equal(t, publicationSelection{}, selection)
	assertPublicationSelectionError(t, err, string(publicationSelectionReasonBounds))
}

func TestSelectPublicationTargetRejectsModelFieldLimitsBeforeRootUse(t *testing.T) {
	fixture := newPublicationSelectionFixture(t)
	cases := []struct {
		name   string
		mutate func(*config.Config)
	}{
		{name: "target id", mutate: func(configuration *config.Config) {
			configuration.Targets[0].ID = strings.Repeat("i", model.MaxTargetIDBytes+1)
		}},
		{name: "relative path", mutate: func(configuration *config.Config) {
			configuration.Targets[0].Root.Path = strings.Repeat("p", model.MaxRelativePathBytes+1)
		}},
		{
			name:   "invalid utf8",
			mutate: func(configuration *config.Config) { configuration.Targets[0].Mode = config.Mode(string([]byte{0xff})) },
		},
	}
	for _, test := range cases {
		t.Run(test.name, func(t *testing.T) {
			configuration := cloneSelectionTestConfig(fixture.configuration)
			test.mutate(&configuration)
			selection, err := selectPublicationTarget(
				context.Background(),
				fixture.local,
				configuration,
				fixture.target.ID,
				publicationSelectionPortable(t, fixture.target),
			)
			assert.Equal(t, publicationSelection{}, selection)
			assert.ErrorIs(t, err, ErrPublicationReconciliation)
		})
	}
}

func TestSelectPublicationTargetExcludesOnlySelfAndPreservesOtherRootChecks(t *testing.T) {
	fixture := newPublicationSelectionFixture(t)
	siblingPath := filepath.Join(fixture.paths.Home, "selected-old")
	require.NoError(t, os.Mkdir(siblingPath, 0o700))
	sibling := config.Target{
		ID:     "sibling",
		Source: model.SourceFiles,
		Root:   &config.Root{Base: model.RootHome, Path: "selected-old", Kind: model.SelectionDirectory},
	}
	fixture.configuration.Targets = make([]config.Target, 2, 4)
	fixture.configuration.Targets[0] = fixture.target
	fixture.configuration.Targets[1] = sibling
	before := cloneSelectionTestConfig(fixture.configuration)
	selection, err := selectPublicationTarget(
		context.Background(),
		fixture.local,
		fixture.configuration,
		fixture.target.ID,
		publicationSelectionPortable(t, fixture.target),
	)
	require.NoError(t, err)
	assert.Equal(t, fixture.target.ID, selection.target.ID)
	assert.Equal(t, before, fixture.configuration)

	nestedPath := filepath.Join(fixture.paths.Home, "selected", "nested")
	require.NoError(t, os.Mkdir(nestedPath, 0o700))
	fixture.configuration.Targets = append(
		fixture.configuration.Targets,
		config.Target{
			ID:     "nested",
			Source: model.SourceFiles,
			Root:   &config.Root{Base: model.RootHome, Path: "selected/nested", Kind: model.SelectionDirectory},
		},
	)
	selection, err = selectPublicationTarget(
		context.Background(),
		fixture.local,
		fixture.configuration,
		fixture.target.ID,
		publicationSelectionPortable(t, fixture.target),
	)
	assert.Equal(t, publicationSelection{}, selection)
	assertPublicationSelectionError(t, err, string(publicationSelectionReasonRoot))
}

func TestSelectPublicationTargetRejectsProtectedAliasesAndBaseEscapes(t *testing.T) {
	fixture := newPublicationSelectionFixture(t)
	protected := filepath.Join(fixture.paths.ConfigHome, "dottie")
	require.NoError(t, os.Mkdir(protected, 0o700))
	alias := filepath.Join(fixture.paths.Home, "protected-alias")
	require.NoError(t, os.Symlink(protected, alias))
	target := config.Target{
		ID:     "protected-alias",
		Source: model.SourceFiles,
		Root:   &config.Root{Base: model.RootHome, Path: "protected-alias", Kind: model.SelectionDirectory},
	}
	configuration := config.Default()
	configuration.Targets = []config.Target{target}
	selection, err := selectPublicationTarget(
		context.Background(),
		fixture.local,
		configuration,
		target.ID,
		publicationSelectionPortable(t, target),
	)
	assert.Equal(t, publicationSelection{}, selection)
	assertPublicationSelectionError(t, err, string(publicationSelectionReasonRoot))

	outside := t.TempDir()
	outsideRoot := filepath.Join(outside, "outside")
	require.NoError(t, os.Mkdir(outsideRoot, 0o700))
	escape := filepath.Join(fixture.paths.Home, "escape")
	require.NoError(t, os.Symlink(outsideRoot, escape))
	target = config.Target{
		ID:     "escape",
		Source: model.SourceFiles,
		Root:   &config.Root{Base: model.RootHome, Path: "escape", Kind: model.SelectionDirectory},
	}
	configuration.Targets = []config.Target{target}
	selection, err = selectPublicationTarget(
		context.Background(),
		fixture.local,
		configuration,
		target.ID,
		publicationSelectionPortable(t, target),
	)
	assert.Equal(t, publicationSelection{}, selection)
	assertPublicationSelectionError(t, err, string(publicationSelectionReasonRoot))

	wholeBase := filepath.Join(fixture.paths.Home, "whole-base")
	require.NoError(t, os.Symlink(fixture.paths.Home, wholeBase))
	target = config.Target{
		ID:     "whole-base",
		Source: model.SourceFiles,
		Root:   &config.Root{Base: model.RootHome, Path: "whole-base", Kind: model.SelectionDirectory},
	}
	configuration.Targets = []config.Target{target}
	selection, err = selectPublicationTarget(
		context.Background(),
		fixture.local,
		configuration,
		target.ID,
		publicationSelectionPortable(t, target),
	)
	assert.Equal(t, publicationSelection{}, selection)
	assertPublicationSelectionError(t, err, string(publicationSelectionReasonRoot))
}

func TestSelectPublicationDirectoryAnchorUsesResolvedDirectoryObject(t *testing.T) {
	fixture := newPublicationSelectionFixture(t)
	actual := filepath.Join(fixture.paths.Home, "actual")
	require.NoError(t, os.Mkdir(actual, 0o700))
	alias := filepath.Join(fixture.paths.Home, "stable-alias")
	require.NoError(t, os.Symlink(actual, alias))
	target := config.Target{
		ID:     "stable-alias",
		Source: model.SourceFiles,
		Root:   &config.Root{Base: model.RootHome, Path: "stable-alias", Kind: model.SelectionDirectory},
	}
	configuration := config.Default()
	configuration.Targets = []config.Target{target}
	local, err := NewPublicationLocalContext(fixture.paths, nil, nil)
	require.NoError(t, err)
	selection, err := selectPublicationTarget(
		context.Background(),
		local,
		configuration,
		target.ID,
		publicationSelectionPortable(t, target),
	)
	require.NoError(t, err)
	assert.Equal(t, actual, selection.resolvedPath)
	assert.Equal(t, actual, selection.anchorPath)
	assert.Empty(t, selection.anchorName)
	current, err := os.Stat(actual)
	require.NoError(t, err)
	assert.True(t, os.SameFile(selection.anchorInfo, current))
}

func TestSelectPublicationFileAnchorIsParentAndBasenameNotFileInode(t *testing.T) {
	fixture := newPublicationSelectionFixture(t)
	selectedPath := filepath.Join(fixture.paths.Home, "selected.ini")
	require.NoError(t, os.WriteFile(selectedPath, []byte("old"), 0o600))
	target := config.Target{
		ID:     "selected-file",
		Source: model.SourceFiles,
		Root:   &config.Root{Base: model.RootHome, Path: "selected.ini", Kind: model.SelectionFile},
	}
	configuration := config.Default()
	configuration.Targets = []config.Target{target}
	selection, err := selectPublicationTarget(
		context.Background(),
		fixture.local,
		configuration,
		target.ID,
		publicationSelectionPortable(t, target),
	)
	require.NoError(t, err)
	assert.Equal(t, selectedPath, selection.resolvedPath)
	assert.Equal(t, fixture.paths.Home, selection.anchorPath)
	assert.Equal(t, "selected.ini", selection.anchorName)
	parentInfo, err := os.Stat(fixture.paths.Home)
	require.NoError(t, err)
	assert.True(t, os.SameFile(selection.anchorInfo, parentInfo))

	oldFile, err := os.Open(selectedPath)
	require.NoError(t, err)
	defer func() { assert.NoError(t, oldFile.Close()) }()
	oldInfo, err := oldFile.Stat()
	require.NoError(t, err)
	replacement := filepath.Join(fixture.paths.Home, "replacement")
	require.NoError(t, os.WriteFile(replacement, []byte("new"), 0o600))
	replacementInfo, err := os.Stat(replacement)
	require.NoError(t, err)
	require.NoError(t, os.Rename(replacement, selectedPath))
	newInfo, err := os.Stat(selectedPath)
	require.NoError(t, err)
	assert.False(t, os.SameFile(oldInfo, newInfo))
	assert.True(t, os.SameFile(replacementInfo, newInfo))
	parentAfter, err := os.Stat(fixture.paths.Home)
	require.NoError(t, err)
	assert.True(t, os.SameFile(selection.anchorInfo, parentAfter))

	reselected, err := selectPublicationTarget(
		context.Background(),
		fixture.local,
		configuration,
		target.ID,
		publicationSelectionPortable(t, target),
	)
	require.NoError(t, err)
	assert.Equal(t, selection.anchorPath, reselected.anchorPath)
	assert.Equal(t, filepath.Base(selectedPath), reselected.anchorName)
	assert.True(t, os.SameFile(selection.anchorInfo, reselected.anchorInfo))
}

func TestSelectPublicationFileAnchorAllowsMissingRootsOnlyWhenProvisioning(t *testing.T) {
	fixture := newPublicationSelectionFixture(t)
	parent := filepath.Join(fixture.paths.Home, "ghostty")
	require.NoError(t, os.Mkdir(parent, 0o700))
	missing := filepath.Join(parent, "config")
	target := config.Target{
		ID:     "ghostty",
		Source: model.SourceFiles,
		Root:   &config.Root{Base: model.RootHome, Path: "ghostty/config", Kind: model.SelectionFile},
	}
	configuration := config.Default()
	configuration.Targets = []config.Target{target}
	portable := publicationSelectionPortable(t, target)

	provisioning, err := NewProvisioningLocalContext(fixture.paths, LocalFilesCapture{}, nil)
	require.NoError(t, err)
	selection, err := selectPublicationTarget(
		context.Background(),
		provisioning,
		configuration,
		target.ID,
		portable,
	)
	require.NoError(t, err)
	assert.Equal(t, missing, selection.resolvedPath)
	assert.Equal(t, parent, selection.anchorPath)
	assert.Equal(t, "config", selection.anchorName)
	parentInfo, err := os.Stat(parent)
	require.NoError(t, err)
	assert.True(t, os.SameFile(selection.anchorInfo, parentInfo))

	_, err = selectPublicationTarget(
		context.Background(),
		fixture.local,
		configuration,
		target.ID,
		portable,
	)
	assertPublicationSelectionError(t, err, string(publicationSelectionReasonRoot))

	missingParent := config.Target{
		ID:     "ghostty",
		Source: model.SourceFiles,
		Root:   &config.Root{Base: model.RootHome, Path: "absent/config", Kind: model.SelectionFile},
	}
	configuration.Targets = []config.Target{missingParent}
	anchored, err := selectPublicationTarget(
		context.Background(),
		provisioning,
		configuration,
		missingParent.ID,
		publicationSelectionPortable(t, missingParent),
	)
	require.NoError(t, err)
	assert.Equal(t, filepath.Join(fixture.paths.Home, "absent", "config"), anchored.resolvedPath)
	assert.Equal(t, fixture.paths.Home, anchored.anchorPath)
	assert.Equal(t, "config", anchored.anchorName)

	_, err = selectPublicationTarget(
		context.Background(),
		fixture.local,
		configuration,
		missingParent.ID,
		publicationSelectionPortable(t, missingParent),
	)
	assertPublicationSelectionError(t, err, string(publicationSelectionReasonRoot))
}

func TestSelectPublicationFileAnchorResolvesContainedSymlinkedParent(t *testing.T) {
	fixture := newPublicationSelectionFixture(t)
	actualParent := filepath.Join(fixture.paths.Home, "actual-parent")
	require.NoError(t, os.Mkdir(actualParent, 0o700))
	selectedName := "settings.ini"
	actualFile := filepath.Join(actualParent, selectedName)
	require.NoError(t, os.WriteFile(actualFile, []byte("synthetic"), 0o600))
	parentAlias := filepath.Join(fixture.paths.Home, "parent-alias")
	require.NoError(t, os.Symlink(actualParent, parentAlias))
	target := config.Target{
		ID:     "aliased-parent-file",
		Source: model.SourceFiles,
		Root:   &config.Root{Base: model.RootHome, Path: "parent-alias/" + selectedName, Kind: model.SelectionFile},
	}
	configuration := config.Default()
	configuration.Targets = []config.Target{target}
	selection, err := selectPublicationTarget(
		context.Background(),
		fixture.local,
		configuration,
		target.ID,
		publicationSelectionPortable(t, target),
	)
	require.NoError(t, err)
	assert.Equal(t, actualFile, selection.resolvedPath)
	assert.Equal(t, actualParent, selection.anchorPath)
	assert.Equal(t, selectedName, selection.anchorName)
	parentInfo, err := os.Stat(actualParent)
	require.NoError(t, err)
	assert.True(t, os.SameFile(selection.anchorInfo, parentInfo))
}

func TestSelectPublicationTargetRejectsMissingWrongKindAndFinalFileSymlink(t *testing.T) {
	fixture := newPublicationSelectionFixture(t)
	cases := []struct {
		name string
		path string
		kind model.SelectionKind
	}{
		{name: "missing", path: "missing", kind: model.SelectionDirectory},
		{name: "wrong kind", path: "selected", kind: model.SelectionFile},
		{name: "final file symlink", path: "selected-link", kind: model.SelectionFile},
	}
	file := filepath.Join(fixture.paths.Home, "file-target")
	require.NoError(t, os.WriteFile(file, []byte("value"), 0o600))
	link := filepath.Join(fixture.paths.Home, "selected-link")
	require.NoError(t, os.Symlink(file, link))
	for _, test := range cases {
		t.Run(test.name, func(t *testing.T) {
			target := config.Target{
				ID:     "candidate",
				Source: model.SourceFiles,
				Root:   &config.Root{Base: model.RootHome, Path: test.path, Kind: test.kind},
			}
			configuration := config.Default()
			configuration.Targets = []config.Target{target}
			selection, err := selectPublicationTarget(
				context.Background(),
				fixture.local,
				configuration,
				target.ID,
				publicationSelectionPortable(t, target),
			)
			assert.Equal(t, publicationSelection{}, selection)
			assertPublicationSelectionError(t, err, string(publicationSelectionReasonRoot))
		})
	}
}

func newApprovedPublicationGNOMETarget(t *testing.T, id string, categories []string) config.Target {
	t.Helper()
	keys, err := matrix.SelectCategories(categories)
	require.NoError(t, err)
	digest, err := matrix.KeySetDigest(keys)
	require.NoError(t, err)
	return config.Target{ID: id, Source: model.SourceGNOME, GNOMEPolicy: &config.GNOMEPolicy{
		Approval:      config.GNOMEApprovalApproved,
		Categories:    append([]string(nil), categories...),
		MatrixVersion: matrix.Version,
		KeyDigest:     hex.EncodeToString(digest[:]),
	}}
}

func TestSelectPublicationGNOMEUsesOnlyResolvedApprovedRefsAndContextAffinity(t *testing.T) {
	fixture := newPublicationSelectionFixture(t)
	settings := &publicationSelectionSettings{path: "/synthetic/"}
	local, err := NewPublicationLocalContext(fixture.paths, fixture.capture, settings)
	require.NoError(t, err)
	target := newApprovedPublicationGNOMETarget(t, "desktop", []string{"fonts", "clock"})
	expectedCategories := append([]string(nil), target.GNOMEPolicy.Categories...)
	configuration := config.Default()
	configuration.Targets = []config.Target{target}
	selection, err := selectPublicationTarget(
		context.Background(),
		local,
		configuration,
		target.ID,
		model.Target{ID: target.ID, Source: model.SourceGNOME, SourceVersion: model.SourceVersion},
	)
	require.NoError(t, err)
	keys, err := matrix.SelectCategories(target.GNOMEPolicy.Categories)
	require.NoError(t, err)
	assert.Len(t, selection.settingRefs, len(keys))
	assert.Equal(t, len(keys), settings.resolveN)
	assert.Equal(t, 0, settings.captureN)
	assert.Equal(t, 0, settings.backendN)
	assert.Equal(t, 0, fixture.capture.calls)
	for index := 1; index < len(selection.settingRefs); index++ {
		assert.True(t, settingRefLess(selection.settingRefs[index-1], selection.settingRefs[index]))
	}
	assert.Equal(t, target.GNOMEPolicy, selection.target.GNOMEPolicy)

	secondLocal, err := NewPublicationLocalContext(fixture.paths, fixture.capture, settings)
	require.NoError(t, err)
	assert.False(t, samePublicationContext(local, secondLocal))
	expectedRefs := make([]SettingRef, 0, len(keys))
	for _, key := range keys {
		expectedRefs = append(expectedRefs, SettingRef{SchemaID: key.SchemaID, Path: "/synthetic/", Key: key.Key})
	}
	sortSettingRefs(expectedRefs)
	assert.Equal(t, expectedRefs, selection.settingRefs)
	configuration.Targets[0].GNOMEPolicy.Categories[0] = "mutated-after-selection"
	assert.Equal(t, expectedCategories, selection.target.GNOMEPolicy.Categories)
}

func TestSelectPublicationGNOMERefusesPendingStaleMissingAndInvalidPolicies(t *testing.T) {
	fixture := newPublicationSelectionFixture(t)
	good := newApprovedPublicationGNOMETarget(t, "desktop", []string{"fonts"})
	cases := []struct {
		name     string
		target   config.Target
		settings SettingsPort
	}{
		{
			name: "pending",
			target: config.Target{
				ID:          good.ID,
				Source:      model.SourceGNOME,
				GNOMEPolicy: &config.GNOMEPolicy{Approval: config.GNOMEApprovalPending},
			},
		},
		{name: "stale matrix", target: func() config.Target {
			target := cloneSelectionTarget(good)
			target.GNOMEPolicy.MatrixVersion++
			return target
		}(), settings: &publicationSelectionSettings{path: "/synthetic/"}},
		{name: "stale digest", target: func() config.Target {
			target := cloneSelectionTarget(good)
			target.GNOMEPolicy.KeyDigest = strings.Repeat("0", 64)
			return target
		}(), settings: &publicationSelectionSettings{path: "/synthetic/"}},
		{name: "missing port", target: good},
		{
			name:     "resolve error",
			target:   good,
			settings: &publicationSelectionSettings{resolveErr: errors.New("synthetic resolver detail")},
		},
		{name: "invalid path", target: good, settings: &publicationSelectionSettings{path: "/bad"}},
		{name: "newline path", target: good, settings: &publicationSelectionSettings{path: "/synthetic/\n/"}},
		{name: "DEL path", target: good, settings: &publicationSelectionSettings{path: "/synthetic/\x7f/"}},
	}
	for _, test := range cases {
		t.Run(test.name, func(t *testing.T) {
			configuration := config.Default()
			configuration.Targets = []config.Target{test.target}
			local, err := NewPublicationLocalContext(fixture.paths, fixture.capture, test.settings)
			require.NoError(t, err)
			portable := model.Target{ID: test.target.ID, Source: model.SourceGNOME, SourceVersion: model.SourceVersion}
			selection, selectErr := selectPublicationTarget(
				context.Background(),
				local,
				configuration,
				test.target.ID,
				portable,
			)
			assert.Equal(t, publicationSelection{}, selection)
			assertPublicationSelectionError(t, selectErr, string(publicationSelectionReasonSettings))
			assert.NotContains(t, selectErr.Error(), "synthetic resolver detail")
			assert.NotContains(t, selectErr.Error(), "\n")
			assert.NotContains(t, selectErr.Error(), "\x7f")
			if settings, ok := test.settings.(*publicationSelectionSettings); ok {
				assert.Equal(t, 0, settings.captureN)
				assert.Equal(t, 0, settings.backendN)
			}
		})
	}
}

func TestValidatePublicationSettingRefsRejectsDuplicateKeys(t *testing.T) {
	refs := []SettingRef{
		{SchemaID: "org.example.Test", Path: "/test/", Key: "value"},
		{SchemaID: "org.example.Test", Path: "/test/", Key: "value"},
	}
	keys, err := validatePublicationSettingRefs("desktop", refs)
	assert.Nil(t, keys)
	assert.Error(t, err)
}

func TestSelectPublicationTargetRefusesWithoutLeakingLocalIdentifiers(t *testing.T) {
	fixture := newPublicationSelectionFixture(t)
	canary := "private-selection-canary"
	configuration := fixture.configuration
	configuration.Targets[0].ID = canary
	configuration.Targets[0].Root.Path = "missing-root-canary"
	portable := model.Target{
		ID:            canary,
		Source:        model.SourceFiles,
		SourceVersion: model.SourceVersion,
		Root: &model.FileRoot{
			Base: model.RootHome,
			Path: "missing-root-canary",
			Kind: model.SelectionDirectory,
		},
	}
	selection, err := selectPublicationTarget(context.Background(), fixture.local, configuration, canary, portable)
	assert.Equal(t, publicationSelection{}, selection)
	assertPublicationSelectionError(t, err, string(publicationSelectionReasonRoot))
	assert.NotContains(t, err.Error(), canary)
	assert.NotContains(t, err.Error(), "missing-root-canary")
}

func TestSelectPublicationTargetHonorsCanceledContext(t *testing.T) {
	fixture := newPublicationSelectionFixture(t)
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	selection, err := selectPublicationTarget(
		ctx,
		fixture.local,
		fixture.configuration,
		fixture.target.ID,
		publicationSelectionPortable(t, fixture.target),
	)
	assert.Equal(t, publicationSelection{}, selection)
	assertPublicationSelectionError(t, err, string(publicationSelectionReasonCanceled))
}

func cloneSelectionTestConfig(configuration config.Config) config.Config {
	out := configuration
	out.Targets = make([]config.Target, len(configuration.Targets))
	for index, target := range configuration.Targets {
		out.Targets[index] = cloneSelectionTarget(target)
	}
	return out
}

func TestPublicationSelectionContextInputsAreDetached(t *testing.T) {
	fixture := newPublicationSelectionFixture(t)
	paths := fixture.paths
	local, err := NewPublicationLocalContext(paths, nil, nil)
	require.NoError(t, err)
	paths.Home = "/changed-after-construction"
	assert.Equal(t, fixture.paths.Home, local.paths.Home)
}

func TestPublicationSelectionConfigValidationHappensAfterBounds(t *testing.T) {
	fixture := newPublicationSelectionFixture(t)
	configuration := fixture.configuration
	configuration.Targets[0].Root.Exclude = make([]string, publicationSelectionMaxExcludes+1)
	for index := range configuration.Targets[0].Root.Exclude {
		configuration.Targets[0].Root.Exclude[index] = "x"
	}
	configuration.Targets[0].Mode = config.Mode("invalid-but-bounded")
	selection, err := selectPublicationTarget(
		context.Background(),
		fixture.local,
		configuration,
		fixture.target.ID,
		publicationSelectionPortable(t, fixture.target),
	)
	assert.Equal(t, publicationSelection{}, selection)
	assertPublicationSelectionError(t, err, string(publicationSelectionReasonBounds))
}

func TestPublicationSelectionUsesFreshTargetSliceWhenOmittingSelf(t *testing.T) {
	fixture := newPublicationSelectionFixture(t)
	fixture.configuration.Targets = make([]config.Target, 1, 5)
	fixture.configuration.Targets[0] = fixture.target
	backing := fixture.configuration.Targets[:cap(fixture.configuration.Targets)]
	backing[1] = config.Target{
		ID:     "backing-canary",
		Source: model.SourceFiles,
		Root:   &config.Root{Base: model.RootHome, Path: "other", Kind: model.SelectionDirectory},
	}
	fixture.configuration.Targets = fixture.configuration.Targets[:1]
	before := cloneSelectionTestConfig(fixture.configuration)
	selection, err := selectPublicationTarget(
		context.Background(),
		fixture.local,
		fixture.configuration,
		fixture.target.ID,
		publicationSelectionPortable(t, fixture.target),
	)
	require.NoError(t, err)
	assert.Equal(t, fixture.target.ID, selection.target.ID)
	assert.True(t, reflect.DeepEqual(before, fixture.configuration))
	assert.Equal(t, "backing-canary", backing[1].ID)
}

func TestPublicationStringBudgetRejectsOversizeWithoutChangingUsage(t *testing.T) {
	budget := publicationStringBudget{used: publicationSelectionMaxStringBytes - 1}
	assert.False(t, budget.add(string([]byte{0xff, 0xff})))
	assert.Equal(t, publicationSelectionMaxStringBytes-1, budget.used)

	fixture := newPublicationSelectionFixture(t)
	configuration := cloneSelectionTestConfig(fixture.configuration)
	configuration.Defaults.Mode = config.Mode(strings.Repeat("x", publicationSelectionMaxStringBytes+1))
	selection, err := selectPublicationTarget(
		context.Background(),
		fixture.local,
		configuration,
		fixture.target.ID,
		publicationSelectionPortable(t, fixture.target),
	)
	assert.Equal(t, publicationSelection{}, selection)
	assertPublicationSelectionError(t, err, string(publicationSelectionReasonBounds))
}

func TestPublicationSelectionStringBudgetExactLimitAndOneByteOver(t *testing.T) {
	fixture := newPublicationSelectionFixture(t)
	target := cloneSelectionTarget(fixture.target)
	target.Root.Exclude = nil
	configuration := config.Default()
	configuration.Targets = []config.Target{target}
	for index := range 3 {
		id := fmt.Sprintf("padding-%d", index)
		root := fmt.Sprintf("padding-root-%d", index)
		require.NoError(t, os.Mkdir(filepath.Join(fixture.paths.Home, root), 0o700))
		configuration.Targets = append(configuration.Targets, config.Target{
			ID: id, Source: model.SourceFiles,
			Root: &config.Root{Base: model.RootHome, Path: root, Kind: model.SelectionDirectory},
		})
	}
	require.NoError(t, configuration.Validate())
	expected, err := target.Model()
	require.NoError(t, err)
	logicalPath := filepath.Join(fixture.paths.Home, target.Root.Path)
	derivedPaths := []string{
		logicalPath,
		logicalPath,
		fixture.paths.Home,
		fixture.paths.Home,
		fixture.paths.ConfigHome,
		logicalPath,
		"",
	}
	fixedBytes := publicationSelectionContractBytes(
		fixture.paths,
		configuration,
		target.ID,
		expected,
		nil,
		derivedPaths,
	)
	patternBytes := publicationSelectionMaxStringBytes - fixedBytes
	const patternsPerRoot = publicationSelectionMaxExcludes
	const maxPatternChunk = publicationSelectionMaxExcludeBytes - 1
	remainingPatterns := len(configuration.Targets) * patternsPerRoot
	remainingBytes := patternBytes
	for targetIndex := range configuration.Targets {
		patterns := make([]string, patternsPerRoot)
		for patternIndex := range patterns {
			remainingPatterns--
			length := min(maxPatternChunk, remainingBytes-remainingPatterns)
			require.GreaterOrEqual(t, length, 1)
			patterns[patternIndex] = strings.Repeat("a", length)
			remainingBytes -= length
		}
		configuration.Targets[targetIndex].Root.Exclude = patterns
	}
	require.Zero(t, remainingBytes)
	require.Equal(
		t,
		publicationSelectionMaxStringBytes,
		publicationSelectionContractBytes(fixture.paths, configuration, target.ID, expected, nil, derivedPaths),
	)
	require.NoError(t, configuration.Validate())
	selection, err := selectPublicationTarget(context.Background(), fixture.local, configuration, target.ID, expected)
	require.NoError(t, err)
	assert.Equal(t, target.ID, selection.target.ID)

	over := cloneSelectionTestConfig(configuration)
	lastTarget := len(over.Targets) - 1
	lastPattern := len(over.Targets[lastTarget].Root.Exclude) - 1
	over.Targets[lastTarget].Root.Exclude[lastPattern] += "a"
	require.Equal(
		t,
		publicationSelectionMaxStringBytes+1,
		publicationSelectionContractBytes(fixture.paths, over, target.ID, expected, nil, derivedPaths),
	)
	require.NoError(t, over.Validate())
	rejected, err := selectPublicationTarget(context.Background(), fixture.local, over, target.ID, expected)
	assert.Equal(t, publicationSelection{}, rejected)
	assertPublicationSelectionError(t, err, string(publicationSelectionReasonBounds))

	budget := publicationStringBudget{used: publicationSelectionMaxStringBytes - 1}
	assert.False(t, budget.add("xx"))
	assert.Equal(t, publicationSelectionMaxStringBytes-1, budget.used)
}

func publicationSelectionContractBytes(
	paths platform.Paths,
	configuration config.Config,
	selectedID string,
	expected model.Target,
	refs []SettingRef,
	derivedPaths []string,
) int {
	total := 0
	add := func(value string) { total += len(value) }
	for _, value := range []string{paths.Home, paths.ConfigHome, paths.StateHome, paths.CacheHome, paths.DataHome, string(configuration.Defaults.Mode)} {
		add(value)
	}
	for _, target := range configuration.Targets {
		add(target.ID)
		add(string(target.Source))
		add(string(target.Mode))
		if target.Root != nil {
			add(string(target.Root.Base))
			add(target.Root.Path)
			add(string(target.Root.Kind))
			for _, pattern := range target.Root.Exclude {
				add(pattern)
			}
		}
		if target.GNOMEPolicy != nil {
			add(string(target.GNOMEPolicy.Approval))
			add(target.GNOMEPolicy.KeyDigest)
			for _, category := range target.GNOMEPolicy.Categories {
				add(category)
			}
		}
	}
	add(selectedID)
	add(expected.ID)
	add(string(expected.Source))
	if expected.Root != nil {
		add(string(expected.Root.Base))
		add(expected.Root.Path)
		add(string(expected.Root.Kind))
	}
	for _, ref := range refs {
		add(ref.SchemaID)
		add(ref.Path)
		add(ref.Key)
	}
	for _, value := range derivedPaths {
		add(value)
	}
	return total
}

func TestMaterialATProtoRefusesRepositoryViews(t *testing.T) {
	ctx := context.Background()
	binding := atprotoMaterialBinding(atprotoMaterialDID)

	type viewCase struct {
		name      string
		reason    string
		records   func(t *testing.T) map[atproto.RecordKey][]byte
		servedCAR func(t *testing.T, repository *atprotoMaterialRepository) []byte
	}
	snapshotKey := func(t *testing.T, sequence uint64) atproto.RecordKey {
		t.Helper()
		key, err := publication.SequenceKey(sequence)
		require.NoError(t, err)
		return atproto.RecordKey{Collection: publication.SnapshotNSID, RKey: key}
	}
	headKey := atproto.RecordKey{Collection: publication.HeadNSID, RKey: materialHeadKey}
	cases := []viewCase{
		{name: "missing-head", reason: "head", records: func(t *testing.T) map[atproto.RecordKey][]byte {
			genesis := atprotoMaterialGenesisRecords(t, binding)
			delete(genesis, headKey)
			return genesis
		}},
		{name: "head-without-snapshot", reason: "snapshot", records: func(t *testing.T) map[atproto.RecordKey][]byte {
			genesis := atprotoMaterialGenesisRecords(t, binding)
			delete(genesis, snapshotKey(t, 0))
			return genesis
		}},
		{name: "broken-chain", reason: "chain", records: func(t *testing.T) map[atproto.RecordKey][]byte {
			first, _ := atprotoMaterialRecords(t, binding, [16]byte{0x51, 0x71}, 0, nil)
			firstCID, err := publication.RecordCID(first)
			require.NoError(t, err)
			third, head := atprotoMaterialRecords(t, binding, [16]byte{0x51, 0x73}, 2, firstCID)
			return map[atproto.RecordKey][]byte{snapshotKey(t, 0): first, snapshotKey(t, 2): third, headKey: head}
		}},
		{name: "parent-mismatch", reason: "chain", records: func(t *testing.T) map[atproto.RecordKey][]byte {
			first, firstHead := atprotoMaterialRecords(t, binding, [16]byte{0x51, 0x74}, 0, nil)
			detached, err := publication.RecordCID(firstHead)
			require.NoError(t, err)
			second, head := atprotoMaterialRecords(t, binding, [16]byte{0x51, 0x75}, 1, detached)
			return map[atproto.RecordKey][]byte{snapshotKey(t, 0): first, snapshotKey(t, 1): second, headKey: head}
		}},
		{name: "foreign-vault", reason: "vault", records: func(t *testing.T) map[atproto.RecordKey][]byte {
			foreign := binding
			foreign.Vault = [32]byte{0x91, 0x92, 0x93}
			return atprotoMaterialGenesisRecords(t, foreign)
		}},
		{name: "wrong-snapshot-key", reason: "record_key", records: func(t *testing.T) map[atproto.RecordKey][]byte {
			snapshotRecord, headRecord := atprotoMaterialRecords(t, binding, [16]byte{0x51, 0x76}, 0, nil)
			return map[atproto.RecordKey][]byte{
				{Collection: publication.SnapshotNSID, RKey: "self"}: snapshotRecord,
				headKey: headRecord,
			}
		}},
		{name: "unexpected-head-key", reason: "head_key", records: func(t *testing.T) map[atproto.RecordKey][]byte {
			genesis := atprotoMaterialGenesisRecords(t, binding)
			records := make(map[atproto.RecordKey][]byte, len(genesis)+1)
			maps.Copy(records, genesis)
			records[atproto.RecordKey{Collection: publication.HeadNSID, RKey: "current"}] = records[headKey]
			return records
		}},
		{
			name:   "extra-head-vault-mismatch",
			reason: "head_key",
			records: func(t *testing.T) map[atproto.RecordKey][]byte {
				genesis := atprotoMaterialGenesisRecords(t, binding)
				records := make(map[atproto.RecordKey][]byte, len(genesis)+1)
				maps.Copy(records, genesis)
				third := binding
				third.Vault = [32]byte{0x94, 0x95, 0x96}
				foreignKey, err := publication.KeyLayoutExtra.HeadRKey([32]byte{0x97, 0x98})
				require.NoError(t, err)
				thirdHead := atprotoMaterialGenesisRecords(t, third)[headKey]
				records[atproto.RecordKey{Collection: publication.HeadNSID, RKey: foreignKey}] = thirdHead
				return records
			},
		},
		{name: "hostile-car", reason: "revision", records: func(t *testing.T) map[atproto.RecordKey][]byte {
			return atprotoMaterialGenesisRecords(t, binding)
		}, servedCAR: func(t *testing.T, repository *atprotoMaterialRepository) []byte {
			genesis := atprotoMaterialGenesisRecords(t, binding)
			targetCID, err := publication.RecordCID(genesis[snapshotKey(t, 0)])
			require.NoError(t, err)
			identifier, err := cid.Cast(targetCID)
			require.NoError(t, err)
			replacementCandidate := materialTestCandidate(
				t,
				binding,
				[16]byte{0x51, 0x79},
				0,
				nil,
				[]byte("synthetic shadow payload"),
			)
			return atprotoMaterialTamperSnapshot(t, repository.car(), identifier, replacementCandidate.SnapshotRecord)
		}},
	}
	for _, testCase := range cases {
		t.Run(testCase.name, func(t *testing.T) {
			repository := newATProtoMaterialRepository(t, atprotoMaterialDID)
			repository.setRecords(t, testCase.records(t))
			transport := newATProtoMaterialTransport(t, binding, atprotoMaterialDID, repository)
			if testCase.servedCAR != nil {
				repository.serveCar(t, testCase.servedCAR(t, repository))
			}
			view, err := transport.ReadView(ctx)
			requireATProtoMaterialRefusal(t, err, ErrATProtoMaterialView, testCase.reason)
			assert.Equal(t, publicationstate.SuppliedRepositoryView{}, view)
			assert.Equal(t, 0, repository.uploadCount())
			assert.Equal(t, 0, repository.applyCount())
		})
	}

	for _, collection := range []string{
		atproto.VaultHeadNSID, atproto.VaultControlNSID, atproto.VaultSnapshotNSID,
		atproto.VaultPolicyNSID, atproto.VaultCertificateNSID, atproto.VaultCheckpointNSID, atproto.VaultAttestationNSID,
	} {
		t.Run("legacy-"+collection, func(t *testing.T) {
			repository := newATProtoMaterialRepository(t, atprotoMaterialDID)
			records := atprotoMaterialGenesisRecords(t, binding)
			legacy, err := atprototest.BuildRecord(collection, "self", map[string]any{"schemaVersion": int64(1)})
			require.NoError(t, err)
			records[atproto.RecordKey{Collection: collection, RKey: "self"}] = legacy.Data
			repository.setRecords(t, records)
			transport := newATProtoMaterialTransport(t, binding, atprotoMaterialDID, repository)
			view, viewErr := transport.ReadView(ctx)
			requireATProtoMaterialRefusal(t, viewErr, ErrATProtoMaterialView, "legacy_profile")
			assert.Equal(t, publicationstate.SuppliedRepositoryView{}, view)

			empty := newATProtoMaterialRepository(t, atprotoMaterialDID)
			empty.setRecords(t, map[atproto.RecordKey][]byte{
				{Collection: collection, RKey: "self"}: legacy.Data,
			})
			emptyTransport := newATProtoMaterialTransport(t, binding, atprotoMaterialDID, empty)
			emptyView, emptyErr := emptyTransport.ReadView(ctx)
			requireATProtoMaterialRefusal(t, emptyErr, ErrATProtoMaterialView, "legacy_profile")
			assert.Equal(t, publicationstate.SuppliedRepositoryView{}, emptyView)
		})
	}
}

func TestMaterialATProtoRefusesTamperedCarWithoutShadowRead(t *testing.T) {
	ctx := context.Background()
	binding := atprotoMaterialBinding(atprotoMaterialDID)
	repository := newATProtoMaterialRepository(t, atprotoMaterialDID)
	genesis := atprotoMaterialGenesisRecords(t, binding)
	repository.setRecords(t, genesis)
	key, err := publication.SequenceKey(0)
	require.NoError(t, err)
	committed, err := publication.RecordCID(genesis[atproto.RecordKey{Collection: publication.SnapshotNSID, RKey: key}])
	require.NoError(t, err)
	identifier, err := cid.Cast(committed)
	require.NoError(t, err)
	substitute := materialTestCandidate(
		t,
		binding,
		[16]byte{0x51, 0x7a},
		0,
		nil,
		[]byte("synthetic substitute payload"),
	)
	repository.serveCar(t, atprotoMaterialTamperSnapshot(t, repository.car(), identifier, substitute.SnapshotRecord))
	transport := newATProtoMaterialTransport(t, binding, atprotoMaterialDID, repository)

	view, readErr := transport.ReadView(ctx)
	requireATProtoMaterialRefusal(t, readErr, ErrATProtoMaterialView, "revision")
	require.ErrorIs(t, readErr, atproto.ErrUntrustedCar)
	assert.Equal(t, publicationstate.SuppliedRepositoryView{}, view)
	assert.Equal(t, 0, repository.uploadCount())
	assert.Equal(t, 0, repository.applyCount())
}

func TestMaterialATProtoRefusesRecordByteSubstitution(t *testing.T) {
	binding := atprotoMaterialBinding(atprotoMaterialDID)
	snapshotRecord, headRecord := atprotoMaterialRecords(t, binding, [16]byte{0x51, 0x7b}, 0, nil)
	committed, err := publication.RecordCID(snapshotRecord)
	require.NoError(t, err)
	identifier, err := cid.Cast(committed)
	require.NoError(t, err)
	require.NoError(
		t,
		atprotoMaterialRoundTrip(
			atproto.ProvenRecord{CID: identifier.String(), Data: snapshotRecord},
			identifier.String(),
		),
	)

	substitute := materialTestCandidate(
		t,
		binding,
		[16]byte{0x51, 0x7c},
		0,
		nil,
		[]byte("synthetic substitute payload"),
	)
	require.Error(
		t,
		atprotoMaterialRoundTrip(
			atproto.ProvenRecord{CID: identifier.String(), Data: substitute.SnapshotRecord},
			identifier.String(),
		),
	)
	require.Error(
		t,
		atprotoMaterialRoundTrip(atproto.ProvenRecord{CID: identifier.String(), Data: headRecord}, identifier.String()),
	)
}

func TestMaterialATProtoKeepsUnrelatedCollectionsSeparate(t *testing.T) {
	ctx := context.Background()
	binding := atprotoMaterialBinding(atprotoMaterialDID)
	repository := newATProtoMaterialRepository(t, atprotoMaterialDID)
	genesis := atprotoMaterialGenesisRecords(t, binding)
	repository.setRecords(t, genesis)
	unrelated, err := atprototest.BuildRecord(
		"app.bsky.feed.post",
		"self",
		map[string]any{"text": "synthetic unrelated record"},
	)
	require.NoError(t, err)
	repository.commitRecord(t, atproto.RecordKey{Collection: "app.bsky.feed.post", RKey: "self"}, unrelated.Data)
	transport := newATProtoMaterialTransport(t, binding, atprotoMaterialDID, repository)

	view, err := transport.ReadView(ctx)
	require.NoError(t, err)
	assert.Equal(t, binding, view.Origin)
	assert.Equal(t, publicationstate.ViewScopeWholeRepository, view.Scope)
	assert.Nil(t, view.SuppliedContext.Policy)
	assert.Equal(t, genesis[atproto.RecordKey{Collection: publication.HeadNSID, RKey: materialHeadKey}], view.Head)
	require.Len(t, view.Snapshots, 1)
	assert.Equal(
		t,
		genesis[atproto.RecordKey{Collection: publication.SnapshotNSID, RKey: view.Snapshots[0].Key}],
		view.Snapshots[0].Raw,
	)
}

func TestMaterialATProtoReadsEachLayoutFromSharedCollections(t *testing.T) {
	ctx := context.Background()
	original := atprotoMaterialBinding(atprotoMaterialDID)
	extra := original
	extra.Vault = [32]byte{0x62, 0x71}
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
	repository := newATProtoMaterialRepository(t, atprotoMaterialDID)
	repository.setRecords(t, records)

	sequenceKey, err := publication.SequenceKey(0)
	require.NoError(t, err)
	originalView, err := newATProtoMaterialTransport(t, original, atprotoMaterialDID, repository).ReadView(ctx)
	require.NoError(t, err)
	require.Len(t, originalView.Snapshots, 1)
	assert.Equal(t, original, originalView.Origin)
	assert.Equal(t, sequenceKey, originalView.Snapshots[0].Key)
	originalHead, err := publication.DecodeHead(originalView.Head)
	require.NoError(t, err)
	assert.Equal(t, original.Vault, originalHead.Vault)

	extraView, err := newATProtoMaterialTransport(t, extra, atprotoMaterialDID, repository).ReadView(ctx)
	require.NoError(t, err)
	require.Len(t, extraView.Snapshots, 1)
	assert.Equal(t, extra, extraView.Origin)
	assert.Equal(t, sequenceKey, extraView.Snapshots[0].Key)
	extraHead, err := publication.DecodeHead(extraView.Head)
	require.NoError(t, err)
	assert.Equal(t, extra.Vault, extraHead.Vault)
}

func TestMaterialATProtoVerifiesRegistryEntriesForBothLayouts(t *testing.T) {
	ctx := context.Background()
	original := atprotoMaterialBinding(atprotoMaterialDID)
	extra := original
	extra.Vault = [32]byte{0x63, 0x72}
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
	extraHeadKey, err := extra.KeyLayout.HeadRKey(extra.Vault)
	require.NoError(t, err)
	encoded, err := publication.EncodeRegistry(publication.RegistryRecord{
		SchemaVersion: publication.SchemaVersion,
		Vaults: []publication.RegistryEntry{
			{Vault: original.Vault, Head: publication.HeadNSID + "/" + publication.HeadRKeySelf},
			{Vault: extra.Vault, Head: publication.HeadNSID + "/" + extraHeadKey},
		},
	})
	require.NoError(t, err)
	records[atproto.RecordKey{Collection: publication.RegistryNSID, RKey: materialRegistryKey}] = encoded
	repository := newATProtoMaterialRepository(t, atprotoMaterialDID)
	repository.setRecords(t, records)

	revision, err := repository.reader().Read(ctx, atprotoMaterialDID)
	require.NoError(t, err)
	registry, present, err := atprotoMaterialRegistry(revision)
	require.NoError(t, err)
	require.True(t, present)
	assert.Len(t, registry.Vaults, 2)
}

func TestMaterialATProtoRefusesTwoHeadsForOneVault(t *testing.T) {
	ctx := context.Background()
	original := atprotoMaterialBinding(atprotoMaterialDID)
	extra := original
	extra.KeyLayout = publication.KeyLayoutExtra
	records := atprotoMaterialGenesisRecords(t, original)
	extraHead, err := extra.KeyLayout.HeadRKey(extra.Vault)
	require.NoError(t, err)
	extraSnapshot, err := extra.KeyLayout.SnapshotRKey(extra.Vault, "0000000000000000")
	require.NoError(t, err)
	extraRecords := atprotoMaterialGenesisRecords(t, extra)
	records[atproto.RecordKey{Collection: publication.HeadNSID, RKey: extraHead}] =
		extraRecords[atproto.RecordKey{Collection: publication.HeadNSID, RKey: materialHeadKey}]
	records[atproto.RecordKey{Collection: publication.SnapshotNSID, RKey: extraSnapshot}] =
		extraRecords[atproto.RecordKey{Collection: publication.SnapshotNSID, RKey: "0000000000000000"}]
	repository := newATProtoMaterialRepository(t, atprotoMaterialDID)
	repository.setRecords(t, records)

	_, err = newATProtoMaterialTransport(t, original, atprotoMaterialDID, repository).ReadView(ctx)
	requireATProtoMaterialRefusal(t, err, ErrATProtoMaterialView, "head_key")
}

func TestMaterialATProtoRefusesAHeadInTheOtherLayoutForTheSameVault(t *testing.T) {
	ctx := context.Background()
	original := atprotoMaterialBinding(atprotoMaterialDID)
	extra := original
	extra.KeyLayout = publication.KeyLayoutExtra
	records := atprotoMaterialGenesisRecords(t, original)
	extraHead, err := extra.KeyLayout.HeadRKey(extra.Vault)
	require.NoError(t, err)
	extraSnapshot, err := extra.KeyLayout.SnapshotRKey(extra.Vault, "0000000000000000")
	require.NoError(t, err)
	extraRecords := atprotoMaterialGenesisRecords(t, extra)
	records[atproto.RecordKey{Collection: publication.HeadNSID, RKey: extraHead}] =
		extraRecords[atproto.RecordKey{Collection: publication.HeadNSID, RKey: materialHeadKey}]
	records[atproto.RecordKey{Collection: publication.SnapshotNSID, RKey: extraSnapshot}] =
		extraRecords[atproto.RecordKey{Collection: publication.SnapshotNSID, RKey: "0000000000000000"}]
	delete(records, atproto.RecordKey{Collection: publication.HeadNSID, RKey: materialHeadKey})
	delete(records, atproto.RecordKey{Collection: publication.SnapshotNSID, RKey: "0000000000000000"})
	repository := newATProtoMaterialRepository(t, atprotoMaterialDID)
	repository.setRecords(t, records)

	_, err = newATProtoMaterialTransport(t, original, atprotoMaterialDID, repository).ReadView(ctx)
	requireATProtoMaterialRefusal(t, err, ErrATProtoMaterialView, "head_key")
}

func TestMaterialATProtoReadsAnExtraChainAndIgnoresAnotherExtraVault(t *testing.T) {
	ctx := context.Background()
	extra := atprotoMaterialBinding(atprotoMaterialDID)
	extra.Vault = [32]byte{0x67, 0x76}
	extra.KeyLayout = publication.KeyLayoutExtra
	other := extra
	other.Vault = [32]byte{0x68, 0x77}
	records := atprotoMaterialGenesisRecords(t, atprotoMaterialBinding(atprotoMaterialDID))
	first, _ := atprotoMaterialRecords(t, extra, [16]byte{0x57, 0x61}, 0, nil)
	firstCID, err := publication.RecordCID(first)
	require.NoError(t, err)
	second, head := atprotoMaterialRecords(t, extra, [16]byte{0x57, 0x61}, 1, firstCID)
	snapshot0, err := extra.KeyLayout.SnapshotRKey(extra.Vault, "0000000000000000")
	require.NoError(t, err)
	snapshot1, err := extra.KeyLayout.SnapshotRKey(extra.Vault, "0000000000000001")
	require.NoError(t, err)
	headKey, err := extra.KeyLayout.HeadRKey(extra.Vault)
	require.NoError(t, err)
	records[atproto.RecordKey{Collection: publication.SnapshotNSID, RKey: snapshot0}] = first
	records[atproto.RecordKey{Collection: publication.SnapshotNSID, RKey: snapshot1}] = second
	records[atproto.RecordKey{Collection: publication.HeadNSID, RKey: headKey}] = head
	for key, data := range atprotoMaterialGenesisRecords(t, other) {
		switch key.Collection {
		case publication.SnapshotNSID:
			remote, err := other.KeyLayout.SnapshotRKey(other.Vault, key.RKey)
			require.NoError(t, err)
			records[atproto.RecordKey{Collection: publication.SnapshotNSID, RKey: remote}] = data
		case publication.HeadNSID:
			remote, err := other.KeyLayout.HeadRKey(other.Vault)
			require.NoError(t, err)
			records[atproto.RecordKey{Collection: publication.HeadNSID, RKey: remote}] = data
		default:
			require.FailNowf(t, "unexpected genesis collection", "%q", key.Collection)
		}
	}
	repository := newATProtoMaterialRepository(t, atprotoMaterialDID)
	repository.setRecords(t, records)
	view, err := newATProtoMaterialTransport(t, extra, atprotoMaterialDID, repository).ReadView(ctx)
	require.NoError(t, err)
	require.Len(t, view.Snapshots, 2)
	assert.Equal(t, "0000000000000000", view.Snapshots[0].Key)
	assert.Equal(t, "0000000000000001", view.Snapshots[1].Key)
}

func TestMaterialATProtoRefusesAHeadlessExtraSnapshotForTheBoundVault(t *testing.T) {
	ctx := context.Background()
	original := atprotoMaterialBinding(atprotoMaterialDID)
	extra := original
	extra.KeyLayout = publication.KeyLayoutExtra
	records := atprotoMaterialGenesisRecords(t, original)
	extraSnapshot, err := extra.KeyLayout.SnapshotRKey(extra.Vault, "0000000000000000")
	require.NoError(t, err)
	extraRecords := atprotoMaterialGenesisRecords(t, extra)
	records[atproto.RecordKey{Collection: publication.SnapshotNSID, RKey: extraSnapshot}] =
		extraRecords[atproto.RecordKey{Collection: publication.SnapshotNSID, RKey: "0000000000000000"}]
	repository := newATProtoMaterialRepository(t, atprotoMaterialDID)
	repository.setRecords(t, records)

	_, err = newATProtoMaterialTransport(t, original, atprotoMaterialDID, repository).ReadView(ctx)
	requireATProtoMaterialRefusal(t, err, ErrATProtoMaterialView, "snapshot_key")
}

func TestMaterialATProtoRefusesAnExtraBindingWhenSelfCarriesItsVault(t *testing.T) {
	ctx := context.Background()
	original := atprotoMaterialBinding(atprotoMaterialDID)
	extra := original
	extra.KeyLayout = publication.KeyLayoutExtra
	records := atprotoMaterialGenesisRecords(t, original)
	repository := newATProtoMaterialRepository(t, atprotoMaterialDID)
	repository.setRecords(t, records)

	_, err := newATProtoMaterialTransport(t, extra, atprotoMaterialDID, repository).ReadView(ctx)
	requireATProtoMaterialRefusal(t, err, ErrATProtoMaterialView, "head_key")
}

func TestMaterialATProtoCreatesARegistryListingMixedHeads(t *testing.T) {
	ctx := context.Background()
	fixture := newATProtoMaterialFixture(t)
	extra := fixture.binding
	extra.Vault = [32]byte{0x75, 0x84}
	extra.KeyLayout = publication.KeyLayoutExtra
	records := atprotoMaterialGenesisRecords(t, fixture.binding)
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
	fixture.repository.setRecords(t, records)
	revision, err := fixture.repository.reader().Read(ctx, atprotoMaterialDID)
	require.NoError(t, err)
	outcome, err := fixture.transport.CreateRegistry(ctx, publicationstate.SuppliedContext{
		RepositoryRevision: revision.Rev(),
		RepositoryDigest:   []byte(revision.CommitCID()),
	}, MaterialRegistryRequest{Vault: fixture.binding.Vault})
	require.NoError(t, err)
	assert.Equal(t, MaterialRegistryCreated, outcome.Status)
	assert.Equal(t, 1, fixture.repository.applyCount())
	revision, err = fixture.repository.reader().Read(ctx, atprotoMaterialDID)
	require.NoError(t, err)
	registry, present, err := atprotoMaterialRegistry(revision)
	require.NoError(t, err)
	require.True(t, present)
	assert.Len(t, registry.Vaults, 2)
	assert.Equal(t, fixture.binding.Vault, registry.Default)
}

func TestMaterialATProtoExtraLayoutWritesExtraRKeys(t *testing.T) {
	binding := atprotoMaterialBinding(atprotoMaterialDID)
	binding.Vault = [32]byte{0x31, 0x91}
	binding.KeyLayout = publication.KeyLayoutExtra
	fixture := newATProtoMaterialFixtureWithBinding(
		t, binding, newATProtoMaterialRepository(t, atprotoMaterialDID),
	)
	original := atprotoMaterialBinding(atprotoMaterialDID)
	fixture.repository.setRecords(t, atprotoMaterialGenesisRecords(t, original))
	proposal, result := fixture.publish(t)
	require.Equal(t, publicationstate.OutcomeCurrent, result.Outcome)
	bodies := fixture.repository.appliedBodies()
	require.NotEmpty(t, bodies)
	require.Len(t, bodies[0].Writes, 2)
	snapshotRKey, err := binding.KeyLayout.SnapshotRKey(binding.Vault, proposal.Batch.SnapshotKey)
	require.NoError(t, err)
	headRKey, err := binding.KeyLayout.HeadRKey(binding.Vault)
	require.NoError(t, err)
	vaultHex := hex.EncodeToString(binding.Vault[:])
	assert.Equal(t, "0000000000000000", proposal.Batch.SnapshotKey)
	assert.Equal(t, vaultHex+"-0000000000000000", bodies[0].Writes[0].RKey)
	assert.Equal(t, vaultHex, bodies[0].Writes[1].RKey)
	assert.Equal(t, snapshotRKey, bodies[0].Writes[0].RKey)
	assert.Equal(t, headRKey, bodies[0].Writes[1].RKey)

	assert.Equal(
		t,
		proposal.Batch.SnapshotRecord,
		fixture.repository.record(atproto.RecordKey{Collection: publication.SnapshotNSID, RKey: snapshotRKey}),
	)
	assert.Equal(
		t,
		proposal.Batch.HeadRecord,
		fixture.repository.record(atproto.RecordKey{Collection: publication.HeadNSID, RKey: headRKey}),
	)
	view, err := fixture.transport.ReadView(context.Background())
	require.NoError(t, err)
	require.Len(t, view.Snapshots, 1)
	assert.Equal(t, binding, view.Origin)
	assert.Equal(t, proposal.Batch.SnapshotKey, view.Snapshots[0].Key)
}

func TestMaterialATProtoRegistryAppendsTheExtraVault(t *testing.T) {
	original := newATProtoMaterialFixture(t)
	original.publish(t)
	extra := atprotoMaterialBinding(atprotoMaterialDID)
	extra.Vault = [32]byte{0x32, 0x92}
	extra.KeyLayout = publication.KeyLayoutExtra
	fixture := newATProtoMaterialFixtureWithBinding(t, extra, original.repository)
	_, result := fixture.publish(t)
	assert.Equal(t, MaterialRegistryUpdated, result.Registry.Status)
	revision, err := original.repository.reader().Read(context.Background(), atprotoMaterialDID)
	require.NoError(t, err)
	registry, present, err := atprotoMaterialRegistry(revision)
	require.NoError(t, err)
	require.True(t, present)
	require.Len(t, registry.Vaults, 2)
	assert.Equal(t, original.binding.Vault, registry.Default)
	extraHead, err := extra.KeyLayout.HeadRKey(extra.Vault)
	require.NoError(t, err)
	assert.Contains(t, registry.Vaults, publication.RegistryEntry{
		Vault: extra.Vault, Head: publication.HeadNSID + "/" + extraHead,
	})
	registry.Default = extra.Vault
	encoded, err := publication.EncodeRegistry(registry)
	require.NoError(t, err)
	original.repository.commitRecord(t, atprotoMaterialRegistryKey(), encoded)
	third := atprotoMaterialBinding(atprotoMaterialDID)
	third.Vault = [32]byte{0x33, 0x93}
	third.KeyLayout = publication.KeyLayoutExtra
	thirdFixture := newATProtoMaterialFixtureWithBinding(t, third, original.repository)
	_, thirdResult := thirdFixture.publish(t)
	assert.Equal(t, MaterialRegistryUpdated, thirdResult.Registry.Status)
	revision, err = original.repository.reader().Read(context.Background(), atprotoMaterialDID)
	require.NoError(t, err)
	registry, present, err = atprotoMaterialRegistry(revision)
	require.NoError(t, err)
	require.True(t, present)
	require.Len(t, registry.Vaults, 3)
	assert.Equal(t, extra.Vault, registry.Default)
	assert.Contains(t, registry.Vaults, publication.RegistryEntry{
		Vault: original.binding.Vault, Head: publication.HeadNSID + "/" + publication.HeadRKeySelf,
	})
	assert.Contains(t, registry.Vaults, publication.RegistryEntry{
		Vault: extra.Vault, Head: publication.HeadNSID + "/" + extraHead,
	})
	thirdHead, err := third.KeyLayout.HeadRKey(third.Vault)
	require.NoError(t, err)
	assert.Contains(t, registry.Vaults, publication.RegistryEntry{
		Vault: third.Vault, Head: publication.HeadNSID + "/" + thirdHead,
	})
}

func TestMaterialATProtoRefusesAnExtraViewOverAHeadlessOriginalSnapshot(t *testing.T) {
	ctx := context.Background()
	original := atprotoMaterialBinding(atprotoMaterialDID)
	extra := original
	extra.KeyLayout = publication.KeyLayoutExtra
	records := atprotoMaterialGenesisRecords(t, original)
	delete(records, atproto.RecordKey{Collection: publication.HeadNSID, RKey: materialHeadKey})
	repository := newATProtoMaterialRepository(t, atprotoMaterialDID)
	repository.setRecords(t, records)

	_, err := newATProtoMaterialTransport(t, extra, atprotoMaterialDID, repository).ReadView(ctx)
	requireATProtoMaterialRefusal(t, err, ErrATProtoMaterialView, "head")
}

func TestMaterialATProtoRegistryTreatsAnEmptyLocalAliasAsPresent(t *testing.T) {
	ctx := context.Background()
	fixture := newATProtoMaterialFixture(t)
	records := atprotoMaterialGenesisRecords(t, fixture.binding)
	records[atprotoMaterialRegistryKey()] = atprotoMaterialRegistryRecord(t, []publication.RegistryEntry{{
		Vault: fixture.binding.Vault,
		Head:  publication.HeadNSID + "/" + publication.HeadRKeySelf,
		Alias: "main",
	}})
	fixture.repository.setRecords(t, records)
	revision, err := fixture.repository.reader().Read(ctx, atprotoMaterialDID)
	require.NoError(t, err)
	outcome, err := fixture.transport.CreateRegistry(ctx, publicationstate.SuppliedContext{
		RepositoryRevision: revision.Rev(),
		RepositoryDigest:   []byte(revision.CommitCID()),
	}, MaterialRegistryRequest{Vault: fixture.binding.Vault})
	require.NoError(t, err)
	assert.Equal(t, MaterialRegistryPresent, outcome.Status)
	assert.Equal(t, 0, fixture.repository.applyCount())
}

func TestMaterialATProtoRegistryRefusesAnAliasChange(t *testing.T) {
	ctx := context.Background()
	fixture := newATProtoMaterialFixture(t)
	records := atprotoMaterialGenesisRecords(t, fixture.binding)
	records[atprotoMaterialRegistryKey()] = atprotoMaterialRegistryRecord(t, []publication.RegistryEntry{{
		Vault: fixture.binding.Vault,
		Head:  publication.HeadNSID + "/" + publication.HeadRKeySelf,
		Alias: "main",
	}})
	fixture.repository.setRecords(t, records)
	revision, err := fixture.repository.reader().Read(ctx, atprotoMaterialDID)
	require.NoError(t, err)
	outcome, err := fixture.transport.CreateRegistry(ctx, publicationstate.SuppliedContext{
		RepositoryRevision: revision.Rev(),
		RepositoryDigest:   []byte(revision.CommitCID()),
	}, MaterialRegistryRequest{Vault: fixture.binding.Vault, Alias: "other"})
	require.NoError(t, err)
	assert.Equal(t, MaterialRegistryConflict, outcome.Status)
	assert.Equal(t, 0, fixture.repository.applyCount())
}

func TestMaterialATProtoIgnoresAMalformedBareSnapshotForAnotherVault(t *testing.T) {
	ctx := context.Background()
	extra := atprotoMaterialBinding(atprotoMaterialDID)
	extra.Vault = [32]byte{0x7b, 0x8a}
	extra.KeyLayout = publication.KeyLayoutExtra
	other := atprotoMaterialBinding(atprotoMaterialDID)
	other.Vault = [32]byte{0x7c, 0x8b}
	records := atprotoMaterialGenesisRecords(t, atprotoMaterialBinding(atprotoMaterialDID))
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
		}
	}
	bare := atprotoMaterialGenesisRecords(t, other)[atproto.RecordKey{
		Collection: publication.SnapshotNSID, RKey: "0000000000000000",
	}]
	object, err := atdata.UnmarshalCBOR(bare)
	require.NoError(t, err)
	object["segments"] = "malformed"
	bare, err = atdata.MarshalCBOR(object)
	require.NoError(t, err)
	records[atproto.RecordKey{Collection: publication.SnapshotNSID, RKey: "0000000000000000"}] = bare
	repository := newATProtoMaterialRepository(t, atprotoMaterialDID)
	repository.setRecords(t, records)
	view, err := newATProtoMaterialTransport(t, extra, atprotoMaterialDID, repository).ReadView(ctx)
	require.NoError(t, err)
	require.Len(t, view.Snapshots, 1)
	assert.Equal(t, extra, view.Origin)
}

func TestMaterialATProtoOriginalViewRefusesRegistryWithoutAHead(t *testing.T) {
	ctx := context.Background()
	binding := atprotoMaterialBinding(atprotoMaterialDID)
	repository := newATProtoMaterialRepository(t, atprotoMaterialDID)
	repository.setRecords(t, map[atproto.RecordKey][]byte{
		atprotoMaterialRegistryKey(): atprotoMaterialRegistryRecord(t, []publication.RegistryEntry{{
			Vault: binding.Vault, Head: publication.HeadNSID + "/" + publication.HeadRKeySelf,
		}}),
	})
	_, err := newATProtoMaterialTransport(t, binding, atprotoMaterialDID, repository).ReadView(ctx)
	requireATProtoMaterialRefusal(t, err, ErrATProtoMaterialView, "head")
}
