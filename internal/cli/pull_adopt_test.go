package cli

import (
	"os"
	"path/filepath"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/lamb-systems/dottie/internal/config"
	"github.com/lamb-systems/dottie/internal/model"
)

func TestPullAdoptFilesTargetAcceptsAMissingSingleFileLeaf(t *testing.T) {
	paths, _ := cliEnvironment(t)
	parent := filepath.Join(paths.ConfigHome, "ghostty")
	require.NoError(t, os.Mkdir(parent, 0o700))
	published := model.Target{
		ID:            "ghostty",
		Source:        model.SourceFiles,
		SourceVersion: model.SourceVersion,
		Root:          &model.FileRoot{Base: model.RootXDGConfig, Path: "ghostty/config", Kind: model.SelectionFile},
	}
	sources := pullApplySources{Paths: paths, Configuration: config.Default()}
	adopted, err := pullAdoptFilesTarget(sources, published)
	require.NoError(t, err)
	assert.Equal(t, "ghostty", adopted.ID)
	assert.Equal(t, model.SourceFiles, adopted.Source)
	assert.Equal(t, config.Review, adopted.Mode)
	require.NotNil(t, adopted.Root)
	assert.Equal(t, model.RootXDGConfig, adopted.Root.Base)
	assert.Equal(t, "ghostty/config", adopted.Root.Path)
	assert.Equal(t, model.SelectionFile, adopted.Root.Kind)
}

func TestPullAdoptFilesTargetAcceptsAMissingContainingDirectory(t *testing.T) {
	paths, _ := cliEnvironment(t)
	file := model.Target{
		ID:            "ghostty",
		Source:        model.SourceFiles,
		SourceVersion: model.SourceVersion,
		Root:          &model.FileRoot{Base: model.RootXDGConfig, Path: "ghostty/config", Kind: model.SelectionFile},
	}
	directory := model.Target{
		ID:            "nvim",
		Source:        model.SourceFiles,
		SourceVersion: model.SourceVersion,
		Root:          &model.FileRoot{Base: model.RootXDGConfig, Path: "nvim", Kind: model.SelectionDirectory},
	}
	sources := pullApplySources{Paths: paths, Configuration: config.Default()}
	for _, published := range []model.Target{file, directory} {
		adopted, err := pullAdoptFilesTarget(sources, published)
		require.NoError(t, err, published.ID)
		assert.Equal(t, published.ID, adopted.ID)
		assert.Equal(t, published.Root.Kind, adopted.Root.Kind)
		assert.Equal(t, published.Root.Path, adopted.Root.Path)
	}
}

func TestPullAdoptionSkipReasonNamesTheMissingContainingPath(t *testing.T) {
	assert.Equal(
		t,
		"target files:xdg-config/ghostty/config is not configured; create its containing directory and re-run dottie pull",
		pullAdoptionSkipReason(
			"files:xdg-config/ghostty/config",
			model.SelectionFile,
			config.ErrSelectionRootMissing,
		),
	)
	assert.Equal(
		t,
		"target files:xdg-config/nvim is not configured; create the root and run dottie targets add, "+
			"or omit it with --drop-target <id> on your next push",
		pullAdoptionSkipReason(
			"files:xdg-config/nvim",
			model.SelectionDirectory,
			config.ErrSelectionRootMissing,
		),
	)
}
