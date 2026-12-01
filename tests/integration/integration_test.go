package integration

import (
	"bytes"
	"os"
	"path/filepath"
	"testing"

	"github.com/lamb-systems/dottie/internal/publication"

	"github.com/stretchr/testify/require"

	"github.com/lamb-systems/dottie/internal/config"
	"github.com/lamb-systems/dottie/internal/model"
	"github.com/lamb-systems/dottie/internal/platform"
	"github.com/lamb-systems/dottie/internal/preset"
	"github.com/lamb-systems/dottie/internal/source/files"
)

func testPaths(t *testing.T) platform.Paths {
	t.Helper()
	root := t.TempDir()
	paths := platform.Paths{
		Home:       filepath.Join(root, "home"),
		ConfigHome: filepath.Join(root, "config"),
		StateHome:  filepath.Join(root, "state"),
		CacheHome:  filepath.Join(root, "cache"),
		DataHome:   filepath.Join(root, "data"),
	}
	for _, dir := range []string{paths.Home, paths.ConfigHome, paths.StateHome, paths.CacheHome, paths.DataHome} {
		if err := os.MkdirAll(dir, 0o700); err != nil {
			require.NoError(t, err)
		}
	}
	return paths
}

func TestPresetCaptureSnapshotStateRoundTrip(t *testing.T) {
	paths := testPaths(t)

	neovim, err := preset.Lookup("neovim")
	require.NoError(t, err, "lookup preset: %v", err)
	require.Len(t, neovim.Roots, 1, "the neovim preset declares one root")
	declared := neovim.Roots[0]
	target := config.Target{
		ID:     neovim.ID,
		Source: model.SourceFiles,
		Root: &config.Root{
			Base: declared.Base, Path: declared.Path, Kind: declared.Kind,
			Exclude: append([]string(nil), declared.Exclude...),
		},
	}

	root, err := target.ResolvedPath(paths)
	if err != nil {
		require.NoError(t, err, "resolve target: %v", err)
	}
	if err := os.MkdirAll(filepath.Join(root, "lua", "plugin"), 0o700); err != nil {
		require.NoError(t, err)
	}
	if err := os.WriteFile(filepath.Join(root, "init.lua"), []byte("vim.o.number = true\n"), 0o600); err != nil {
		require.NoError(t, err)
	}
	if err := os.WriteFile(
		filepath.Join(root, "lua", "plugin", "example.lua"),
		[]byte("return {}\n"),
		0o600,
	); err != nil {
		require.NoError(t, err)
	}
	if err := os.MkdirAll(filepath.Join(root, ".git"), 0o700); err != nil {
		require.NoError(t, err)
	}
	if err := os.WriteFile(filepath.Join(root, ".git", "config"), []byte("excluded\n"), 0o600); err != nil {
		require.NoError(t, err)
	}

	captured, err := files.Capture(files.Root{
		TargetID: target.ID,
		Path:     root,
		Kind:     target.Root.Kind,
		Budget:   files.DefaultBudget(),
		Exclude:  target.Root.Exclude,
	})
	if err != nil {
		require.NoError(t, err, "capture: %v", err)
	}

	portableTarget, err := target.Model()
	if err != nil {
		require.NoError(t, err, "portable target: %v", err)
	}
	snapshot := model.Snapshot{Version: model.SnapshotVersion, Targets: []model.Target{portableTarget}}
	for _, observation := range captured.Observations {
		if observation.State != model.ObservationPresent || observation.Entry == nil {
			continue
		}
		snapshot.Entries = append(snapshot.Entries, *observation.Entry)
	}
	if err := snapshot.Validate(); err != nil {
		require.NoError(t, err, "captured snapshot is invalid: %v", err)
	}
	if len(snapshot.Entries) == 0 {
		require.NotEmpty(t, snapshot.Entries, "capture produced no present entries")
	}
	var sawNested bool
	for _, entry := range snapshot.Entries {
		if entry.File == nil {
			continue
		}
		if entry.File.Path == ".git/config" {
			require.NotEqual(t, ".git/config", entry.File.Path, "preset exclude did not apply during capture")
		}
		if entry.File.Path == "lua/plugin/example.lua" && entry.File.Kind == model.FileRegular {
			sawNested = true
		}
	}
	if !sawNested {
		require.True(t, sawNested, "capture did not include a nested, non-excluded file")
	}

	blob, err := publication.Pack(snapshot)
	if err != nil {
		require.NoError(t, err, "pack: %v", err)
	}
	restored, err := publication.Unpack(blob)
	if err != nil {
		require.NoError(t, err, "unpack: %v", err)
	}
	if len(restored.Entries) != len(snapshot.Entries) || len(restored.Targets) != 1 ||
		restored.Targets[0].ID != target.ID {
		require.Len(
			t,
			restored.Entries,
			len(snapshot.Entries),
			"unpack lost fidelity: %d/%d entries, %d targets",
			len(restored.Entries),
			len(snapshot.Entries),
			len(restored.Targets),
		)
		require.Len(
			t,
			restored.Targets,
			1,
			"unpack lost fidelity: %d/%d entries, %d targets",
			len(restored.Entries),
			len(snapshot.Entries),
			len(restored.Targets),
		)
		require.Equal(
			t,
			target.ID,
			restored.Targets[0].ID,
			"unpack lost fidelity: %d/%d entries, %d targets",
			len(restored.Entries),
			len(snapshot.Entries),
			len(restored.Targets),
		)
	}
	repacked, err := publication.Pack(restored)
	if err != nil {
		require.NoError(t, err, "repack restored snapshot: %v", err)
	}
	if !bytes.Equal(repacked.Payload, blob.Payload) {
		require.Equal(
			t,
			blob.Payload,
			repacked.Payload,
			"repacking the restored snapshot produced different bytes, so unpack changed the content",
		)
	}
	var initContent string
	for _, entry := range restored.Entries {
		if entry.File != nil && entry.File.Path == "init.lua" && entry.File.Kind == model.FileRegular {
			initContent = string(entry.File.Content)
		}
	}
	if initContent != "vim.o.number = true\n" {
		require.Equal(t, "vim.o.number = true\n", initContent, "restored init.lua content = %q", initContent)
	}
}
