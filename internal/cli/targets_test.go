package cli

import (
	"bytes"
	"context"
	"encoding/hex"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
	"unicode"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	urfave "github.com/urfave/cli/v3"

	"github.com/lamb-systems/dottie/internal/config"
	"github.com/lamb-systems/dottie/internal/model"
	"github.com/lamb-systems/dottie/internal/platform"
	"github.com/lamb-systems/dottie/internal/preset"
	"github.com/lamb-systems/dottie/internal/source/gnome/matrix"
)

func cliEnvironment(t *testing.T) (platform.Paths, func(string) string) {
	t.Helper()
	root := t.TempDir()
	paths := platform.Paths{
		Home:       filepath.Join(root, "home"),
		ConfigHome: filepath.Join(root, "config"),
		StateHome:  filepath.Join(root, "state"),
		CacheHome:  filepath.Join(root, "cache"),
		DataHome:   filepath.Join(root, "data"),
	}
	for _, directory := range []string{paths.Home, paths.ConfigHome, paths.StateHome, paths.CacheHome, paths.DataHome} {
		require.NoError(t, os.MkdirAll(directory, 0o700))
		require.NoError(t, os.Chmod(directory, 0o700))
	}
	environment := map[string]string{
		"HOME":            paths.Home,
		"XDG_CONFIG_HOME": paths.ConfigHome,
		"XDG_STATE_HOME":  paths.StateHome,
		"XDG_CACHE_HOME":  paths.CacheHome,
		"XDG_DATA_HOME":   paths.DataHome,
	}
	return paths, func(key string) string { return environment[key] }
}

func writeCLIConfig(paths platform.Paths, value config.Config) error {
	snapshot, err := config.OpenSnapshot(paths)
	if err != nil {
		return err
	}
	_, err = config.Update(paths, snapshot.Token, func(config.Config) (config.Config, error) { return value, nil })
	return err
}

func invokeTargets(env func(string) string, args ...string) (int, string, string) {
	var stdout, stderr bytes.Buffer
	code := runTargets(args, &stdout, &stderr, env)
	return code, stdout.String(), stderr.String()
}

func TestTargetsListEmptyAndPopulatedWithoutRootProbes(t *testing.T) {
	paths, env := cliEnvironment(t)
	code, out, stderr := invokeTargets(env, "list")
	require.Equal(t, 0, code, "empty list exit code")
	assert.Equal(t, "no targets selected\n", out, "empty list output")
	assert.Empty(t, stderr, "empty list error")
	_, err := os.Lstat(paths.AppConfigDir())
	assert.True(t, os.IsNotExist(err), "list created config state: %v", err)

	current := config.Default()
	current.Targets = []config.Target{
		{
			ID:     "offline",
			Source: model.SourceFiles,
			Root: &config.Root{
				Base:    model.RootHome,
				Path:    "does-not-exist",
				Kind:    model.SelectionDirectory,
				Exclude: []string{".git", ".git/**"},
			},
		},
		{
			ID:          "desktop",
			Source:      model.SourceGNOME,
			GNOMEPolicy: &config.GNOMEPolicy{Approval: config.GNOMEApprovalPending},
		},
		{
			ID:          "line\nbreak",
			Source:      model.SourceGNOME,
			Mode:        config.BackupOnly,
			GNOMEPolicy: &config.GNOMEPolicy{Approval: config.GNOMEApprovalPending},
		},
	}
	require.NoError(t, writeCLIConfig(paths, current))

	code, out, stderr = invokeTargets(env, "list")
	require.Equal(t, 0, code, "populated list exit code")
	assert.Empty(t, stderr, "populated list error")
	want := "offline\treview\tfiles:home/does-not-exist\texcludes=2\n" +
		"desktop\treview\tgnome\texcludes=0\n" +
		"line\\x0Abreak\tbackup-only\tgnome\texcludes=0\n"
	assert.Equal(t, want, out, "list output")
}

func TestTargetsAddNoOverrideAndIdenticalNoOp(t *testing.T) {
	paths, env := cliEnvironment(t)
	selected := filepath.Join(paths.Home, "dotfiles")
	require.NoError(t, os.Mkdir(selected, 0o700))

	code, out, stderr := invokeTargets(env, "add", "--exclude", ".git", "--exclude=.git/**", selected)
	require.Equal(t, 0, code, "add exit code")
	assert.Empty(t, stderr, "add error")
	assert.True(
		t,
		strings.HasPrefix(out, "added home-dotfiles (files:home/dotfiles, mode review)\n"),
		"add output = %q",
		out,
	)

	stored, err := config.Load(paths)
	require.NoError(t, err)
	require.Len(t, stored.Targets, 1, "stored targets")
	assert.Empty(t, stored.Targets[0].Mode, "add without --mode stored an override")
	assert.Len(t, stored.Targets[0].Root.Exclude, 2, "stored excludes")

	configPath := filepath.Join(paths.AppConfigDir(), config.FileName)
	before, err := os.ReadFile(configPath)
	require.NoError(t, err)
	assert.Equal(t, 1, strings.Count(string(before), "mode ="), "add without --mode serialized an override: %s", before)

	code, out, stderr = invokeTargets(env, "add", selected)
	require.Equal(t, 0, code, "identical add exit code")
	assert.Equal(t, "already selected home-dotfiles\n", out, "identical add output")
	assert.Empty(t, stderr, "identical add error")

	after, err := os.ReadFile(configPath)
	require.NoError(t, err)
	assert.Equal(t, before, after, "identical add rewrote config")
}

func TestTargetsAddConsentDivergenceRejected(t *testing.T) {
	paths, env := cliEnvironment(t)
	selected := filepath.Join(paths.Home, "config-dir")
	require.NoError(t, os.Mkdir(selected, 0o700))

	code, _, stderr := invokeTargets(
		env,
		"add",
		"--id",
		"chosen",
		"--mode",
		"auto-apply",
		"--exclude",
		"private",
		selected,
	)
	require.Equal(t, 0, code, "initial add exit code")
	assert.Empty(t, stderr, "initial add error")

	for _, flags := range [][]string{{"--id", "other"}, {"--mode", "review"}, {"--exclude", "different"}} {
		args := append([]string{"add"}, flags...)
		args = append(args, selected)
		code, _, stderr := invokeTargets(env, args...)
		assert.Equal(t, 1, code, "diverging add %v exit code", flags)
		assert.Contains(t, stderr, "targets mode", "diverging add %v error", flags)
	}
}

func TestTargetsRejectWholeHomeSelfCaptureAndOverlap(t *testing.T) {
	paths, env := cliEnvironment(t)
	require.NoError(t, os.MkdirAll(paths.AppConfigDir(), 0o700))
	for _, candidate := range []string{paths.Home, paths.AppConfigDir()} {
		code, _, stderr := invokeTargets(env, "add", candidate)
		assert.Equal(t, 1, code, "add %q exit code: %s", candidate, stderr)
	}

	parent := filepath.Join(paths.Home, "parent")
	require.NoError(t, os.MkdirAll(filepath.Join(parent, "child"), 0o700))

	code, _, stderr := invokeTargets(env, "add", parent)
	require.Equal(t, 0, code, "add parent exit code: %s", stderr)

	code, _, stderr = invokeTargets(env, "add", filepath.Join(parent, "child"))
	require.Equal(t, 1, code, "add overlapping child exit code: %s", stderr)
	assert.Contains(t, stderr, "overlaps", "add overlapping child error")
}

func TestTargetsModeInheritanceAndRemoveDoesNotDeleteFiles(t *testing.T) {
	paths, env := cliEnvironment(t)
	selected := filepath.Join(paths.Home, "single-file")
	require.NoError(t, os.WriteFile(selected, []byte("preserve"), 0o600))

	code, _, stderr := invokeTargets(env, "add", "--id=custom", selected)
	require.Equal(t, 0, code, "add exit code: %s", stderr)

	code, out, stderr := invokeTargets(env)
	require.Equal(t, 2, code, "targets without a subcommand exit code")
	assert.Empty(t, out, "targets without a subcommand output")
	assert.Equal(
		t,
		"dottie: usage: expected list, add, remove, mode, approve or categories\n",
		stderr,
		"targets without a subcommand error",
	)

	code, out, stderr = invokeTargets(env, "mode", "custom", "backup-only")
	require.Equal(t, 0, code, "mode set exit code")
	assert.Equal(t, "mode for custom set to backup-only\n", out, "mode set output")
	assert.Empty(t, stderr, "mode set error")

	current, err := config.Load(paths)
	require.NoError(t, err)
	current.Defaults.Mode = config.AutoApply
	require.NoError(t, writeCLIConfig(paths, current))

	current, err = config.Load(paths)
	require.NoError(t, err)
	assert.Equal(
		t,
		config.BackupOnly,
		current.Targets[0].ModeOrDefault(current.Defaults),
		"mode override inherited defaults",
	)

	code, out, stderr = invokeTargets(env, "remove", "custom")
	require.Equal(t, 0, code, "remove exit code")
	assert.Equal(t, "removed custom\n", out, "remove output")
	assert.Empty(t, stderr, "remove error")

	content, err := os.ReadFile(selected)
	require.NoError(t, err)
	assert.Equal(t, "preserve", string(content), "remove touched selected file")
}

func TestTargetsUsageErrors(t *testing.T) {
	_, env := cliEnvironment(t)
	tests := [][]string{
		{"list", "extra"},
		{"add"},
		{"add", "relative"},
		{"add", "--"},
		{"add", "--unknown", "x", "/tmp/path"},
		{"add", "--id", "/tmp/path"},
		{"add", "--id=", "/tmp/path"},
		{"add", "--mode=", "/tmp/path"},
		{"add", "--id", "x", "--id", "y", "/tmp/path"},
		{"add", "--mode", "review", "--mode", "backup-only", "/tmp/path"},
		{"add", "/tmp/path", "/tmp/extra"},
		{"add", "--source", "bogus", "/tmp/path"},
		{"add", "--source=", "/tmp/path"},
		{"add", "--preset=", "/tmp/path"},
		{"add", "--category=", "/tmp/path"},
		{"add", "--source", "gnome", "--id", "d", "/tmp/path"},
		{"add", "--source", "gnome", "--id", "d"},
		{"add", "--source", "gnome", "--preset", "gnome"},
		{"add", "--source", "files", "--preset", "gnome"},
		{"add", "--preset", "neovim", "/tmp/path"},
		{"add", "--category", "fonts", "/tmp/path"},
		{"add", "--source", "gnome", "--id", "d", "--preset", "gnome", "--exclude", "x"},
		{"add", "--source", "gnome", "--id", "d", "--preset", "gnome", "--category", "fonts"},
		{"approve", "--id", "d"},
		{"approve", "--id", "d", "--preset="},
		{"approve", "--id", "d", "--preset", "gnome", "--category", "fonts"},
		{"remove"},
		{"remove", "x", "extra"},
		{"mode", "x"},
		{"mode", "x", "review", "extra"},
	}
	for _, args := range tests {
		code, out, stderr := invokeTargets(env, args...)
		assert.Equal(t, 2, code, "args %v exit code", args)
		assert.Empty(t, out, "args %v output", args)
		assert.Contains(t, stderr, "usage:", "args %v error", args)
	}
}

func TestTargetsAddFlagsMayFollowSelectionPath(t *testing.T) {
	paths, env := cliEnvironment(t)
	selected := filepath.Join(paths.Home, "after-flags")
	require.NoError(t, os.Mkdir(selected, 0o700))

	code, out, stderr := invokeTargets(env, "add", selected, "--mode", "backup-only")
	require.Equal(t, 0, code, "add with flags after path exit code: %s", stderr)
	assert.Equal(
		t,
		"added home-after-flags (files:home/after-flags, mode backup-only)\n",
		out,
		"add with flags after path output",
	)
	assert.Empty(t, stderr, "add with flags after path error")

	stored, err := config.Load(paths)
	require.NoError(t, err)
	require.Len(t, stored.Targets, 1, "stored targets")
	assert.Equal(t, config.BackupOnly, stored.Targets[0].Mode, "mode after path was not applied")
}

func TestTargetsAddExcludeEqualsPreservesComma(t *testing.T) {
	paths, env := cliEnvironment(t)
	selected := filepath.Join(paths.Home, "comma-pattern")
	require.NoError(t, os.Mkdir(selected, 0o700))

	code, _, stderr := invokeTargets(env, "add", "--exclude=a,b", selected)
	require.Equal(t, 0, code, "add comma pattern exit code: %s", stderr)
	assert.Empty(t, stderr, "add comma pattern error")

	stored, err := config.Load(paths)
	require.NoError(t, err)
	require.Len(t, stored.Targets, 1, "stored targets")
	assert.Equal(t, []string{"a,b"}, stored.Targets[0].Root.Exclude, "comma pattern was split")
}

func TestTargetsRemoveHyphenatedIDAfterTerminator(t *testing.T) {
	paths, env := cliEnvironment(t)
	selected := filepath.Join(paths.Home, "hyphenated-id")
	require.NoError(t, os.Mkdir(selected, 0o700))

	code, _, stderr := invokeTargets(env, "add", "--id=-custom", selected)
	require.Equal(t, 0, code, "add hyphenated ID exit code: %s", stderr)
	assert.Empty(t, stderr, "add hyphenated ID error")

	code, out, stderr := invokeTargets(env, "remove", "--", "-custom")
	require.Equal(t, 0, code, "remove hyphenated ID exit code: %s", stderr)
	assert.Equal(t, "removed -custom\n", out, "remove hyphenated ID output")
	assert.Empty(t, stderr, "remove hyphenated ID error")

	stored, err := config.Load(paths)
	require.NoError(t, err)
	assert.Empty(t, stored.Targets, "hyphenated ID was not removed")
}

func TestTargetsHelpCommands(t *testing.T) {
	_, env := cliEnvironment(t)
	for _, args := range [][]string{{"list", "--help"}, {"add", "--help"}, {"remove", "--help"}, {"mode", "--help"}, {"help"}} {
		code, out, stderr := invokeTargets(env, args...)
		assert.Equal(t, 0, code, "args %v help exit code", args)
		assert.NotEmpty(t, out, "args %v help output", args)
		assert.Empty(t, stderr, "args %v help error", args)
	}
}

func TestTargetsUnknownTokenAndFlagErrorsEscapeControls(t *testing.T) {
	_, env := cliEnvironment(t)
	code, out, stderr := invokeTargets(env, "unknown\x1b")
	require.Equal(t, 2, code, "unknown targets command exit code")
	assert.Empty(t, out, "unknown targets command output")
	assert.Equal(
		t,
		"dottie: usage: expected list, add, remove, mode, approve or categories\n",
		stderr,
		"unknown targets command error",
	)

	for _, args := range [][]string{{"--bad\x1b"}, {"list", "--bad\x1b"}} {
		code, out, stderr = invokeTargets(env, args...)
		assert.Equal(t, 2, code, "args %q flag error exit code", args)
		assert.Empty(t, out, "args %q flag error output", args)
		assert.NotContains(t, stderr, "\x1b", "args %q flag error contains raw terminal control", args)
		assert.True(t, strings.HasPrefix(stderr, "dottie: usage: "), "args %q flag error prefix = %q", args, stderr)
		assert.Contains(t, stderr, "flag provided but not defined", "args %q urfave error wording", args)
		assert.Equal(t, 1, strings.Count(stderr, "\n"), "args %q flag error line count", args)
	}
}

func TestTargetsRejectShellCompletionFlag(t *testing.T) {
	var stdout, stderr bytes.Buffer
	code := Run([]string{"targets", "--generate-shell-completion"}, &stdout, &stderr)
	assert.Equal(t, 2, code, "shell completion exit code")
	assert.Empty(t, stdout.String(), "shell completion output")
	assert.True(
		t,
		strings.HasPrefix(stderr.String(), "dottie: usage: "),
		"shell completion error = %q",
		stderr.String(),
	)
	assert.Equal(t, 1, strings.Count(stderr.String(), "\n"), "shell completion error line count")
}

func TestTargetsCommandDisablesImplicitInputs(t *testing.T) {
	var stdout, stderr bytes.Buffer
	exitCode := 0
	root := newTargetsCommand(&stdout, &stderr, func(string) string { return "" }, &exitCode)
	assert.Same(t, &stdout, root.Writer, "root output writer")
	assert.Same(t, &stderr, root.ErrWriter, "root error writer")

	var check func(*urfave.Command)
	check = func(command *urfave.Command) {
		assert.False(t, command.Suggest, "%s suggestions", command.Name)
		assert.Empty(t, command.DefaultCommand, "%s default command", command.Name)
		assert.False(t, command.UseShortOptionHandling, "%s short option handling", command.Name)
		assert.False(t, command.EnableShellCompletion, "%s shell completion", command.Name)
		assert.False(t, command.ReadArgsFromStdin, "%s stdin args", command.Name)
		assert.NotNil(t, command.OnUsageError, "%s usage handler", command.Name)
		for _, flag := range command.Flags {
			switch typed := flag.(type) {
			case *urfave.StringFlag:
				assert.Empty(t, typed.Sources.Chain, "%s --%s sources", command.Name, typed.Name)
			case *urfave.StringSliceFlag:
				assert.Empty(t, typed.Sources.Chain, "%s --%s sources", command.Name, typed.Name)
			default:
				require.FailNowf(t, "unexpected flag type", "%T on %s", flag, command.Name)
			}
		}
		for _, child := range command.Commands {
			check(child)
		}
	}
	check(root)
	add := root.Command("add")
	require.NotNil(t, add, "add command")
	assert.True(t, add.DisableSliceFlagSeparator, "add slice separator")
}

func TestTargetsAddEmptyAndRepeatedFlagsAreUsageErrors(t *testing.T) {
	_, env := cliEnvironment(t)
	for _, args := range [][]string{
		{"add", "--id=", "/tmp/path"},
		{"add", "--mode=", "/tmp/path"},
		{"add", "--id", "x", "--id", "y", "/tmp/path"},
	} {
		code, out, stderr := invokeTargets(env, args...)
		assert.Equal(t, 2, code, "args %q exit code", args)
		assert.Empty(t, out, "args %q output", args)
		assert.True(t, strings.HasPrefix(stderr, "dottie: usage: "), "args %q error = %q", args, stderr)
		assert.Equal(t, 1, strings.Count(stderr, "\n"), "args %q error line count", args)
		if len(args) > 3 {
			assert.Contains(t, stderr, "can't duplicate this flag", "repeated flag urfave wording")
		}
	}
}

func TestTargetsMapFrameworkExitCodesToUsage(t *testing.T) {
	var stdout, stderr bytes.Buffer
	exitCode := 0
	root := newTargetsCommand(&stdout, &stderr, func(string) string { return "" }, &exitCode)
	root.ExitErrHandler(context.Background(), root, urfave.Exit("framework failure", 3))
	assert.Equal(t, 2, exitCode, "mapped framework exit code")
	assert.Equal(t, "dottie: framework failure\n", stderr.String(), "mapped framework error output")

	stderr.Reset()
	root.ExitErrHandler(context.Background(), root, urfave.Exit("line\nbreak \\x1B", 1))
	assert.Equal(t, "dottie: line\\x0Abreak \\x1B\n", stderr.String(), "single-line error output")
	assert.Equal(t, 1, strings.Count(stderr.String(), "\n"), "error output line count")
}

func TestTargetsAddInvalidModeUsesActionableMessage(t *testing.T) {
	_, env := cliEnvironment(t)
	code, out, stderr := invokeTargets(env, "add", "--mode", "bogus", filepath.Join(t.TempDir(), "unused"))
	require.Equal(t, 1, code, "invalid add mode exit code")
	assert.Empty(t, out, "invalid add mode output")
	assert.Equal(t, "dottie: invalid mode \"bogus\"\n", stderr, "invalid add mode error")
}

func TestTargetsAddInvalidModePrecedesConfigRead(t *testing.T) {
	paths, env := cliEnvironment(t)
	require.NoError(t, os.MkdirAll(paths.AppConfigDir(), 0o700))
	broken := filepath.Join(paths.AppConfigDir(), config.FileName)
	require.NoError(t, os.WriteFile(broken, []byte("config_version = 1\nhook = \"x\"\n"), 0o600))

	code, out, stderr := invokeTargets(env, "add", "--mode", "bogus", filepath.Join(t.TempDir(), "unused"))
	require.Equal(t, 1, code, "invalid add mode exit code")
	assert.Empty(t, out, "invalid add mode output")
	assert.Equal(t, "dottie: invalid mode \"bogus\"\n", stderr, "invalid add mode error with broken config")
}

func TestTargetsConfigurationErrorsUseExitOne(t *testing.T) {
	paths, env := cliEnvironment(t)

	code, _, stderr := invokeTargets(env, "remove", "missing")
	require.Equal(t, 1, code, "unknown remove exit code")
	assert.Contains(t, stderr, "unknown target", "unknown remove error")

	code, _, stderr = invokeTargets(env, "mode", "missing", "review")
	require.Equal(t, 1, code, "unknown mode exit code")
	assert.Contains(t, stderr, "unknown target", "unknown mode error")

	code, _, stderr = invokeTargets(env, "mode", "missing", "invalid")
	require.Equal(t, 1, code, "invalid mode exit code")
	assert.Contains(t, stderr, "invalid", "invalid mode error")

	badConfig := filepath.Join(t.TempDir(), "config-file")
	require.NoError(t, os.WriteFile(badConfig, []byte("x"), 0o600))
	paths.ConfigHome = badConfig
	badEnv := func(key string) string {
		switch key {
		case "HOME":
			return paths.Home
		case "XDG_CONFIG_HOME":
			return paths.ConfigHome
		case "XDG_STATE_HOME":
			return paths.StateHome
		case "XDG_CACHE_HOME":
			return paths.CacheHome
		case "XDG_DATA_HOME":
			return paths.DataHome
		default:
			return ""
		}
	}
	code, _, stderr = invokeTargets(badEnv, "list")
	require.Equal(t, 1, code, "unwritable config path exit code")
	assert.NotEmpty(t, stderr, "unwritable config path error")
}

func TestTargetsNoPathLeakAndControlEscaping(t *testing.T) {
	paths, env := cliEnvironment(t)
	name := "name\twith\rcontrols"
	selected := filepath.Join(paths.Home, name)
	require.NoError(t, os.Mkdir(selected, 0o700))

	code, out, stderr := invokeTargets(env, "add", "--id", "id\nline", selected)
	require.Equal(t, 0, code, "escaped add exit code")
	assert.Empty(t, stderr, "escaped add error")
	assert.Contains(t, out, "id\\x0Aline", "escaped add output")
	assert.True(t, strings.HasSuffix(out, "\n"), "escaped add output missing trailing newline: %q", out)
	for index, r := range out {
		assert.False(
			t,
			unicode.IsControl(r) && (r != '\n' || index != len(out)-1),
			"escaped add output contains raw control character %U: %q",
			r,
			out,
		)
	}

	code, out, stderr = invokeTargets(env, "list")
	require.Equal(t, 0, code, "escaped list exit code")
	assert.Empty(t, stderr, "escaped list error")
	assert.NotContains(t, out, "name\twith", "escaped list leaked a raw control character")
	assert.Contains(t, out, "name\\x09with\\x0Dcontrols", "escaped list output")
	assert.Contains(t, out, "id\\x0Aline", "escaped list output")

	stored, err := config.Load(paths)
	require.NoError(t, err)
	resolved, err := stored.Targets[0].ResolvedPath(paths)
	require.NoError(t, err)
	assert.Equal(t, selected, resolved, "stored selector resolution")
}

func TestTargetsCategoriesListTheCatalog(t *testing.T) {
	_, env := cliEnvironment(t)
	code, out, stderr := invokeTargets(env, "categories")
	require.Equal(t, 0, code, stderr)
	catalog, err := matrix.Categories()
	require.NoError(t, err)
	require.NotEmpty(t, catalog)
	for _, category := range catalog {
		assert.Contains(t, out, escapeField(category.ID)+"\tkeys=", "category %q", category.ID)
	}
}

func TestTargetsApproveReapprovesAGNOMETarget(t *testing.T) {
	paths, env := cliEnvironment(t)
	code, out, stderr := invokeTargets(env, "add", "--id", "desktop", "--preset", "gnome")
	require.Equal(t, 0, code, stderr)
	assert.Contains(
		t,
		out,
		"added desktop (gnome, categories=appearance,clock,fonts, matrix=1, digest=",
	)

	stored, err := config.Load(paths)
	require.NoError(t, err)
	require.Len(t, stored.Targets, 1)
	target := stored.Targets[0]
	assert.Equal(t, "desktop", target.ID)
	assert.Equal(t, model.SourceGNOME, target.Source)
	require.NotNil(t, target.GNOMEPolicy)
	policy := *target.GNOMEPolicy
	assert.Equal(t, config.GNOMEApprovalApproved, policy.Approval)
	assert.Equal(t, []string{"appearance", "clock", "fonts"}, policy.Categories)
	assert.Equal(t, matrix.Version, policy.MatrixVersion)
	keys, err := matrix.SelectCategories([]string{"appearance", "clock", "fonts"})
	require.NoError(t, err)
	digest, err := matrix.KeySetDigest(keys)
	require.NoError(t, err)
	assert.Equal(t, hex.EncodeToString(digest[:]), policy.KeyDigest)

	configPath := filepath.Join(paths.AppConfigDir(), config.FileName)
	before, err := os.ReadFile(configPath)
	require.NoError(t, err)
	beforeSnapshot, err := config.OpenSnapshot(paths)
	require.NoError(t, err)

	code, out, stderr = invokeTargets(env, "approve", "--id", "desktop", "--preset", "gnome")
	require.Equal(t, 0, code, stderr)
	assert.True(
		t,
		strings.HasPrefix(out, "already approved desktop (categories=appearance,clock,fonts, matrix=1, digest="),
		out,
	)
	after, err := os.ReadFile(configPath)
	require.NoError(t, err)
	assert.Equal(t, before, after, "a matching approval rewrote the config")

	code, out, stderr = invokeTargets(
		env,
		"approve",
		"--id", "desktop",
		"--category", "clock",
		"--category", "appearance",
	)
	require.Equal(t, 0, code, stderr)
	assert.True(
		t,
		strings.HasPrefix(out, "approved desktop (categories=appearance,clock, matrix=1, digest="),
		out,
	)
	changedSnapshot, err := config.OpenSnapshot(paths)
	require.NoError(t, err)
	assert.Equal(
		t,
		beforeSnapshot.Approval.Revision+1,
		changedSnapshot.Approval.Revision,
		"a changed policy did not bump the approval revision",
	)

	code, out, stderr = invokeTargets(
		env,
		"approve",
		"--id", "desktop",
		"--category", "appearance",
		"--category", "clock",
	)
	require.Equal(t, 0, code, stderr)
	assert.True(t, strings.HasPrefix(out, "already approved desktop ("), out)
	repeatedSnapshot, err := config.OpenSnapshot(paths)
	require.NoError(t, err)
	assert.Equal(
		t,
		changedSnapshot.Approval.Revision,
		repeatedSnapshot.Approval.Revision,
		"a redundant approval bumped the approval revision",
	)
}

func TestTargetsApproveClearsAPendingPolicy(t *testing.T) {
	paths, env := cliEnvironment(t)
	current := config.Default()
	current.Targets = []config.Target{{
		ID:          "desktop",
		Source:      model.SourceGNOME,
		GNOMEPolicy: &config.GNOMEPolicy{Approval: config.GNOMEApprovalPending},
	}}
	require.NoError(t, writeCLIConfig(paths, current))
	beforeSnapshot, err := config.OpenSnapshot(paths)
	require.NoError(t, err)

	code, out, stderr := invokeTargets(env, "approve", "--id", "desktop", "--preset", "gnome")
	require.Equal(t, 0, code, stderr)
	assert.True(
		t,
		strings.HasPrefix(out, "approved desktop (categories=appearance,clock,fonts, matrix=1, digest="),
		out,
	)

	stored, err := config.Load(paths)
	require.NoError(t, err)
	require.Len(t, stored.Targets, 1)
	require.NotNil(t, stored.Targets[0].GNOMEPolicy)
	assert.Equal(t, config.GNOMEApprovalApproved, stored.Targets[0].GNOMEPolicy.Approval)
	assert.Equal(t, []string{"appearance", "clock", "fonts"}, stored.Targets[0].GNOMEPolicy.Categories)
	changedSnapshot, err := config.OpenSnapshot(paths)
	require.NoError(t, err)
	assert.Equal(
		t,
		beforeSnapshot.Approval.Revision+1,
		changedSnapshot.Approval.Revision,
		"clearing a pending policy did not bump the approval revision",
	)
}

func TestTargetsApproveRefusesAnUnknownTarget(t *testing.T) {
	paths, env := cliEnvironment(t)
	code, out, stderr := invokeTargets(env, "approve", "--id", "ghost", "--category", "appearance")
	assert.Equal(t, 1, code)
	assert.Empty(t, out)
	assert.Contains(t, stderr, "unknown target ghost; use 'targets add --source gnome'")
	stored, err := config.Load(paths)
	require.NoError(t, err)
	assert.Empty(t, stored.Targets, "approve created a target")
}

func TestTargetsApproveRefusesPresetsItCannotApprove(t *testing.T) {
	_, env := cliEnvironment(t)
	code, out, stderr := invokeTargets(env, "approve", "--id", "desktop", "--preset", "neovim")
	assert.Equal(t, 1, code)
	assert.Empty(t, out)
	assert.Contains(t, stderr, "preset neovim is not a GNOME preset")

	code, _, stderr = invokeTargets(env, "approve", "--id", "desktop", "--preset", "nope")
	assert.Equal(t, 1, code)
	assert.Contains(t, stderr, "unknown preset")
}

func TestTargetsApproveRefusesAFileTargetAndUnknownCategories(t *testing.T) {
	paths, env := cliEnvironment(t)
	selected := filepath.Join(paths.Home, "dotfiles")
	require.NoError(t, os.Mkdir(selected, 0o700))
	code, _, stderr := invokeTargets(env, "add", "--id", "desktop", selected)
	require.Equal(t, 0, code, stderr)

	code, _, stderr = invokeTargets(env, "approve", "--id", "desktop", "--category", "appearance")
	assert.Equal(t, 1, code)
	assert.Contains(t, stderr, "not a GNOME settings target")

	code, _, stderr = invokeTargets(env, "approve", "--id", "desktop", "--category", "no-such-category")
	assert.Equal(t, 1, code)
	assert.Contains(t, stderr, "unknown GNOME category")

	code, _, stderr = invokeTargets(env, "approve", "--id", "desktop")
	assert.Equal(t, 2, code)
	assert.Contains(t, stderr, "--category")

	code, _, stderr = invokeTargets(env, "approve", "--category", "appearance")
	assert.Equal(t, 2, code)
	assert.Contains(t, stderr, "--id")
}

func TestTargetsAddSettingsTargetFromThePresetCatalog(t *testing.T) {
	paths, env := cliEnvironment(t)
	code, out, stderr := invokeTargets(env, "add", "--id", "desktop", "--preset", "gnome")
	require.Equal(t, 0, code, stderr)
	assert.True(
		t,
		strings.HasPrefix(out, "added desktop (gnome, categories=appearance,clock,fonts, matrix=1, digest="),
		out,
	)
	assert.Contains(t, out, ", mode review)\n", out)

	stored, err := config.Load(paths)
	require.NoError(t, err)
	require.Len(t, stored.Targets, 1)
	target := stored.Targets[0]
	assert.Equal(t, "desktop", target.ID)
	assert.Equal(t, model.SourceGNOME, target.Source)
	assert.Empty(t, target.Mode, "mode was defaulted into the configuration")
	want, err := config.ApprovedGNOMEPolicy([]string{"appearance", "fonts", "clock"})
	require.NoError(t, err)
	require.NotNil(t, target.GNOMEPolicy)
	assert.Equal(t, want, *target.GNOMEPolicy, "preset policy")

	configPath := filepath.Join(paths.AppConfigDir(), config.FileName)
	before, err := os.ReadFile(configPath)
	require.NoError(t, err)
	code, out, stderr = invokeTargets(env, "add", "--id", "desktop", "--preset", "gnome")
	require.Equal(t, 0, code, stderr)
	assert.True(t, strings.HasPrefix(out, "already approved desktop ("), out)
	after, err := os.ReadFile(configPath)
	require.NoError(t, err)
	assert.Equal(t, before, after, "a matching add rewrote the configuration")

	code, out, stderr = invokeTargets(
		env,
		"add", "--source", "gnome", "--id", "desktop",
		"--category", "fonts", "--category", "appearance", "--category", "clock",
	)
	require.Equal(t, 0, code, stderr)
	assert.True(t, strings.HasPrefix(out, "already approved desktop ("), out)

	code, _, stderr = invokeTargets(env, "add", "--source", "gnome", "--id", "desktop", "--category", "fonts")
	assert.Equal(t, 1, code)
	assert.Contains(t, stderr, "use 'targets approve'")
}

func TestTargetsAddFilesTargetFromAPreset(t *testing.T) {
	paths, env := cliEnvironment(t)
	code, out, stderr := invokeTargets(env, "add", "--preset", "neovim")
	require.Equal(t, 0, code, stderr)
	assert.Equal(t, "added neovim (files:xdg-config/nvim, mode review)\n", out)

	stored, err := config.Load(paths)
	require.NoError(t, err)
	require.Len(t, stored.Targets, 1)
	target := stored.Targets[0]
	assert.Equal(t, "neovim", target.ID)
	require.NotNil(t, target.Root)
	assert.Equal(t, model.RootXDGConfig, target.Root.Base)
	assert.Equal(t, "nvim", target.Root.Path)
	assert.Equal(t, model.SelectionDirectory, target.Root.Kind)
	assert.Equal(t, []string{".git", ".git/**"}, target.Root.Exclude)

	code, _, stderr = invokeTargets(env, "add", "--preset", "neovim", "--exclude", "vendor")
	assert.Equal(t, 1, code)
	assert.Contains(t, stderr, "already belongs to neovim")
}

func TestTargetsAddFilesTargetFromAPresetOverridesTheIDAndMergesExcludes(t *testing.T) {
	paths, env := cliEnvironment(t)
	code, out, stderr := invokeTargets(env, "add", "--preset", "neovim", "--id", "mine", "--exclude", "vendor")
	require.Equal(t, 0, code, stderr)
	assert.Equal(t, "added mine (files:xdg-config/nvim, mode review)\n", out)

	stored, err := config.Load(paths)
	require.NoError(t, err)
	require.Len(t, stored.Targets, 1)
	assert.Equal(t, "mine", stored.Targets[0].ID)
	assert.Equal(t, []string{".git", ".git/**", "vendor"}, stored.Targets[0].Root.Exclude)
}

func TestTargetsAddFilesTargetFromAPresetRefusesAnEscapingRoot(t *testing.T) {
	paths, env := cliEnvironment(t)
	outside := t.TempDir()
	require.NoError(t, os.Symlink(outside, filepath.Join(paths.ConfigHome, "nvim")))

	code, out, stderr := invokeTargets(env, "add", "--preset", "neovim")
	assert.Equal(t, 1, code)
	assert.Empty(t, out)
	assert.Contains(t, stderr, "inside HOME or XDG_CONFIG_HOME")
	stored, err := config.Load(paths)
	require.NoError(t, err)
	assert.Empty(t, stored.Targets, "a refused escaping root wrote a target")
}

func TestTargetsAddSettingsTargetRefusesAnIDUsedByFiles(t *testing.T) {
	paths, env := cliEnvironment(t)
	selected := filepath.Join(paths.Home, "dotfiles")
	require.NoError(t, os.Mkdir(selected, 0o700))
	code, _, stderr := invokeTargets(env, "add", "--id", "desktop", selected)
	require.Equal(t, 0, code, stderr)

	code, _, stderr = invokeTargets(env, "add", "--id", "desktop", "--preset", "gnome")
	assert.Equal(t, 1, code)
	assert.Contains(t, stderr, "already a files target")
}

func TestFilesPresetRootRefusesMoreThanOneRoot(t *testing.T) {
	twoRoots := preset.Preset{ID: "pair", Roots: []preset.Root{
		{Base: model.RootHome, Path: "a", Kind: model.SelectionDirectory},
		{Base: model.RootHome, Path: "b", Kind: model.SelectionDirectory},
	}}
	_, err := filesPresetRoot(&twoRoots)
	require.Error(t, err)
	assert.Contains(t, err.Error(), "multi-root files presets are not supported")

	single := preset.Preset{ID: "one", Roots: []preset.Root{
		{Base: model.RootHome, Path: "a", Kind: model.SelectionDirectory},
	}}
	root, err := filesPresetRoot(&single)
	require.NoError(t, err)
	assert.Equal(t, "a", root.Path)
}

func TestTargetsAddRefusesUnknownPresetsAndCategories(t *testing.T) {
	_, env := cliEnvironment(t)
	code, _, stderr := invokeTargets(env, "add", "--preset", "nope")
	assert.Equal(t, 1, code)
	assert.Contains(t, stderr, `unknown preset "nope" (known ids: gnome, kitty, neovim, sway)`)

	code, _, stderr = invokeTargets(env, "add", "--source", "gnome", "--id", "d", "--category", "bogus")
	assert.Equal(t, 1, code)
	assert.Contains(t, stderr, `known categories: appearance, clock, fonts`)
}

func TestTargetsRejectsAFlagValueThatSwallowsAnotherFlag(t *testing.T) {
	paths, env := cliEnvironment(t)
	for _, args := range [][]string{
		{"add", "--id", "--source", "--preset", "neovim"},
		{"add", "--preset", "--category", "gnome"},
		{"add", "--id", "--mode", "/tmp/path"},
		{"approve", "--id", "--category", "appearance"},
		{"approve", "--id", "desktop", "--category", "--preset"},
	} {
		code, out, stderr := invokeTargets(env, args...)
		assert.Equal(t, 2, code, "args %v exit code", args)
		assert.Empty(t, out, "args %v output", args)
		assert.Contains(t, stderr, "must not take another flag as its value", "args %v error", args)
	}
	_, err := os.Stat(filepath.Join(paths.AppConfigDir(), config.FileName))
	assert.True(t, os.IsNotExist(err), "a rejected flag value wrote config state: %v", err)
}

func TestTargetsAddSettingsTargetRefusesADivergentMode(t *testing.T) {
	paths, env := cliEnvironment(t)
	code, _, stderr := invokeTargets(
		env, "add", "--id", "desktop", "--preset", "gnome", "--mode", "auto-apply",
	)
	require.Equal(t, 0, code, stderr)

	code, out, stderr := invokeTargets(
		env, "add", "--id", "desktop", "--preset", "gnome", "--mode", "backup-only",
	)
	assert.Equal(t, 1, code)
	assert.Empty(t, out)
	assert.Contains(t, stderr, "is already configured with mode auto-apply; use 'targets mode' to change it")

	code, _, stderr = invokeTargets(env, "add", "--id", "desktop", "--preset", "gnome")
	assert.Equal(t, 0, code, stderr)

	stored, err := config.Load(paths)
	require.NoError(t, err)
	require.Len(t, stored.Targets, 1)
	assert.Equal(t, config.AutoApply, stored.Targets[0].Mode, "the mode drifted")
}

func TestTargetsIdempotentAddLeavesTheConfigFileUntouched(t *testing.T) {
	paths, env := cliEnvironment(t)
	code, _, stderr := invokeTargets(env, "add", "--id", "desktop", "--preset", "gnome")
	require.Equal(t, 0, code, stderr)

	configPath := filepath.Join(paths.AppConfigDir(), config.FileName)
	handEdited := append([]byte("# kept by a no-op\n"), mustReadFile(t, configPath)...)
	require.NoError(t, os.WriteFile(configPath, handEdited, 0o600))
	stamp := time.Unix(1700000000, 0)
	require.NoError(t, os.Chtimes(configPath, stamp, stamp))

	code, out, stderr := invokeTargets(env, "add", "--id", "desktop", "--preset", "gnome")
	require.Equal(t, 0, code, stderr)
	assert.True(t, strings.HasPrefix(out, "already approved desktop ("), out)
	assert.Equal(t, handEdited, mustReadFile(t, configPath), "a no-op add rewrote the configuration")
	info, err := os.Stat(configPath)
	require.NoError(t, err)
	assert.Equal(t, stamp.Unix(), info.ModTime().Unix(), "a no-op add replaced the configuration file")
}

func TestTargetsCategoriesListTheCatalogWithKeyCounts(t *testing.T) {
	_, env := cliEnvironment(t)
	code, out, stderr := invokeTargets(env, "categories")
	require.Equal(t, 0, code, stderr)
	catalog, err := matrix.Categories()
	require.NoError(t, err)
	var want strings.Builder
	for _, category := range catalog {
		fmt.Fprintf(&want, "%s\tkeys=%d\n", escapeField(category.ID), len(category.Keys))
	}
	assert.Equal(t, want.String(), out)
}

func TestTargetsAddFilesTargetFromAPresetDedupesExcludes(t *testing.T) {
	paths, env := cliEnvironment(t)
	code, out, stderr := invokeTargets(
		env, "add", "--preset", "neovim", "--exclude", ".git", "--exclude", ".git",
	)
	require.Equal(t, 0, code, stderr)
	assert.Contains(t, out, "added neovim (files:xdg-config/nvim, mode review)", out)

	stored, err := config.Load(paths)
	require.NoError(t, err)
	require.Len(t, stored.Targets, 1)
	require.NotNil(t, stored.Targets[0].Root)
	assert.Equal(t, []string{".git", ".git/**"}, stored.Targets[0].Root.Exclude, "the exclude union was not deduped")

	code, out, stderr = invokeTargets(env, "add", "--preset", "neovim")
	require.Equal(t, 0, code, stderr)
	assert.Equal(t, "already selected neovim\n", out)
}

func TestTargetsAddRefusesASecondTargetWithTheSameID(t *testing.T) {
	paths, env := cliEnvironment(t)
	first := filepath.Join(paths.Home, "first")
	second := filepath.Join(paths.Home, "second")
	require.NoError(t, os.Mkdir(first, 0o700))
	require.NoError(t, os.Mkdir(second, 0o700))

	code, _, stderr := invokeTargets(env, "add", "--id", "shared", first)
	require.Equal(t, 0, code, stderr)
	code, out, stderr := invokeTargets(env, "add", "--id", "shared", second)
	assert.Equal(t, 1, code)
	assert.Empty(t, out)
	assert.Contains(t, stderr, "is already used by")
}

func TestTargetsAddFilesTargetFromAPresetRefusesAnInBaseSymlink(t *testing.T) {
	paths, env := cliEnvironment(t)
	elsewhere := filepath.Join(paths.Home, "dotfiles", "nvim")
	require.NoError(t, os.MkdirAll(elsewhere, 0o700))
	link := filepath.Join(paths.ConfigHome, "nvim")
	require.NoError(t, os.MkdirAll(paths.ConfigHome, 0o700))
	require.NoError(t, os.Symlink(elsewhere, link))

	code, out, stderr := invokeTargets(env, "add", "--preset", "neovim")
	assert.Equal(t, 1, code)
	assert.Empty(t, out)
	assert.Contains(t, stderr, "cannot be added as files:xdg-config/nvim")
	stored, err := config.Load(paths)
	require.NoError(t, err)
	assert.Empty(t, stored.Targets, "a refused preset root wrote a target")
}

func TestFilesPresetRootRefusesEmptyAndMultiRootPresets(t *testing.T) {
	_, err := filesPresetRoot(&preset.Preset{ID: "empty"})
	require.Error(t, err)
	assert.Contains(t, err.Error(), "preset empty declares no roots")
	assert.NotContains(t, err.Error(), "multi-root")

	_, err = filesPresetRoot(&preset.Preset{ID: "two", Roots: []preset.Root{{Path: "a"}, {Path: "b"}}})
	require.Error(t, err)
	assert.Contains(t, err.Error(), "declares 2 roots; multi-root files presets are not supported")

	_, err = filesPresetRoot(nil)
	require.Error(t, err)
	assert.Contains(t, err.Error(), "files preset is required")
}

func TestTargetsAddSettingsTargetFromCategories(t *testing.T) {
	paths, env := cliEnvironment(t)
	code, out, stderr := invokeTargets(env, "add", "--source", "gnome", "--id", "desktop", "--category", "clock")
	require.Equal(t, 0, code, stderr)
	assert.Contains(t, out, ", mode review)", out)

	stored, err := config.Load(paths)
	require.NoError(t, err)
	require.Len(t, stored.Targets, 1)
	require.NotNil(t, stored.Targets[0].GNOMEPolicy)
	want, err := config.ApprovedGNOMEPolicy([]string{"clock"})
	require.NoError(t, err)
	assert.Equal(t, want, *stored.Targets[0].GNOMEPolicy)
}

func TestTargetsAddSettingsTargetStoresAnExplicitModeAndListInheritsTheDefault(t *testing.T) {
	paths, env := cliEnvironment(t)
	code, _, stderr := invokeTargets(env, "add", "--id", "desktop", "--preset", "gnome", "--mode", "backup-only")
	require.Equal(t, 0, code, stderr)

	stored, err := config.Load(paths)
	require.NoError(t, err)
	require.Len(t, stored.Targets, 1)
	assert.Equal(t, config.BackupOnly, stored.Targets[0].Mode)

	inherited := config.Default()
	inherited.Defaults.Mode = config.BackupOnly
	inherited.Targets = []config.Target{{
		ID: "inherits", Source: model.SourceFiles,
		Root: &config.Root{Base: model.RootHome, Path: "inherits", Kind: model.SelectionDirectory},
	}}
	require.NoError(t, writeCLIConfig(paths, inherited))
	code, out, stderr := invokeTargets(env, "list")
	require.Equal(t, 0, code, stderr)
	assert.Contains(t, out, "inherits\tbackup-only\tfiles:home/inherits\texcludes=0\n", out)
}

func TestTargetsApproveRefreshesAStalePolicy(t *testing.T) {
	paths, env := cliEnvironment(t)
	policy, err := config.ApprovedGNOMEPolicy([]string{"appearance", "clock", "fonts"})
	require.NoError(t, err)
	policy.KeyDigest = strings.Repeat("0", len(policy.KeyDigest))
	current := config.Default()
	current.Targets = []config.Target{{ID: "desktop", Source: model.SourceGNOME, GNOMEPolicy: &policy}}
	require.NoError(t, writeCLIConfig(paths, current))
	beforeSnapshot, err := config.OpenSnapshot(paths)
	require.NoError(t, err)

	code, out, stderr := invokeTargets(env, "approve", "--id", "desktop", "--preset", "gnome")
	require.Equal(t, 0, code, stderr)
	assert.True(t, strings.HasPrefix(out, "approved desktop (categories=appearance,clock,fonts"), out)

	stored, err := config.Load(paths)
	require.NoError(t, err)
	require.Len(t, stored.Targets, 1)
	require.NotNil(t, stored.Targets[0].GNOMEPolicy)
	assert.NotEqual(t, strings.Repeat("0", len(policy.KeyDigest)), stored.Targets[0].GNOMEPolicy.KeyDigest)
	afterSnapshot, err := config.OpenSnapshot(paths)
	require.NoError(t, err)
	assert.Equal(
		t,
		beforeSnapshot.Approval.Revision+1,
		afterSnapshot.Approval.Revision,
		"refreshing a stale policy did not bump the approval revision",
	)
}

func TestRetryConfigStale(t *testing.T) {
	calls := 0
	err := retryConfigStale(3, func() error {
		calls++
		if calls < 3 {
			return config.ErrConfigStale
		}
		return nil
	})
	require.NoError(t, err)
	assert.Equal(t, 3, calls, "the retry loop did not retry a stale configuration")

	calls = 0
	err = retryConfigStale(3, func() error {
		calls++
		return errors.New("boom")
	})
	require.Error(t, err)
	assert.Equal(t, 1, calls, "a non-stale error was retried")

	calls = 0
	err = retryConfigStale(3, func() error {
		calls++
		return config.ErrConfigStale
	})
	require.ErrorIs(t, err, config.ErrConfigStale)
	assert.Equal(t, 3, calls, "the retry loop did not stop after its attempts")
}

func mustReadFile(t *testing.T, path string) []byte {
	t.Helper()
	content, err := os.ReadFile(path)
	require.NoError(t, err)
	return content
}
