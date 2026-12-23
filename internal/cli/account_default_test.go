package cli

import (
	"bytes"
	"context"
	"encoding/base64"
	"encoding/hex"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	urfave "github.com/urfave/cli/v3"

	"github.com/lamb-systems/dottie/internal/config"
	"github.com/lamb-systems/dottie/internal/model"
	"github.com/lamb-systems/dottie/internal/platform"
	"github.com/lamb-systems/dottie/internal/publication"
	"github.com/lamb-systems/dottie/internal/publicationstate"
	"github.com/lamb-systems/dottie/internal/remote/atproto"
	"github.com/lamb-systems/dottie/internal/service"
)

func defaultAccountTestPaths(t *testing.T) platform.Paths {
	t.Helper()
	root := t.TempDir()
	home := filepath.Join(root, "home")
	configHome := filepath.Join(root, "config")
	stateHome := filepath.Join(root, "state")
	for _, directory := range []string{home, configHome, stateHome} {
		require.NoError(t, os.MkdirAll(directory, 0o700))
	}
	t.Setenv("HOME", home)
	t.Setenv("XDG_CONFIG_HOME", configHome)
	t.Setenv("XDG_STATE_HOME", stateHome)
	paths, err := platform.Resolve(os.Getenv)
	require.NoError(t, err)
	return paths
}

func runAccountDefaultForTest(t *testing.T, args ...string) (int, string, string) {
	t.Helper()
	return runAccountDefaultWithOptionsForTest(t, accountSessionOptions{env: os.Getenv}, args...)
}

func runAccountDefaultWithOptionsForTest(
	t *testing.T,
	options accountSessionOptions,
	args ...string,
) (int, string, string) {
	t.Helper()
	var stdout, stderr bytes.Buffer
	code := runAccountWithSession(
		args,
		func() (accountKeyring, error) { return newMemoryOAuthKeyring(), nil },
		options,
		&stdout,
		&stderr,
	)
	return code, stdout.String(), stderr.String()
}

func TestAccountDefaultSetsShowsAndClearsDIDAndPreservesTargets(t *testing.T) {
	paths := defaultAccountTestPaths(t)
	seeded := config.Default()
	seeded.Targets = []config.Target{{
		ID: "files", Source: model.SourceFiles,
		Root: &config.Root{Base: model.RootHome, Path: "config", Kind: model.SelectionDirectory},
	}}
	require.NoError(t, writeCLIConfig(paths, seeded))

	code, stdout, stderr := runAccountDefaultForTest(t, "default")
	require.Equal(t, 0, code, stderr)
	assert.Empty(t, stderr)
	assert.Equal(t, "default account DID: none\n", stdout)

	code, stdout, stderr = runAccountDefaultForTest(t, "default", "--did", accountTestDID)
	require.Equal(t, 0, code, stderr)
	assert.Empty(t, stderr)
	assert.Equal(t, "default account DID: "+accountTestDID+"\n", stdout)

	loaded, err := config.Load(paths)
	require.NoError(t, err)
	assert.Equal(t, accountTestDID, loaded.DefaultDID)
	assert.Equal(t, seeded.Targets, loaded.Targets)
	assert.Equal(t, uint64(1), loaded.SelectionRevision)

	code, stdout, stderr = runAccountDefaultForTest(t, "default")
	require.Equal(t, 0, code, stderr)
	assert.Empty(t, stderr)
	assert.Equal(t, "default account DID: "+accountTestDID+"\n", stdout)

	code, stdout, stderr = runAccountDefaultForTest(t, "default", "--clear")
	require.Equal(t, 0, code, stderr)
	assert.Empty(t, stderr)
	assert.Equal(t, "default account DID: none\n", stdout)

	loaded, err = config.Load(paths)
	require.NoError(t, err)
	assert.Empty(t, loaded.DefaultDID)
	assert.Equal(t, seeded.Targets, loaded.Targets)
}

func TestAccountStatusUsesConfiguredDefaultAndHandleOverrides(t *testing.T) {
	paths := defaultAccountTestPaths(t)
	configured := config.Default()
	configured.DefaultDID = accountTestDID
	require.NoError(t, writeCLIConfig(paths, configured))
	fake := newCLIOAuthFake(t)
	keyring := newMemoryOAuthKeyring()
	seedCLISession(t, keyring, atproto.SessionStateUsable)
	var stdout, stderr bytes.Buffer
	code := runAccountWithSession(
		[]string{"status"},
		func() (accountKeyring, error) { return keyring, nil },
		cliSessionOptions(fake),
		&stdout,
		&stderr,
	)
	require.Equal(t, 0, code, stderr.String())
	assert.Contains(t, stdout.String(), "authorization: usable")
	assert.Empty(t, stderr.String())
	assert.Empty(t, fake.requests, "a configured default DID required discovery")

	configured.DefaultDID = "did:plc:zyxwvutsrqponmlkjihgfedc"
	require.NoError(t, writeCLIConfig(paths, configured))
	stdout.Reset()
	stderr.Reset()
	code = runAccountWithSession(
		[]string{"status", "--handle", accountTestHandle},
		func() (accountKeyring, error) { return keyring, nil },
		cliSessionOptions(fake),
		&stdout,
		&stderr,
	)
	require.Equal(t, 0, code, stderr.String())
	assert.Contains(t, stdout.String(), "did: "+accountTestDID)
	assert.NotContains(t, stdout.String(), "did:plc:zyxwvutsrqponmlkjihgfedc")
	assert.Empty(t, stderr.String())
}

func TestAccountDefaultResolvesHandleToDID(t *testing.T) {
	paths := defaultAccountTestPaths(t)
	fake := newCLIOAuthFake(t)
	code, stdout, stderr := runAccountDefaultWithOptionsForTest(
		t,
		cliSessionOptions(fake),
		"default",
		"--handle",
		accountTestHandle,
	)
	require.Equal(t, 0, code, stderr)
	assert.Empty(t, stderr)
	assert.Equal(t, "default account DID: "+accountTestDID+"\n", stdout)
	assert.NotEmpty(t, fake.requests)
	loaded, err := config.Load(paths)
	require.NoError(t, err)
	assert.Equal(t, accountTestDID, loaded.DefaultDID)
}

func TestAccountDefaultRejectsInvalidArguments(t *testing.T) {
	defaultAccountTestPaths(t)
	for _, test := range []struct {
		name string
		args []string
		want string
	}{
		{name: "invalid DID", args: []string{"default", "--did", "not-a-did"}, want: "--did must be a valid account DID"},
		{name: "invalid handle", args: []string{"default", "--handle", "not a handle"}, want: "--handle must be a valid account handle"},
		{name: "both selectors", args: []string{"default", "--did", accountTestDID, "--handle", accountTestHandle}, want: "--did or --handle, not both"},
		{name: "clear and did", args: []string{"default", "--did", accountTestDID, "--clear"}, want: "not more than one"},
		{name: "clear and handle", args: []string{"default", "--handle", accountTestHandle, "--clear"}, want: "not more than one"},
		{name: "positional", args: []string{"default", "extra"}, want: "accepts no positional arguments"},
	} {
		t.Run(test.name, func(t *testing.T) {
			code, stdout, stderr := runAccountDefaultForTest(t, test.args...)
			require.Equal(t, 2, code, stderr)
			assert.Empty(t, stdout)
			assert.Contains(t, stderr, test.want)
		})
	}
}

func TestRun(t *testing.T) {
	tests := []struct {
		name string
		args []string
		code int
		out  string
		err  string
	}{
		{name: "default help", code: 0, out: help},
		{
			name: "help",
			args: []string{"help"},
			code: 0,
			out:  help,
		},
		{name: "help flag", args: []string{"--help"}, code: 0, out: help},
		{name: "short help", args: []string{"-h"}, code: 0, out: help},
		{name: "version", args: []string{"version"}, code: 0, out: "dottie dev (scaffold)"},
		{name: "version flag", args: []string{"--version"}, code: 0, out: "dottie dev (scaffold)"},
		{
			name: "sync rejects an unknown flag",
			args: []string{"sync", "--bogus", "example.test"},
			code: 2,
			err:  "flag provided but not defined",
		},
		{
			name: "sync has no non-interactive mode",
			args: []string{"sync", "--non-interactive"},
			code: 2,
			err:  "flag provided but not defined",
		},
		{
			name: "pull refuses both confirmation flags",
			args: []string{"pull", "--non-interactive", "--confirm", strings.Repeat("ab", 32)},
			code: 2,
			err:  "--confirm or --non-interactive",
		},
		{
			name: "pull refuses an explicit false beside a confirmation",
			args: []string{"pull", "--non-interactive=false", "--confirm", strings.Repeat("ab", 32)},
			code: 2,
			err:  "--confirm or --non-interactive",
		},
		{name: "unimplemented daemon", args: []string{"serve"}, code: 2, err: "unsupported command"},
		{name: "unimplemented login", args: []string{"login"}, code: 2, err: "unsupported command"},
		{name: "unknown", args: []string{"unknown"}, code: 2, err: "unsupported command"},
		{name: "unexpected arguments", args: []string{"version", "extra"}, code: 2, err: "expected one command"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			var stdout, stderr bytes.Buffer
			code := Run(tt.args, &stdout, &stderr)
			require.Equal(t, tt.code, code, "exit code")

			if tt.out == "" {
				assert.Empty(t, stdout.String(), "unexpected stdout")
			} else {
				assert.Contains(t, stdout.String(), tt.out, "stdout")
			}
			if tt.err == "" {
				assert.Empty(t, stderr.String(), "unexpected stderr")
			} else {
				assert.Contains(t, stderr.String(), tt.err, "stderr")
			}
		})
	}
}

func TestRemovedPreviewAndRestoreAreUnknownCommands(t *testing.T) {
	for _, name := range []string{"preview", "restore"} {
		for _, args := range [][]string{{name}, {name, "--target", "prefs"}, {name, "--did", "did:plc:example", "--target", "prefs"}} {
			t.Run(strings.Join(args, " "), func(t *testing.T) {
				var stdout, stderr bytes.Buffer
				code := Run(args, &stdout, &stderr)
				require.Equal(t, 2, code, "usage-class refusal")
				assert.Empty(t, stdout.String(), "a retired command must not claim success")
				assert.Equal(
					t,
					fmt.Sprintf("dottie: unsupported command %q; run 'dottie help'\n", name),
					stderr.String(),
					"unknown command refusal",
				)
			})
		}
		assert.NotContains(t, help, "dottie "+name+" ", "help must not advertise a retired command: %s", name)
	}
}

func TestRunRootHelpAndVersionOutput(t *testing.T) {
	tests := []struct {
		name string
		args []string
		want string
	}{
		{name: "default help", want: help},
		{name: "help command", args: []string{"help"}, want: help},
		{name: "short help", args: []string{"-h"}, want: help},
		{name: "long help", args: []string{"--help"}, want: help},
		{name: "version command", args: []string{"version"}, want: "dottie dev (scaffold)\n"},
		{name: "version flag", args: []string{"--version"}, want: "dottie dev (scaffold)\n"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			var stdout, stderr bytes.Buffer
			require.Equal(t, 0, Run(tt.args, &stdout, &stderr), "exit code")
			assert.Equal(t, tt.want, stdout.String(), "stdout")
			assert.Empty(t, stderr.String(), "stderr")
		})
	}
}

func TestRunDispatchesTargetsCommand(t *testing.T) {
	var stdout, stderr bytes.Buffer
	require.Equal(t, 2, Run([]string{"targets"}, &stdout, &stderr), "exit code")
	assert.Empty(t, stdout.String(), "unexpected stdout")
	assert.Equal(
		t,
		"dottie: usage: expected list, add, remove, mode, approve or categories\n",
		stderr.String(),
		"targets dispatch error",
	)
}

func TestRunQuotesUntrustedArguments(t *testing.T) {
	var stdout, stderr bytes.Buffer
	argument := "\x1b[2J\n"
	require.Equal(t, 2, Run([]string{argument}, &stdout, &stderr), "exit code")
	assert.Equal(
		t,
		"dottie: unsupported command "+fmt.Sprintf("%q", argument)+"; run 'dottie help'\n",
		stderr.String(),
		"unsupported command output",
	)
	assert.NotContains(t, stderr.String(), "\x1b", "unescaped terminal controls")
	assert.Equal(t, 1, strings.Count(stderr.String(), "\n"), "unescaped terminal controls")
}

type failingWriter struct{}

func (failingWriter) Write([]byte) (int, error) {
	return 0, errors.New("output unavailable")
}

func TestRunOutputFailure(t *testing.T) {
	for _, args := range [][]string{nil, {"help"}, {"--help"}, {"version"}, {"--version"}} {
		var stderr bytes.Buffer
		require.Equal(t, 1, Run(args, failingWriter{}, &stderr), "exit code")
		assert.Contains(t, stderr.String(), "cannot write command output", "missing output error")
	}
}

func dropTestCommand(t *testing.T, values ...string) *urfave.Command {
	t.Helper()
	command := &urfave.Command{
		Name: "push",
		Flags: []urfave.Flag{
			&urfave.StringSliceFlag{Name: "drop-target"},
		},
		Writer:    &bytes.Buffer{},
		ErrWriter: &bytes.Buffer{},
		Action:    func(context.Context, *urfave.Command) error { return nil },
	}
	arguments := []string{"push"}
	for _, value := range values {
		arguments = append(arguments, "--drop-target", value)
	}
	require.NoError(t, command.Run(context.Background(), arguments))
	return command
}

func TestPublicationDropTargetsSortsAndRefusesDuplicates(t *testing.T) {
	command := dropTestCommand(t, "second", "first")
	dropped, err := publicationDropTargets(command)
	require.NoError(t, err)
	assert.Equal(t, []string{"first", "second"}, dropped)

	duplicated := dropTestCommand(t, "first", "first")
	_, err = publicationDropTargets(duplicated)
	var exitErr urfave.ExitCoder
	require.ErrorAs(t, err, &exitErr)
	assert.Equal(t, 2, exitErr.ExitCode())
	assert.Contains(t, err.Error(), "more than once")

	empty := dropTestCommand(t, "")
	_, err = publicationDropTargets(empty)
	require.ErrorAs(t, err, &exitErr)
	assert.Contains(t, err.Error(), "requires a target id")
}

func TestPublicationDropTargetsIsEmptyWithoutTheFlag(t *testing.T) {
	command := dropTestCommand(t)
	dropped, err := publicationDropTargets(command)
	require.NoError(t, err)
	assert.Empty(t, dropped)
}

func TestValidatePublicationDropRefusesAnUnpublishedTarget(t *testing.T) {
	binding := pullTestFileSetBinding()
	fileSet := newCLIFileSetPublication(t, binding)
	configuration := config.Config{Version: config.Version}

	require.NoError(t, serviceValidateDrop(t, nil, fileSet.block.Raw, configuration))
	err := serviceValidateDrop(t, []string{"absent"}, fileSet.block.Raw, configuration)
	require.Error(t, err)
	assert.Contains(t, err.Error(), "carry")

	require.Error(t, serviceValidateDrop(t, []string{"files"}, fileSet.block.Raw, configuration),
		"dropping the only published target was accepted")
}

func serviceValidateDrop(
	t *testing.T,
	drop []string,
	record []byte,
	configuration config.Config,
) error {
	t.Helper()
	recorded, err := publication.DecodeSnapshot(record)
	require.NoError(t, err)
	assert.Equal(t, publication.SegmentFormEntries, recorded.Segments[0].Form)
	assert.Equal(t, model.SourceFiles, recorded.Segments[0].Target.Source)
	return service.ValidatePublicationDrop(drop, record, configuration)
}

func TestSyncDropSelectionBindsTheReviewedTerminalRecord(t *testing.T) {
	binding := pullTestFileSetBinding()
	fileSet := newCLIFileSetPublication(t, binding)
	configuration := config.Config{Version: config.Version, Targets: []config.Target{{
		ID: "files", Source: model.SourceFiles, Mode: config.Review,
		Root: &config.Root{Base: model.RootHome, Path: "config", Kind: model.SelectionDirectory},
	}}}
	require.Error(t, service.ValidatePublicationDrop([]string{"files"}, fileSet.block.Raw, configuration),
		"a drop that leaves no target was accepted beside a configured target")
	require.NoError(t, service.ValidatePublicationDrop(nil, fileSet.block.Raw, configuration))
}

var _ = publicationstate.Binding{}

func TestRenderSyncPullEffectsNamesWhatSurvivesARefusedPush(t *testing.T) {
	plan := service.PublicationApplyPlan{
		Changes: 2,
		Entries: []service.PublicationApplyPlanEntry{
			{TargetID: "files", Path: "init.lua", Operation: service.PublicationApplyWrite},
			{TargetID: "files", Path: "options.lua", Operation: service.PublicationApplyDelete},
			{TargetID: "files", Path: "kept.lua", Operation: service.PublicationApplyUnchanged},
		},
	}
	output := renderSyncPullEffects(plan, []string{"retired"})
	assert.Contains(t, output, "sync: pull effects: local-deletions=1 local-writes=1")
	assert.Contains(t, output, "these local deletions survive a refused push")
	assert.Contains(t, output, "the drop is published only if the push half completes")

	quiet := renderSyncPullEffects(service.PublicationApplyPlan{
		Entries: []service.PublicationApplyPlanEntry{
			{TargetID: "files", Path: "kept.lua", Operation: service.PublicationApplyUnchanged},
		},
	}, nil)
	assert.Empty(t, quiet, "a plan without deletions or a drop printed a partial-success note")

	dropOnly := renderSyncPullEffects(service.PublicationApplyPlan{}, []string{"retired"})
	assert.NotContains(t, dropOnly, "local deletions survive")
	assert.Contains(t, dropOnly, "the drop is published only if the push half completes")
}

func TestSyncPullChangeCountIncludesSettings(t *testing.T) {
	empty := pullApplyPreparation{}
	assert.Zero(t, syncPullChangeCount(empty))

	filesOnly := pullApplyPreparation{Plan: service.PublicationApplyPlan{Changes: 1}}
	assert.Equal(t, 1, syncPullChangeCount(filesOnly))

	settingsOnly := pullApplyPreparation{
		SettingsPlan: service.PublicationSettingsPlan{Changes: 2},
	}
	assert.Equal(t, 2, syncPullChangeCount(settingsOnly), "a settings-only pull was counted as no work")
}

func TestPrivacyRenderersRespectPerSurfaceDisclosure(t *testing.T) {
	const targetID = "render-target-label-canary"
	const relativeFilePath = "prefs/private-profile-canary.toml"
	const settingLocator = "org.example.private@/org/example/private//private-key"
	const fileContent = "CONFIDENTIAL_FILE_CONTENT_CANARY_6a37b4f1"
	const settingValue = "CONFIDENTIAL_SETTING_VALUE_CANARY_42d901bc"

	homeRoot := "/dottie-canary/home-root"
	configRoot := "/dottie-canary/config-root"
	cacheRoot := "/dottie-canary/cache-root"
	dataRoot := "/dottie-canary/data-root"
	tempRoot := "/dottie-canary/temporary-root"
	signingPrivateBytes := bytes.Repeat([]byte{0x42}, 64)
	recipientPrivateBytes := bytes.Repeat([]byte{0x35}, 32)
	sessionToken := "eyJ.synthetic.session-token-canary.credential"
	forbiddenRepresentations := []string{fileContent, settingValue, homeRoot, configRoot, cacheRoot, dataRoot, tempRoot}
	for _, raw := range [][]byte{signingPrivateBytes, recipientPrivateBytes, []byte(sessionToken), []byte(fileContent), []byte(settingValue)} {
		forbiddenRepresentations = append(
			forbiddenRepresentations,
			string(raw),
			hex.EncodeToString(raw),
			base64.StdEncoding.EncodeToString(raw),
			base64.RawStdEncoding.EncodeToString(raw),
			base64.URLEncoding.EncodeToString(raw),
			base64.RawURLEncoding.EncodeToString(raw),
		)
	}

	manualStatus := service.Status{
		Targets: []service.TargetStatus{
			{
				ID:     targetID,
				Source: string(model.SourceFiles),
				Mode:   config.Review,
				State:  service.StatusApplied,
				Reason: "journal-applied",
				Items:  1,
			},
		},
	}
	bootstrap := service.BootstrapResult{
		Outcome: service.BootstrapLocalIdentityRecorded,
		Vault:   [32]byte{0x01},
	}

	table := []struct {
		name                string
		output              string
		requireTargetID     bool
		requireItemStatus   []string
		checkAbsoluteTokens bool
	}{
		{
			name:                "push",
			output:              renderPush(service.StatusCommitted),
			requireItemStatus:   []string{"committed"},
			checkAbsoluteTokens: true,
		},
		{
			name: "pull-apply-report",
			output: renderPullApplyReport(
				service.PublicationApplyReport{Applied: 1, Unchanged: 2, BytesWritten: 3},
			),
			checkAbsoluteTokens: true,
		},
		{
			name: "position-inspection",
			output: renderInspection(
				publicationstate.Inspection{
					Present: true,
					Floor:   publicationstate.Floor{Revision: 1, Generation: 2, Sequence: 3},
				},
			),
			checkAbsoluteTokens: true,
		},
		{
			name:                "manual-status",
			output:              renderManualStatus(manualStatus),
			requireTargetID:     true,
			checkAbsoluteTokens: true,
		},
		{name: "bootstrap", output: renderBootstrapOutcome(bootstrap), checkAbsoluteTokens: true},
	}

	for _, surface := range table {
		t.Run(surface.name, func(t *testing.T) {
			for _, forbidden := range forbiddenRepresentations {
				assert.NotContains(
					t,
					surface.output,
					forbidden,
					"surface %s exposed a confidential value, credential, or forbidden root",
					surface.name,
				)
			}
			if surface.requireTargetID {
				assert.Contains(t, surface.output, targetID)
			}
			for _, status := range surface.requireItemStatus {
				assert.Contains(t, surface.output, status)
			}
			assert.NotContains(
				t,
				surface.output,
				relativeFilePath,
				"renderer %s exposed a relative entry path",
				surface.name,
			)
			assert.NotContains(t, surface.output, settingLocator, "renderer %s exposed a setting locator", surface.name)
			if surface.checkAbsoluteTokens {
				for token := range strings.FieldsSeq(surface.output) {
					assert.False(
						t,
						strings.HasPrefix(token, "/"),
						"surface %s emitted an absolute token %q",
						surface.name,
						token,
					)
				}
			}
		})
	}
}

func TestPullApplyPlansASameContentRenameAsADeleteAndAWrite(t *testing.T) {
	ctx := t.Context()
	binding := pullTestFileSetBinding()
	content := []byte("synthetic renamed content")
	first, firstHead := cliFileSetBlock(t, binding, 0, nil, []cliFileSetFile{
		{path: "before.lua", mode: 0o600, content: content},
	})
	firstCID, err := publication.RecordCID(first.Raw)
	require.NoError(t, err)
	second, secondHead := cliFileSetBlock(t, binding, 1, firstCID, []cliFileSetFile{
		{path: "after.lua", mode: 0o600, content: content},
	})
	_ = firstHead
	view := publicationstate.SuppliedRepositoryView{
		Origin: binding, Scope: publicationstate.ViewScopeWholeRepository,
		SuppliedContext: publicationstate.SuppliedContext{
			RepositoryRevision: "synthetic-rename-revision", RepositoryDigest: []byte{0x72},
		},
		Head:      secondHead,
		Snapshots: []publicationstate.SnapshotBlock{first, second},
	}
	reader := &pullTestReader{
		view:    view,
		entries: map[string][]byte{string(mustCLIFileSetCID(second.Raw, 0)): content},
	}
	floor := publicationstate.Floor{
		Revision: 1, Generation: 1, Binding: binding,
		RecordCID: firstCID, SnapshotKey: first.Key,
		Segments: cliRecordSummaries(t, mustCLIFileSetRecord(t, first.Raw)),
	}

	material, err := pullApplySnapshots(ctx, pullRemote{
		Reader: reader, Entry: reader.ReadEntry,
	}, view, floor, true)
	require.NoError(t, err)
	require.Len(t, material.Entries, 1)
	assert.Equal(t, "after.lua", material.Entries[0].Path)

	baseEntries, ok, err := pullProjectionBaseEntries(material)
	require.NoError(t, err)
	require.True(t, ok)

	home, err := filepath.EvalSymlinks(t.TempDir())
	require.NoError(t, err)
	root := filepath.Join(home, "config")
	require.NoError(t, os.Mkdir(root, 0o700))
	require.NoError(t, os.WriteFile(filepath.Join(root, "before.lua"), content, 0o600))

	target := config.Target{
		ID: "files", Source: model.SourceFiles, Mode: config.Review,
		Root: &config.Root{Base: model.RootHome, Path: "config", Kind: model.SelectionDirectory},
	}
	configuration := config.Config{Version: config.Version, Targets: []config.Target{target}}
	portable, err := target.Model()
	require.NoError(t, err)
	remoteSnapshot, err := service.ProjectFileSetSnapshot(portable, material.Entries)
	require.NoError(t, err)
	baseSnapshot, err := service.ProjectFileSetSnapshot(portable, baseEntries)
	require.NoError(t, err)

	paths := platform.Paths{
		Home: home, ConfigHome: filepath.Join(home, ".config"), StateHome: filepath.Join(home, ".state"),
		CacheHome: filepath.Join(home, ".cache"), DataHome: filepath.Join(home, ".data"),
	}
	directory := t.TempDir()
	require.NoError(t, os.Chmod(directory, 0o700))
	journal, err := publicationstate.OpenJournal(directory)
	require.NoError(t, err)
	t.Cleanup(func() { _ = journal.Close() })
	local, err := service.NewPublicationLocalContext(paths, service.LocalFilesCapture{}, nil)
	require.NoError(t, err)
	var vault [32]byte
	vault[0] = 0x62

	plan, err := service.PlanPublicationApply(ctx, service.PublicationApplyRequest{
		Journal: journal, Vault: vault, FloorRevision: floor.Revision,
		Configuration: configuration, BaseSnapshot: baseSnapshot, RemoteSnapshot: remoteSnapshot,
		Roots: map[string]string{"files": root}, Local: local,
	})
	require.NoError(t, err)
	operations := make(map[string]service.PublicationApplyOperation, len(plan.Entries))
	for _, entry := range plan.Entries {
		operations[entry.Path] = entry.Operation
	}
	assert.Equal(t, service.PublicationApplyWrite, operations["after.lua"])
	assert.Equal(t, service.PublicationApplyDelete, operations["before.lua"])
	assert.Equal(t, 2, plan.Changes, "the projected rename was not planned as two changes")
}
