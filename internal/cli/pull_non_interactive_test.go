package cli

import (
	"bytes"
	"context"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/lamb-systems/dottie/internal/config"
	"github.com/lamb-systems/dottie/internal/model"
	"github.com/lamb-systems/dottie/internal/publicationstate"
	"github.com/lamb-systems/dottie/internal/service"
)

type pullMutatingWriter struct {
	target *bytes.Buffer
	mutate func()
	once   sync.Once
}

func (writer *pullMutatingWriter) Write(data []byte) (int, error) {
	writer.once.Do(writer.mutate)
	return writer.target.Write(data)
}

func lastErrorMessage(output string) string {
	lines := strings.Split(strings.TrimSuffix(output, "\n"), "\n")
	if len(lines) == 0 {
		return ""
	}
	return lines[len(lines)-1] + "\n"
}

func TestPullNonInteractiveBootstrapsAnEmptyMachine(t *testing.T) {
	fixture := newPullTestFixture(t)
	reader := &pullTestReader{view: fixture.view(), payloads: fixture.payloads()}
	var stdout, stderr bytes.Buffer
	code := 0
	command := newPullTestCommand(t, fixture, &stdout, &stderr, &code, pullTestSession(), nil, reader, nil)
	code = runPullForTest(command, &code, "--did", pullTestDID, "--vault", pullTestVaultHex(), "--non-interactive")
	require.Equal(t, 0, code, stderr.String())

	assert.Contains(t, stderr.String(), "pull: review skipped by --non-interactive\n", "the review header")
	assert.Contains(t, stderr.String(), "adopt: create target files", "the proposed adoption")
	assert.Contains(t, stderr.String(), "apply: write init.lua", "the proposed write")
	assert.NotContains(t, stdout.String(), "apply: write init.lua", "the review reached stdout")
	assert.NotContains(t, stdout.String()+stderr.String(), "confirmation:", "a token was printed")
	assert.Contains(t, stdout.String(), "adopt: created target files", "the created target")
	assert.Contains(t, stdout.String(), "pull: applied changes=", "the apply report")
	assert.Contains(t, stdout.String(), "floor: revision=", "the accepted floor")

	content, err := os.ReadFile(fixture.targetPath("init.lua"))
	require.NoError(t, err)
	assert.Equal(t, pullTestBaseContent, string(content), "the published file content")

	loaded, err := config.Load(fixture.paths)
	require.NoError(t, err)
	require.Len(t, loaded.Targets, 1, "the adopted target set")
	assert.Equal(t, "files", loaded.Targets[0].ID, "the adopted target id")
	assert.Equal(t, config.Review, loaded.Targets[0].ModeOrDefault(loaded.Defaults), "the adopted target mode")
}

func TestPullNonInteractiveWritesTheReviewToStderrOnly(t *testing.T) {
	fixture := newPullTestFixture(t)
	fixture.accept(t)
	fixture.configure(t, "")
	fixture.writeBaseFile(t)
	view, payloads := fixture.advancedView(t, pullTestRemoteContent)
	reader := &pullTestReader{view: view, payloads: payloads}
	var stdout, stderr bytes.Buffer
	code := 0
	command := newPullTestCommand(t, fixture, &stdout, &stderr, &code, pullTestSession(), nil, reader, nil)
	code = runPullForTest(command, &code, "--did", pullTestDID, "--vault", pullTestVaultHex(), "--non-interactive")
	require.Equal(t, 0, code, stderr.String())

	assert.Contains(t, stderr.String(), "apply: write init.lua", "the review on stderr")
	assert.NotContains(t, stdout.String(), "apply: ", "the review reached stdout")
	assert.NotContains(t, stdout.String()+stderr.String(), "confirmation:", "a token was printed")
	assert.NotContains(t, stderr.String(), "adopt: create", "an established machine proposed an adoption")
	assert.Contains(t, stdout.String(), "pull: applied changes=1", "the apply report")

	content, err := os.ReadFile(fixture.targetPath("init.lua"))
	require.NoError(t, err)
	assert.Equal(t, pullTestRemoteContent, string(content), "the applied content")
}

func TestPullNonInteractiveRefusesToDeleteALocalFile(t *testing.T) {
	fixture := newPullTestFixture(t)
	fixture.accept(t)
	fixture.configure(t, "")
	fixture.writeBaseFile(t)
	before := fixture.acceptedFloor(t)
	view, payloads := fixture.viewFromEntries(t, nil)
	reader := &pullTestReader{view: view, payloads: payloads}
	var stdout, stderr bytes.Buffer
	code := 0
	command := newPullTestCommand(t, fixture, &stdout, &stderr, &code, pullTestSession(), nil, reader, nil)
	code = runPullForTest(command, &code, "--did", pullTestDID, "--vault", pullTestVaultHex(), "--non-interactive")
	require.Equal(t, 3, code, stderr.String())

	deletion := "dottie: pull refused: the plan deletes 1 local file(s) and --non-interactive never applies " +
		"a delete; re-run dottie pull without the flag, review it, then confirm; " +
		"no target, file, setting or floor changed\n"
	assert.Equal(t, deletion, lastErrorMessage(stderr.String()), "the delete refusal")
	assert.Contains(t, stderr.String(), "apply: delete init.lua", "the refused plan was printed")
	require.FileExists(t, fixture.targetPath("init.lua"), "a refused delete removed the file")
	accepted := fixture.acceptedFloor(t)
	assert.Equal(t, before.Revision, accepted.Revision, "a refused delete advanced the floor")
	assert.NotContains(t, stdout.String(), "pull: applied", "a refused delete reported an apply")
}

func TestPullNonInteractiveRefusesWhenTheReviewCannotBeWritten(t *testing.T) {
	fixture := newPullTestFixture(t)
	reader := &pullTestReader{view: fixture.view(), payloads: fixture.payloads()}
	var stdout bytes.Buffer
	code := 0
	command := newPullTestCommand(
		t, fixture, &stdout, failingWriter{}, &code, pullTestSession(), nil, reader, nil,
	)
	code = runPullForTest(command, &code, "--did", pullTestDID, "--vault", pullTestVaultHex(), "--non-interactive")
	require.Equal(t, 3, code, stdout.String())

	require.NoFileExists(t, fixture.targetPath("init.lua"), "an unwritable review applied a file")
	loaded, err := config.Load(fixture.paths)
	require.NoError(t, err)
	assert.Empty(t, loaded.Targets, "an unwritable review adopted a target")
	bindings, err := publicationstate.ReadBindingDirectories(fixture.paths.PublicationStateDir())
	require.NoError(t, err)
	assert.Empty(t, bindings, "an unwritable review left a local binding")
}

func TestPullNonInteractiveRefusesAConfigurationThatChangedDuringTheReview(t *testing.T) {
	fixture := newPullTestFixture(t)
	fixture.accept(t)
	fixture.configure(t, "")
	fixture.writeBaseFile(t)
	view, payloads := fixture.advancedView(t, pullTestRemoteContent)
	reader := &pullTestReader{view: view, payloads: payloads}
	var stdout, stderr bytes.Buffer
	mutating := &pullMutatingWriter{target: &stderr, mutate: func() {
		path := filepath.Join(fixture.paths.AppConfigDir(), config.FileName)
		content, err := os.ReadFile(path)
		require.NoError(t, err)
		require.NoError(t, os.WriteFile(path, append(content, []byte("\n# reviewed elsewhere\n")...), 0o600))
	}}
	code := 0
	command := newPullTestCommand(t, fixture, &stdout, mutating, &code, pullTestSession(), nil, reader, nil)
	code = runPullForTest(command, &code, "--did", pullTestDID, "--vault", pullTestVaultHex(), "--non-interactive")
	require.Equal(t, 3, code, stderr.String())

	staleConfiguration := "the local configuration changed after the review was written"
	assert.Contains(t, lastErrorMessage(stderr.String()), staleConfiguration)
	content, err := os.ReadFile(fixture.targetPath("init.lua"))
	require.NoError(t, err)
	assert.Equal(t, pullTestBaseContent, string(content), "a refused run wrote the published content")
}

func TestPullNonInteractiveFalseReviewsTheProposal(t *testing.T) {
	fixture := newPullTestFixture(t)
	fixture.accept(t)
	fixture.configure(t, "")
	fixture.writeBaseFile(t)
	view, payloads := fixture.advancedView(t, pullTestRemoteContent)
	reader := &pullTestReader{view: view, payloads: payloads}
	var stdout, stderr bytes.Buffer
	code := 0
	command := newPullTestCommand(t, fixture, &stdout, &stderr, &code, pullTestSession(), nil, reader, nil)
	code = runPullForTest(
		command, &code, "--did", pullTestDID, "--vault", pullTestVaultHex(), "--non-interactive=false",
	)
	require.Equal(t, 0, code, stderr.String())

	assert.Empty(t, stderr.String(), "a reviewed run wrote to stderr")
	assert.Contains(t, stdout.String(), "confirmation: ", "the reviewed run printed no token")
	assert.Contains(t, stdout.String(), "plan only; nothing was applied", "the reviewed run applied the plan")
	content, err := os.ReadFile(fixture.targetPath("init.lua"))
	require.NoError(t, err)
	assert.Equal(t, pullTestBaseContent, string(content), "a reviewed run wrote the published content")
}

func TestPullNonInteractiveAcceptsAStrandedFloor(t *testing.T) {
	fixture := newPullTestFixture(t)
	fixture.accept(t)
	fixture.configure(t, "")
	fixture.writeBaseFile(t)
	before := fixture.acceptedFloor(t)
	view, payloads := fixture.unselectedTargetView(t, "synthetic unselected position")
	reader := &pullTestReader{view: view, payloads: payloads}
	var stdout, stderr bytes.Buffer
	code := 0
	command := newPullTestCommand(t, fixture, &stdout, &stderr, &code, pullTestSession(), nil, reader, nil)
	code = runPullForTest(command, &code, "--did", pullTestDID, "--vault", pullTestVaultHex(), "--non-interactive")
	require.Equal(t, 0, code, stderr.String())

	assert.Contains(t, stderr.String(), "can be adopted without writing files", "the acceptance review")
	assert.NotContains(t, stdout.String()+stderr.String(), "confirmation:", "a token was printed")
	accepted := fixture.acceptedFloor(t)
	assert.Equal(t, before.Revision+1, accepted.Revision, "the accepted revision")
	assert.Equal(t, before.Sequence+1, accepted.Sequence, "the accepted sequence")
	assert.Contains(t, stdout.String(), "floor: revision=", "the accepted floor report")
	content, err := os.ReadFile(fixture.targetPath("init.lua"))
	require.NoError(t, err)
	assert.Equal(t, pullTestBaseContent, string(content), "an acceptance-only run wrote a file")
}

func TestPullNonInteractiveRefusesAnAcceptanceWhoseLocalFilesMoved(t *testing.T) {
	fixture := newPullTestFixture(t)
	fixture.accept(t)
	fixture.configure(t, "")
	fixture.writeBaseFile(t)
	before := fixture.acceptedFloor(t)
	view, payloads := fixture.unselectedTargetView(t, "synthetic unselected position")
	reader := &pullTestReader{view: view, payloads: payloads}
	var stdout, stderr bytes.Buffer
	mutating := &pullMutatingWriter{target: &stderr, mutate: func() {
		require.NoError(t, os.WriteFile(fixture.targetPath("init.lua"), []byte("local edit"), 0o600))
	}}
	code := 0
	command := newPullTestCommand(t, fixture, &stdout, mutating, &code, pullTestSession(), nil, reader, nil)
	code = runPullForTest(command, &code, "--did", pullTestDID, "--vault", pullTestVaultHex(), "--non-interactive")
	require.Equal(t, 3, code, stderr.String())

	assert.Contains(t, lastErrorMessage(stderr.String()), "pull refused: ", "the acceptance fence")
	accepted := fixture.acceptedFloor(t)
	assert.Equal(t, before.Revision, accepted.Revision, "a refused acceptance advanced the floor")
	content, err := os.ReadFile(fixture.targetPath("init.lua"))
	require.NoError(t, err)
	assert.Equal(t, "local edit", string(content), "a refused acceptance overwrote the local edit")
}

func TestPullNonInteractiveReportsAMatchingPositionWithoutAReview(t *testing.T) {
	fixture := newPullTestFixture(t)
	fixture.accept(t)
	fixture.configure(t, "")
	fixture.writeBaseFile(t)
	reader := &pullTestReader{view: fixture.view(), payloads: fixture.payloads()}
	var stdout, stderr bytes.Buffer
	code := 0
	command := newPullTestCommand(t, fixture, &stdout, &stderr, &code, pullTestSession(), nil, reader, nil)
	code = runPullForTest(command, &code, "--did", pullTestDID, "--vault", pullTestVaultHex(), "--non-interactive")
	require.Equal(t, 0, code, stderr.String())

	assert.Empty(t, stderr.String(), "a matching position produced a review")
	assert.Contains(t, stdout.String(), "pull: matches\n", "the finding")
	assert.NotContains(t, stdout.String(), "pull: applied", "a matching position reported an apply")
}

func TestPullNonInteractiveRefusesAnApplyLeaseWithoutReplayingTheReview(t *testing.T) {
	fixture := newPullTestFixture(t)
	fixture.accept(t)
	fixture.configure(t, "")
	fixture.writeBaseFile(t)
	before := fixture.acceptedFloor(t)
	view, payloads := fixture.advancedView(t, pullTestRemoteContent)
	reader := &pullTestReader{view: view, payloads: payloads}

	journal, err := publicationstate.OpenJournal(fixture.paths.PublicationStateDir())
	require.NoError(t, err)
	lease, err := journal.AcquireApplyLease(context.Background())
	require.NoError(t, err)
	require.NoError(t, journal.Close())
	defer func() { assert.NoError(t, lease.Close()) }()

	var stdout, stderr bytes.Buffer
	code := 0
	command := newPullTestCommand(t, fixture, &stdout, &stderr, &code, pullTestSession(), nil, reader, nil)
	code = runPullForTest(command, &code, "--did", pullTestDID, "--vault", pullTestVaultHex(), "--non-interactive")
	require.Equal(t, 3, code, stderr.String())

	assert.Contains(t, stderr.String(), "apply_lease_held", "the lease refusal")
	assert.NotContains(t, stdout.String(), "apply: ", "the review was replayed to stdout")
	content, err := os.ReadFile(fixture.targetPath("init.lua"))
	require.NoError(t, err)
	assert.Equal(t, pullTestBaseContent, string(content), "a refused apply wrote the published content")
	accepted := fixture.acceptedFloor(t)
	assert.Equal(t, before.Revision, accepted.Revision, "a refused apply advanced the floor")
}

func TestPullFileSetTargetMismatchComparesThePublishedDescriptor(t *testing.T) {
	portable := model.Target{
		ID: "files", Source: model.SourceFiles, SourceVersion: model.SourceVersion,
		Root: &model.FileRoot{Base: model.RootHome, Path: "config", Kind: model.SelectionDirectory},
	}
	tests := []struct {
		name      string
		published []model.Target
		reason    string
		mismatch  bool
	}{
		{
			name:      "the position names the target at the same root",
			published: []model.Target{portable},
		},
		{
			name:      "the position names no such target",
			published: []model.Target{{ID: "other", Source: model.SourceFiles, Root: portable.Root}},
			reason:    "the published position names no files target files",
			mismatch:  true,
		},
		{
			name: "the position publishes a different root",
			published: []model.Target{{
				ID: "files", Source: model.SourceFiles, SourceVersion: model.SourceVersion,
				Root: &model.FileRoot{Base: model.RootHome, Path: "config-moved", Kind: model.SelectionDirectory},
			}},
			reason:   "the published target files is files:home/config-moved and this machine configures it at files:home/config",
			mismatch: true,
		},
		{
			name: "a legacy position without a root cannot be compared",
			published: []model.Target{{
				ID: "files", Source: model.SourceFiles, SourceVersion: model.SourceVersion,
			}},
		},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			material := pullApplyMaterial{Targets: test.published}
			reason, mismatched := pullFileSetTargetMismatch(material, portable)
			assert.Equal(t, test.mismatch, mismatched, "mismatch")
			assert.Equal(t, test.reason, reason, "reason")
		})
	}
}

func TestPullPlanDeletesNamesEveryDelete(t *testing.T) {
	plan := service.PublicationApplyPlan{Entries: []service.PublicationApplyPlanEntry{
		{TargetID: "files", Path: "a.ini", Operation: service.PublicationApplyWrite},
		{TargetID: "files", Path: "b.ini", Operation: service.PublicationApplyDelete},
		{TargetID: "files", Path: "c.ini", Operation: service.PublicationApplyDelete},
		{TargetID: "files", Path: "d.ini", Operation: service.PublicationApplyUnchanged},
	}}
	deletes := pullPlanDeletes(plan)
	require.Len(t, deletes, 2, "delete count")
	assert.Equal(t, "b.ini", deletes[0].Path, "first delete")
	assert.Equal(t, "c.ini", deletes[1].Path, "second delete")
	assert.Empty(t, pullPlanDeletes(service.PublicationApplyPlan{}), "an empty plan carries a delete")
}

func TestPullNonInteractiveHoldsTheConfigurationGuard(t *testing.T) {
	fixture := newPullTestFixture(t)
	fixture.configure(t, "")
	configuration := service.FileConfigPort{Paths: fixture.paths}
	snapshot, err := configuration.Snapshot(context.Background())
	require.NoError(t, err)

	guard, err := pullHoldConfigurationGuard(context.Background(), fixture.paths, snapshot.Token)
	require.NoError(t, err)
	defer guard.Release()

	done := make(chan error, 1)
	go func() {
		_, updateErr := configuration.Update(
			context.Background(),
			snapshot.Token,
			func(current config.Config) (config.Config, error) { return current, nil },
		)
		done <- updateErr
	}()
	select {
	case writeErr := <-done:
		assert.Fail(t, "a configuration write landed while the guard was held", "err=%v", writeErr)
	case <-time.After(200 * time.Millisecond):
	}

	guard.Release()
	select {
	case writeErr := <-done:
		require.NoError(t, writeErr, "the configuration write after the guard released")
	case <-time.After(10 * time.Second):
		assert.Fail(t, "the configuration write never completed after the guard released")
	}
}

func TestPullNonInteractiveRefusesAGuardBoundToAnotherConfiguration(t *testing.T) {
	fixture := newPullTestFixture(t)
	fixture.configure(t, "")
	configuration := service.FileConfigPort{Paths: fixture.paths}
	snapshot, err := configuration.Snapshot(context.Background())
	require.NoError(t, err)
	_, err = configuration.Update(
		context.Background(),
		snapshot.Token,
		func(current config.Config) (config.Config, error) { return current, nil },
	)
	require.NoError(t, err)

	guard, err := pullHoldConfigurationGuard(context.Background(), fixture.paths, snapshot.Token)
	require.Error(t, err, "a moved configuration token acquired the guard")
	assert.Nil(t, guard, "a refused guard was returned")
	assert.Contains(t, err.Error(), "the local configuration changed after the review was written")
}
