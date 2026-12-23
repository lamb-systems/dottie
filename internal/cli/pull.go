package cli

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"reflect"
	"slices"
	"sort"
	"strings"
	"time"

	"github.com/bluesky-social/indigo/atproto/syntax"
	urfave "github.com/urfave/cli/v3"

	"github.com/lamb-systems/dottie/internal/clisettings"
	"github.com/lamb-systems/dottie/internal/config"
	"github.com/lamb-systems/dottie/internal/model"
	"github.com/lamb-systems/dottie/internal/platform"
	"github.com/lamb-systems/dottie/internal/publication"
	"github.com/lamb-systems/dottie/internal/publicationstate"
	"github.com/lamb-systems/dottie/internal/remote/atproto"
	"github.com/lamb-systems/dottie/internal/service"
	"github.com/lamb-systems/dottie/internal/state"
	"github.com/lamb-systems/dottie/internal/syncengine"
)

const (
	pullFindingMatches       = "matches"
	pullFindingAbsent        = "absent"
	pullFindingDiverges      = "diverges"
	pullFindingFirstUse      = "first-use"
	pullFindingNoPublication = "no-publication"
	pullFindingUnreadable    = "unreadable"
)

const (
	pullDivergenceRecordCID   = "record_cid"
	pullDivergencePayloadSize = "payload_size"
	pullDivergencePayloadForm = "payload_form"
)

const (
	pullReasonFloorAbsent = "floor_absent"
	pullReasonStoreUnsafe = "unsafe"
	pullReasonIO          = "io"
	pullReasonPosition    = "position"
	pullReasonRecord      = "record"
	pullReasonView        = "view"
	pullReasonHead        = "head"
)

const publicationApplyConflictLimit = 20

const (
	pullApplyMaxEntryBytes uint64 = 8 << 20
	pullApplyMaxTotalBytes uint64 = 256 << 20
)

type pullFinding struct {
	Kind   string
	Reason string
}

type pullViewReader interface {
	ReadView(context.Context) (publicationstate.SuppliedRepositoryView, error)
}

type pullRemote struct {
	Reader pullViewReader
	Entry  func(context.Context, publication.BlobReference) ([]byte, error)
	Close  func()
}

type pullRemoteFactory func(context.Context, *urfave.Command, pushSession, publicationstate.Binding) (pullRemote, error)

type pullApplySources struct {
	Paths         platform.Paths
	StateDir      string
	Configuration config.Config
	Token         config.Token
	Local         *service.PublicationLocalContext
	Settings      syncengine.SettingsBackend
}

type pullApplySourcesFactory func(context.Context, *urfave.Command, publicationstate.Binding) (pullApplySources, error)

func (sources pullApplySources) stateDir() string {
	if sources.StateDir != "" {
		return sources.StateDir
	}
	return sources.Paths.PublicationStateDir()
}

type pullApplyMaterial struct {
	Base           model.Snapshot
	Remote         model.Snapshot
	Payloads       [][]byte
	Form           publication.PayloadForm
	BaseForm       publication.PayloadForm
	Entries        []publication.PayloadEntry
	BaseEntries    []publication.PayloadEntry
	FileSetTargets []string
	Targets        []model.Target
	Record         []byte
	TargetID       string
	TargetRoot     model.FileRoot
	RecordCID      []byte
	Sequence       uint64
}

var (
	errPullApplySnapshotUnavailable = errors.New("the provider position holds no snapshot to apply")
	errPullApplySnapshotMoved       = errors.New("the provider position moved while the apply plan was composed")
)

type pullViewReasoner interface {
	Reason() string
}

func runPull(args []string, stdout, stderr io.Writer, openKeyring accountKeyringFactory, env func(string) string) int {
	code := 0
	command := newPullCommand(stdout, stderr, &code,
		productionPushSessionFactory(openKeyring, env), productionPullRemoteFactory(openKeyring, env),
		productionPullVaultFactory(openKeyring, env), productionPullApplySourcesFactory(env, manualGNOMESettings()),
		productionAccountDIDSource(openKeyring, env), env)
	arguments := append([]string{"dottie"}, args...)
	ctx := context.Background()
	if err := command.Run(ctx, arguments); err != nil && code == 0 {
		command.ExitErrHandler(ctx, command, err)
	}
	return code
}

func newPullCommand(
	stdout, stderr io.Writer,
	exitCode *int,
	sessions pushSessionFactory,
	remotes pullRemoteFactory,
	vaults pullVaultFactory,
	applySources pullApplySourcesFactory,
	dids accountDIDSource,
	env func(string) string,
) *urfave.Command {
	configure := func(command *urfave.Command) *urfave.Command {
		command.Suggest = false
		command.DefaultCommand = ""
		command.UseShortOptionHandling = false
		command.EnableShellCompletion = false
		command.ReadArgsFromStdin = false
		command.OnUsageError = func(_ context.Context, _ *urfave.Command, err error, _ bool) error {
			return urfave.Exit("usage: "+escapeField(err.Error()), 2)
		}
		return command
	}
	pull := configure(&urfave.Command{
		Name:                      "pull",
		DisableSliceFlagSeparator: true,
		Flags: []urfave.Flag{
			&urfave.StringFlag{Name: "vault", Usage: "vault fingerprint or local alias", OnlyOnce: true},
			&urfave.StringFlag{Name: "did", Usage: "signed-in account DID", OnlyOnce: true},
			&urfave.StringFlag{Name: "handle", Usage: "signed-in account handle", OnlyOnce: true},
			&urfave.StringFlag{Name: "confirm", Usage: "confirmation printed by an earlier apply plan", OnlyOnce: true},
			&urfave.BoolFlag{
				Name:     "non-interactive",
				Usage:    "run the whole pull this invocation prepared: adopt, apply and accept, without a token to re-enter",
				OnlyOnce: true,
			},
			&urfave.StringSliceFlag{
				Name: "settings", Usage: "GNOME target and categories to adopt, id=CATEGORY[,CATEGORY] or id=@PRESET",
			},
		},
		Action: func(ctx context.Context, command *urfave.Command) error {
			return runPullCommand(ctx, command, sessions, remotes, vaults, applySources, dids, env)
		},
	})
	root := configure(
		&urfave.Command{Name: "dottie", Commands: []*urfave.Command{pull}, Writer: stdout, ErrWriter: stderr},
	)
	root.ExitErrHandler = func(_ context.Context, command *urfave.Command, err error) {
		code := 1
		if exitError, ok := errors.AsType[urfave.ExitCoder](err); ok {
			code = exitError.ExitCode()
		}
		if code != 2 && code != 3 && code != 4 {
			code = 1
		}
		if message := escapeErrorMessage(err.Error()); message != "" {
			fmt.Fprintf(command.ErrWriter, "dottie: %s\n", message)
		}
		*exitCode = code
	}
	return root
}

func runPullCommand(
	ctx context.Context,
	command *urfave.Command,
	sessions pushSessionFactory,
	remotes pullRemoteFactory,
	vaults pullVaultFactory,
	applySources pullApplySourcesFactory,
	dids accountDIDSource,
	env func(string) string,
) error {
	if command.NArg() != 0 {
		return usageExit("pull takes no positional arguments")
	}
	if command.IsSet("non-interactive") && command.IsSet("confirm") {
		return usageExit("pull accepts --confirm or --non-interactive, not both")
	}
	nonInteractive := command.Bool("non-interactive")
	origin, err := resolveAccountDID(ctx, command, dids)
	if err != nil {
		return accountDIDRefusal("pull", err)
	}
	if err := writeResolvedAccount(command, origin); err != nil {
		return err
	}
	var confirmation [32]byte
	if command.IsSet("confirm") {
		decoded, err := decodeFixedHex(command.String("confirm"), 32)
		if err != nil {
			return usageExit("--confirm must be the 32-byte hexadecimal confirmation printed by dottie pull")
		}
		copy(confirmation[:], decoded)
	}
	did, err := syntax.ParseDID(command.String("did"))
	if err != nil {
		return usageExit("--did must be a valid account DID")
	}
	settings, err := parsePullSettings(command.StringSlice("settings"))
	if err != nil {
		return err
	}
	settings, err = resolvePullSettingsPresets(settings)
	if err != nil {
		return err
	}
	paths, err := platform.Resolve(env)
	if err != nil {
		return urfave.Exit("pull refused: the local publication state location is unavailable", 3)
	}
	selector := vaultSelector{}
	if command.IsSet("vault") {
		parsed, parseErr := parseVaultSelector(command.String("vault"))
		if parseErr != nil {
			return usageExit("--vault must be a 32-byte hexadecimal identifier or a lowercase alias")
		}
		selector = parsed
	}
	session, err := sessions(ctx, command)
	if err != nil {
		return urfave.Exit("pull refused: account session is unavailable", 3)
	}
	if err := session.Session.RequirePublicationScopes(); err != nil {
		return urfave.Exit(pullScopeRefusal(err, did.String()), 3)
	}
	if session.Session.DID != did.String() {
		return urfave.Exit(
			"pull refused: the authorized account differs from the --did publication binding; account "+escapeField(
				did.String(),
			)+" is unchanged",
			3,
		)
	}
	vault, err := resolvePublicationVault(ctx, command, "pull", vaults, session, selector, paths)
	if err != nil {
		return err
	}
	if err := writeResolvedVault(command, vault); err != nil {
		return err
	}
	if nonInteractive && vault.Origin == pullVaultFromPublishedAlias {
		return urfave.Exit(
			"pull refused: --non-interactive will not act on a vault chosen by a published alias ("+
				escapeField(vault.Alias)+"); pass the 32-byte fingerprint, or record the alias locally with "+
				"dottie account bootstrap --alias; nothing was changed",
			3,
		)
	}
	binding := publicationstate.Binding{
		AccountDID: did.String(), Backend: publicationstate.BackendPublicRepo,
		Repository: "at://" + did.String(), Vault: vault.Vault,
		KeyLayout: vault.KeyLayout,
	}
	workDirectory := vault.Directory
	installDirectory := ""
	if !vault.Bound {
		workDirectory, err = provisionalPullDirectory(paths, binding)
		if err != nil {
			return pullProvisionRefusal(command, err)
		}
		installDirectory, err = pullInstallDirectory(paths, vault.Vault, vault.Directory)
		if err != nil {
			return pullProvisionRefusal(command, err)
		}
	}
	var remote pullRemote
	var view publicationstate.SuppliedRepositoryView
	var inspection publicationstate.Inspection
	if vault.Bound {
		store, err := openPublicationPositionStore(vault.Directory, binding)
		if err != nil {
			return pullProvisionRefusal(command, err)
		}
		if err := store.Close(); err != nil {
			return pullProvisionRefusal(command, err)
		}
		inspection, err = publicationstate.Inspect(ctx, vault.Directory, binding)
		if err != nil {
			writeRebuildRequiredHint(command, err, vault.Directory)
			return pullUnreadableExit(command, pullStoreReason(err))
		}
	} else {
		inspection, err = publicationstate.Inspect(ctx, workDirectory, binding)
		if err != nil && !publicationPositionAbsent(err) {
			remote.Close()
			return pullUnreadableExit(command, pullStoreReason(err))
		}
		if err != nil {
			inspection = publicationstate.Inspection{}
		}
	}
	remote, err = remotes(ctx, command, session, binding)
	if err != nil {
		return urfave.Exit(pullRemoteFailure(err), 3)
	}
	view, err = remote.Reader.ReadView(ctx)
	if err != nil {
		remote.Close()
		return pullViewFailure(command, err)
	}
	defer remote.Close()
	finding := pullFinding{Kind: pullFindingFirstUse}
	if inspection.Present {
		finding = comparePullPosition(inspection.Floor, view)
	} else if len(view.Snapshots) == 0 {
		finding = pullFinding{Kind: pullFindingAbsent}
	}
	if finding.Kind == pullFindingUnreadable {
		return pullFindingExit(command, finding)
	}
	if err := writeCommandOutput(command, renderPullFinding(finding)); err != nil {
		return err
	}
	if finding.Kind == pullFindingAbsent {
		return nil
	}
	if installDirectory != "" && inspection.Present && finding.Kind == pullFindingMatches {
		if err := installPullBinding(pullApplyPlanRequest{
			Binding: binding, InstallDirectory: installDirectory,
		}, workDirectory); err != nil {
			if errors.Is(err, publicationstate.ErrProvisionalInstalledUndurable) {
				return urfave.Exit(
					"pull installed the local binding but could not confirm its durability; the installed store was kept",
					4,
				)
			}
			return urfave.Exit(
				"pull accepted the position but could not install the local binding; the provisional store was kept",
				4,
			)
		}
		return nil
	}
	planRequest := pullApplyPlanRequest{
		Command: command, Binding: binding, Vault: vault.Vault, Directory: workDirectory,
		InstallDirectory: installDirectory,
		Floor:            inspection.Floor, Present: inspection.Present, Bound: vault.Bound,
		View: view, Remote: remote, Confirmation: confirmation, Confirmed: command.IsSet("confirm"),
		NonInteractive: nonInteractive,
		AcceptPosition: !inspection.Present || finding.Kind == pullFindingDiverges,
		Settings:       settings,
	}
	return runPullApply(ctx, planRequest, applySources)
}

func comparePullPosition(floor publicationstate.Floor, view publicationstate.SuppliedRepositoryView) pullFinding {
	if len(view.Snapshots) == 0 {
		return pullFinding{Kind: pullFindingAbsent}
	}
	terminal := view.Snapshots[len(view.Snapshots)-1]
	recordCID, err := publication.RecordCID(terminal.Raw)
	if err != nil {
		return pullFinding{Kind: pullFindingUnreadable, Reason: pullReasonRecord}
	}
	if !bytes.Equal(recordCID, floor.RecordCID) {
		return pullFinding{Kind: pullFindingDiverges, Reason: pullDivergenceRecordCID}
	}
	record, err := publication.DecodeSnapshot(terminal.Raw)
	if err != nil {
		return pullFinding{Kind: pullFindingUnreadable, Reason: pullReasonRecord}
	}
	if !service.PublicationFloorMatchesRecord(floor, record) {
		return pullFinding{Kind: pullFindingDiverges, Reason: pullDivergencePayloadForm}
	}
	return pullFinding{Kind: pullFindingMatches}
}

func renderPullFinding(finding pullFinding) string {
	if finding.Reason == "" {
		return "pull: " + finding.Kind + "\n"
	}
	return "pull: " + finding.Kind + " (" + escapeField(finding.Reason) + ")\n"
}

func pullFindingExit(command *urfave.Command, finding pullFinding) error {
	if err := writeCommandOutput(command, renderPullFinding(finding)); err != nil {
		return err
	}
	switch finding.Kind {
	case pullFindingMatches, pullFindingAbsent, pullFindingDiverges:
		return nil
	}
	return urfave.Exit("pull is inspection-only: the accepted position cannot be compared; nothing was changed", 3)
}

func pullUnreadableExit(command *urfave.Command, reason string) error {
	return unreadablePositionExit(command, "pull", reason)
}

func provisionalPullDirectory(paths platform.Paths, binding publicationstate.Binding) (string, error) {
	root := paths.PublicationPendingDir()
	if err := provisionPublicationStoreDirectory(root); err != nil {
		return "", err
	}
	return publicationstate.ProvisionalDirectory(root, binding)
}

func pullInstallDirectory(paths platform.Paths, vault [32]byte, directory string) (string, error) {
	if directory == "" {
		return "", errors.New("the publication install directory is unavailable")
	}
	if _, err := os.Lstat(directory); errors.Is(err, os.ErrNotExist) {
		return directory, nil
	} else if err != nil {
		return "", err
	}
	child := paths.PublicationStateDirFor(vault)
	if _, err := os.Lstat(child); err == nil {
		return "", errPublicationStoreName
	} else if !errors.Is(err, os.ErrNotExist) {
		return "", err
	}
	return child, nil
}

func installPullBinding(input pullApplyPlanRequest, source string) error {
	if input.InstallDirectory == "" {
		return nil
	}
	if err := os.MkdirAll(filepath.Dir(input.InstallDirectory), 0o700); err != nil {
		return err
	}
	return publicationstate.InstallProvisional(source, input.InstallDirectory, input.Binding)
}

func pullProvisionRefusal(command *urfave.Command, err error) error {
	reason := pullReasonPosition
	switch {
	case errors.Is(err, errPublicationStoreUnsafe):
		reason = pullReasonStoreUnsafe
	case errors.Is(err, errPublicationStoreCreation):
		reason = pullReasonIO
	case errors.Is(err, errPublicationStoreName), errors.Is(err, errContestedVault):
		reason = pullReasonPosition
	case errors.Is(err, errPublicationStateResidue):
		reason = pullReasonPosition
	default:
		var storeFailure publicationStoreFailure
		if errors.As(err, &storeFailure) {
			reason = string(storeFailure.Reason())
		}
	}
	if writeErr := writeCommandOutput(
		command,
		renderPullFinding(pullFinding{Kind: pullFindingUnreadable, Reason: reason}),
	); writeErr != nil {
		return writeErr
	}
	return urfave.Exit(
		"pull refused: the local position store is unusable and was neither created nor repaired; nothing was changed",
		3,
	)
}

func pullViewFailure(command *urfave.Command, err error) error {
	finding := pullFinding{Kind: pullFindingUnreadable, Reason: pullReasonView}
	var reasoned pullViewReasoner
	if errors.As(err, &reasoned) {
		finding.Reason = reasoned.Reason()
	}
	if writeErr := writeCommandOutput(command, renderPullFinding(finding)); writeErr != nil {
		return writeErr
	}
	if errors.Is(err, atproto.ErrAmbiguousTransport) || errors.Is(err, atproto.ErrRevisionMoving) {
		return urfave.Exit("pull is indeterminate: the provider position read did not resolve; re-run dottie pull", 4)
	}
	return urfave.Exit("pull refused: the provider position cannot be read or validated; nothing was changed", 3)
}

func pullStoreReason(err error) string {
	var storeFailure publicationStoreFailure
	if errors.As(err, &storeFailure) {
		return string(storeFailure.Reason())
	}
	return pullReasonPosition
}

type publicationStageRefusal interface {
	Stage() string
	Reason() string
}

type publicationConflictRefusal interface {
	Conflicts() []service.PublicationApplyConflict
}

func writePublicationApplyConflicts(command *urfave.Command, err error) {
	var refusal publicationConflictRefusal
	if !errors.As(err, &refusal) {
		return
	}
	conflicts := refusal.Conflicts()
	if len(conflicts) == 0 {
		return
	}
	shown := conflicts
	if len(shown) > publicationApplyConflictLimit {
		shown = shown[:publicationApplyConflictLimit]
	}
	writer := command.Root().ErrWriter
	for _, conflict := range shown {
		fmt.Fprintf(
			writer,
			"  %s  %s  %s\n",
			escapeField(conflict.TargetID),
			escapeField(conflict.Path),
			escapeField(conflict.Shape),
		)
	}
	if remaining := len(conflicts) - len(shown); remaining > 0 {
		fmt.Fprintf(writer, "  and %d more conflicting entries\n", remaining)
	}
}

type pullApplyPlanRequest struct {
	Command          *urfave.Command
	Binding          publicationstate.Binding
	Vault            [32]byte
	Directory        string
	Floor            publicationstate.Floor
	Present          bool
	Bound            bool
	View             publicationstate.SuppliedRepositoryView
	Remote           pullRemote
	Confirmation     [32]byte
	Confirmed        bool
	NonInteractive   bool
	InstallDirectory string
	RemoteOnly       bool
	AcceptPosition   bool
	Label            string
	Settings         []pullSettingsSelection
}

type pullSettingsSelection struct {
	TargetID   string
	Categories []string
	Preset     string
}

func (input pullApplyPlanRequest) label() string {
	if input.Label == "" {
		return "pull"
	}
	return input.Label
}

type pullApplyPreparation struct {
	Sources         pullApplySources
	Request         service.PublicationApplyRequest
	Material        pullApplyMaterial
	Plan            service.PublicationApplyPlan
	SettingsRequest service.PublicationSettingsRequest
	SettingsPlan    service.PublicationSettingsPlan
	Observation     publicationstate.Observation
	Staged          service.PublicationAcceptProposal
	Adoption        *pullApplyTargetAdoption
	Token           [32]byte
	AcceptOnly      bool
	AdoptionPending bool
	Adopted         bool
	Skipped         []string
}

type pullApplyTargetAdoption struct {
	ConfigToken config.Token
	Targets     []config.Target
}

func (preparation pullApplyPreparation) applies() bool {
	if preparation.AcceptOnly {
		return false
	}
	if preparation.Staged.StateToken != ([32]byte{}) {
		return true
	}
	return preparation.Plan.Changes != 0 || preparation.SettingsPlan.Changes != 0
}

func preparePullApply(
	ctx context.Context,
	input pullApplyPlanRequest,
	applySources pullApplySourcesFactory,
) (pullApplyPreparation, error) {
	sources, err := applySources(ctx, input.Command, input.Binding)
	if err != nil {
		return pullApplyPreparation{}, urfave.Exit(
			input.label()+" refused: the local configuration cannot be opened for apply; nothing was changed",
			3,
		)
	}
	if input.Directory != "" {
		sources.StateDir = input.Directory
	}
	preparation := pullApplyPreparation{Sources: sources}
	if len(sources.Configuration.Targets) == 0 && input.Present {
		return preparation, pullLiveJournalRefusal(input, sources)
	}
	material, err := pullApplySnapshots(ctx, input.Remote, input.View, input.Floor, input.Present)
	if err != nil {
		return pullApplyPreparation{}, pullApplyRemoteFailure(input.label(), err)
	}
	if err := pullPublishedDescriptorRefusal(input, sources.Configuration, material); err != nil {
		return pullApplyPreparation{}, err
	}
	configuration, adoption, skipped, err := pullApplyAdoption(sources, material, input)
	if err != nil {
		return pullApplyPreparation{}, err
	}
	if !input.Bound && input.Confirmed && adoption == nil {
		if _, err := publicationstate.Inspect(ctx, input.Directory, input.Binding); err != nil {
			return pullApplyPreparation{}, urfave.Exit(
				input.label()+" refused: a confirmation cannot be verified for a vault with no local binding; run it without --confirm to review and provision the vault; nothing was changed",
				3,
			)
		}
	}
	if err := pullSettingsApplyRefusal(input, configuration, material, sources); err != nil {
		return pullApplyPreparation{}, err
	}
	preparation.Skipped = skipped
	if adoption != nil {
		preparation.Adoption = adoption
		if !input.NonInteractive {
			token := pullAdoptionConfirmationToken(
				input.Binding, input.Floor.Revision, input.Present, material.RecordCID, material.Sequence, adoption,
			)
			if !input.Confirmed || input.Confirmation != token {
				preparation.AdoptionPending = true
				preparation.Token = token
				return preparation, nil
			}
			preparation.Adopted = true
		}
	}
	preparation.Sources.Configuration = configuration
	if len(configuration.Targets) == 0 {
		if len(skipped) != 0 {
			_ = writeCommandOutput(input.Command, renderPullSkipped(skipped))
		}
		reason := input.label() +
			" refused: no target is configured and the published position names none to adopt; " +
			"run dottie targets add or pass --settings; nothing was changed"
		if live, liveErr := publicationstate.LiveJournalRows(
			sources.stateDir(),
		); liveErr == nil &&
			live > 0 {
			reason += "; an interrupted apply is still recorded there and needs a configured target to resolve it"
		}
		return pullApplyPreparation{}, urfave.Exit(reason, 3)
	}
	if sources.Local == nil {
		return pullApplyPreparation{}, urfave.Exit(
			input.label()+" refused: the local publication context is not available for apply; nothing was changed",
			3,
		)
	}
	roots, err := pullApplyRoots(configuration, sources.Paths)
	if err != nil {
		if adoption != nil {
			return pullApplyPreparation{}, urfave.Exit(
				input.label()+" refused: the published target root "+escapeField(
					pullAdoptionSelector(adoption),
				)+" does not exist or cannot be resolved; create it and re-run; nothing was changed",
				3,
			)
		}
		return pullApplyPreparation{}, urfave.Exit(
			input.label()+" refused: a selected filesystem target cannot be resolved for apply; nothing was changed",
			3,
		)
	}
	if material.Form == publication.PayloadFormFileSet {
		target, portable, err := service.FileSetPublicationTarget(configuration)
		if err != nil {
			return pullApplyPreparation{}, urfave.Exit(
				input.label()+" refused: a file-set publication requires the sole local files target; nothing was changed",
				3,
			)
		}
		material.TargetID = target.ID
		material.TargetRoot = *portable.Root
		material.FileSetTargets = []string{target.ID}
		if input.NonInteractive {
			if reason, mismatched := pullFileSetTargetMismatch(material, portable); mismatched {
				return pullApplyPreparation{}, urfave.Exit(
					input.label()+" refused: "+reason+
						"; re-adopt the target at the published path; no target, file, setting or floor changed",
					3,
				)
			}
		}
		material.Remote, err = service.ProjectFileSetSnapshot(portable, material.Entries)
		if err != nil {
			return pullApplyPreparation{}, urfave.Exit(
				input.label()+" refused: the file-set publication entries cannot be projected onto the local target; nothing was changed",
				3,
			)
		}
		if input.Present {
			baseEntries, ok, err := pullProjectionBaseEntries(material)
			if err != nil {
				return pullApplyPreparation{}, err
			}
			material.Base = model.Snapshot{}
			if ok {
				material.Base, err = service.ProjectFileSetSnapshot(portable, baseEntries)
				if err != nil {
					return pullApplyPreparation{}, urfave.Exit(
						input.label()+" refused: the accepted file-set position cannot be projected onto the local target; nothing was changed",
						3,
					)
				}
			}
		}
	} else if len(material.Targets) == 1 && material.Targets[0].Source == model.SourceFiles &&
		material.Targets[0].Root != nil {
		material.TargetID = material.Targets[0].ID
		material.TargetRoot = *material.Targets[0].Root
	}
	preparation.Skipped = append(preparation.Skipped, pullSkippedUnpublishedTargets(configuration, material)...)
	slices.Sort(preparation.Skipped)
	configurationToken := sources.Token
	request := service.PublicationApplyRequest{
		Vault: input.Vault, FloorRevision: input.Floor.Revision,
		Configuration: configuration, BaseSnapshot: material.Base, RemoteSnapshot: material.Remote,
		Roots: roots, Local: sources.Local, ApplyRemoteOnly: input.RemoteOnly,
		FileSetTargets: material.FileSetTargets,
	}
	plan, err := service.PlanPublicationApply(ctx, request)
	if err != nil {
		return pullApplyPreparation{}, pullApplyRefusal(input.Command, input.label(), err)
	}
	preparation.Request = request
	preparation.Material = material
	preparation.Plan = plan
	settingsRequest := service.PublicationSettingsRequest{
		Vault: input.Vault, FloorRevision: input.Floor.Revision, Configuration: configuration,
		Record: material.Record, RecordCID: material.RecordCID, Backend: sources.Settings,
	}
	settingsPlan := service.PublicationSettingsPlan{}
	settingsTargets, err := service.PublicationSettingsTargets(material.Record, configuration)
	if err != nil {
		return pullApplyPreparation{}, urfave.Exit(
			input.label()+" refused: the published settings cannot be read; nothing was changed", 3,
		)
	}
	if len(settingsTargets) != 0 {
		if sources.Settings == nil {
			return pullApplyPreparation{}, urfave.Exit(
				input.label()+" refused: the published position names a settings target and this build cannot apply settings; nothing was changed",
				3,
			)
		}
		settingsPlan, err = service.PlanPublicationSettings(ctx, settingsRequest)
		if err != nil {
			return pullApplyPreparation{}, urfave.Exit(
				input.label()+" refused: the published settings cannot be applied; nothing was changed", 3,
			)
		}
	}
	observation := pullApplyObservation(input.View)
	if input.NonInteractive {
		preparation.SettingsRequest = settingsRequest
		preparation.SettingsPlan = settingsPlan
		preparation.Observation = observation
		preparation.AcceptOnly = plan.Changes == 0 && settingsPlan.Changes == 0 && input.AcceptPosition
		return preparation, nil
	}
	if !input.Present {
		store, err := openPublicationPositionStore(sources.stateDir(), input.Binding)
		if err != nil {
			return pullApplyPreparation{}, urfave.Exit(
				input.label()+" refused: the local publication position store cannot be created; nothing was changed",
				3,
			)
		}
		if err := store.Close(); err != nil {
			return pullApplyPreparation{}, urfave.Exit(
				input.label()+" refused: the local publication position store cannot be closed; nothing was changed",
				3,
			)
		}
	}
	if preparation.Adopted {
		if _, err := service.StagePublicationAccept(ctx, service.PublicationAcceptStageRequest{
			Directory: sources.stateDir(), Binding: input.Binding,
			FloorRevision: input.Floor.Revision, Observation: observation,
			Payloads: material.Payloads, Entries: material.Entries,
		}); err != nil {
			return pullApplyPreparation{}, pullAcceptStagingFailure(input.label(), err)
		}
		committed, err := commitPullAdoption(ctx, sources.Paths, adoption)
		if err != nil {
			return pullApplyPreparation{}, err
		}
		configuration = committed.Config
		configurationToken = committed.Token
		preparation.Sources.Configuration = configuration
		request.Configuration = configuration
		settingsRequest.Configuration = configuration
		preparation.Request = request
	}
	preparation.SettingsRequest = settingsRequest
	preparation.SettingsPlan = settingsPlan
	if plan.Changes == 0 && settingsPlan.Changes == 0 {
		if !input.AcceptPosition {
			return preparation, nil
		}
		staged, err := service.StagePublicationAccept(ctx, service.PublicationAcceptStageRequest{
			Directory: sources.stateDir(), Binding: input.Binding,
			FloorRevision: input.Floor.Revision, Observation: observation,
			Payloads: material.Payloads, Entries: material.Entries,
		})
		if err != nil {
			return pullApplyPreparation{}, pullAcceptPositionStagingFailure(
				input.label(),
				preparation.Adopted,
				err,
			)
		}
		preparation.Observation = observation
		preparation.Staged = staged
		preparation.AcceptOnly = true
		preparation.Token = pullAcceptPositionConfirmationToken(
			input.Binding,
			input.Floor.Revision,
			input.Present,
			material.RecordCID,
			material.Sequence,
			staged.ObservationDigest,
			pullApplyTargetBinding{
				TargetID: material.TargetID, Root: material.TargetRoot,
				Configuration:     configurationToken,
				SelectionRevision: configuration.SelectionRevision,
				ApprovalRevision:  configuration.ApprovalRevision,
			},
		)
		return preparation, nil
	}
	staged, err := service.StagePublicationAccept(ctx, service.PublicationAcceptStageRequest{
		Directory: sources.stateDir(), Binding: input.Binding,
		FloorRevision: input.Floor.Revision, Observation: observation,
		Payloads: material.Payloads, Entries: material.Entries,
	})
	if err != nil {
		return pullApplyPreparation{}, pullAcceptStagingFailure(input.label(), err)
	}
	preparation.Observation = observation
	preparation.Staged = staged
	preparation.Token = pullApplyConfirmationToken(
		input.Binding,
		pullApplyCombinedPlanDigest(plan.Digest, settingsPlan.Digest),
		staged.StateToken,
		staged.ObservationDigest,
		pullApplyTargetBinding{
			TargetID: material.TargetID, Root: material.TargetRoot,
			Configuration:     configurationToken,
			SelectionRevision: configuration.SelectionRevision,
			ApprovalRevision:  configuration.ApprovalRevision,
		},
	)
	return preparation, nil
}

func applyPullPreparation(
	ctx context.Context,
	input pullApplyPlanRequest,
	preparation pullApplyPreparation,
	output string,
) (string, error) {
	current, err := publicationstate.Inspect(ctx, preparation.Sources.stateDir(), input.Binding)
	if err != nil || current.Present != input.Present || current.Floor.Revision != input.Floor.Revision {
		return output, urfave.Exit(
			input.label()+" refused: the accepted floor changed after the apply plan was prepared; re-run dottie "+input.label(),
			3,
		)
	}
	journal, err := publicationstate.OpenJournal(preparation.Sources.stateDir())
	if err != nil {
		writeRebuildRequiredHint(input.Command, err, preparation.Sources.stateDir())
		return output, urfave.Exit(
			input.label()+" refused: the apply journal cannot be opened ("+escapeField(
				pullStoreReason(err),
			)+"); nothing was changed",
			3,
		)
	}
	defer func() { _ = journal.Close() }()
	request := preparation.Request
	request.Journal = journal
	request.ExpectedPlan = preparation.Plan.Digest
	request.Settings = preparation.Sources.Settings
	report, applyErr := service.ApplyPublication(ctx, request)
	if applyErr != nil {
		return output, pullApplyFailure(input.Command, input.label(), output, applyErr)
	}
	output += renderPullApplyReport(report)
	if len(preparation.SettingsPlan.Operations) != 0 {
		settingsRequest := preparation.SettingsRequest
		settingsRequest.Journal = journal
		settingsRequest.ExpectedPlan = preparation.SettingsPlan.Digest
		settingsReport, settingsErr := service.ApplyPublicationSettings(ctx, settingsRequest)
		if settingsErr != nil {
			return output, urfave.Exit(
				input.label()+" applied files but the published settings could not be applied; the floor was not advanced",
				4,
			)
		}
		output += renderPullSettingsReport(settingsReport)
	}
	accepted, acceptErr := service.AcceptPublication(ctx, service.PublicationAcceptRequest{
		Directory: preparation.Sources.stateDir(), Binding: input.Binding,
		Mode: preparation.Staged.Mode, FloorRevision: input.Floor.Revision,
		StateToken: preparation.Staged.StateToken, Confirmation: preparation.Staged.Confirmation,
		Observation: preparation.Observation,
		Payloads:    preparation.Material.Payloads, Entries: preparation.Material.Entries,
	})
	if acceptErr != nil {
		return output, pullAcceptFailure(input.Command, input.label(), output, acceptErr)
	}
	output += fmt.Sprintf(
		"floor: revision=%d generation=%d sequence=%d\n",
		accepted.Revision,
		accepted.Generation,
		accepted.Sequence,
	)
	if err := journal.Close(); err != nil {
		return output, urfave.Exit(
			input.label()+" accepted the position but the apply journal could not be closed; the provisional store was kept",
			4,
		)
	}
	if err := installPullBinding(input, preparation.Sources.stateDir()); err != nil {
		if errors.Is(err, publicationstate.ErrProvisionalInstalledUndurable) {
			return output, urfave.Exit(
				input.label()+" installed the local binding but could not confirm its durability; the installed store was kept",
				4,
			)
		}
		return output, urfave.Exit(
			input.label()+" accepted the position but could not install the local binding; the provisional store was kept",
			4,
		)
	}
	return output, nil
}

func runPullApply(ctx context.Context, input pullApplyPlanRequest, applySources pullApplySourcesFactory) error {
	preparation, err := preparePullApply(ctx, input, applySources)
	if err != nil {
		return err
	}
	if input.NonInteractive {
		return runPullNonInteractive(ctx, input, preparation)
	}
	if preparation.AdoptionPending {
		output := renderPullSkipped(preparation.Skipped)
		output += renderPullApplyAdoption(preparation.Adoption)
		output += fmt.Sprintf("confirmation: %x\n", preparation.Token)
		output += fmt.Sprintf(
			"pull: adoption only; nothing local was read or changed; repeat with --confirm %x\n",
			preparation.Token,
		)
		return writeCommandOutput(input.Command, output)
	}
	if preparation.Adopted {
		return writePullAdoptionRun(input, preparation)
	}
	if len(preparation.Sources.Configuration.Targets) == 0 {
		return pullLiveJournalRefusal(input, preparation.Sources)
	}
	if preparation.AcceptOnly {
		return runPullAcceptPosition(ctx, input, preparation)
	}
	if !preparation.applies() {
		if len(preparation.Skipped) != 0 {
			return writeCommandOutput(input.Command, renderPullSkipped(preparation.Skipped))
		}
		return nil
	}
	output := renderPullSkipped(preparation.Skipped) + renderPullApplyPlan(preparation.Plan)
	output += renderPullSettingsPlan(preparation.SettingsPlan)
	output += fmt.Sprintf("confirmation: %x\n", preparation.Token)
	if !input.Confirmed {
		output += fmt.Sprintf("pull: plan only; nothing was applied; repeat with --confirm %x\n", preparation.Token)
		return writeCommandOutput(input.Command, output)
	}
	if preparation.Token != input.Confirmation {
		if writeErr := writeCommandOutput(input.Command, output); writeErr != nil {
			return writeErr
		}
		return urfave.Exit(
			input.label()+" refused: the reviewed apply plan is stale or bound to a different vault; nothing was changed",
			3,
		)
	}
	output, err = applyPullPreparation(ctx, input, preparation, output)
	if err != nil {
		return err
	}
	if err := writeCommandOutput(input.Command, output); err != nil {
		return urfave.Exit(input.label()+" applied changes but its result could not be written", 4)
	}
	return nil
}

func pullFileSetTargetMismatch(material pullApplyMaterial, portable model.Target) (string, bool) {
	published, ok := pullPublishedTarget(material.Targets, portable.ID, model.SourceFiles)
	if !ok {
		return "the published position names no files target " + escapeField(portable.ID), true
	}
	if published.Root == nil || portable.Root == nil {
		return "", false
	}
	if published.Root.Base == portable.Root.Base && published.Root.Path == portable.Root.Path &&
		published.Root.Kind == portable.Root.Kind {
		return "", false
	}
	return "the published target " + escapeField(portable.ID) + " is " +
		escapeField(pullPortableSelector(*published.Root)) + " and this machine configures it at " +
		escapeField(pullPortableSelector(*portable.Root)), true
}

func writePullAdoptionRun(input pullApplyPlanRequest, preparation pullApplyPreparation) error {
	output := renderPullSkipped(preparation.Skipped)
	output += renderPullApplyAdoptionCreated(preparation.Adoption)
	switch {
	case preparation.AcceptOnly:
		output += renderPullAcceptPosition(preparation.Plan, preparation.Material)
		output += fmt.Sprintf("confirmation: %x\n", preparation.Token)
		output += fmt.Sprintf(
			"pull: acceptance only; nothing was applied; repeat with --confirm %x\n",
			preparation.Token,
		)
	case preparation.applies():
		output += renderPullApplyPlan(preparation.Plan)
		output += renderPullSettingsPlan(preparation.SettingsPlan)
		output += fmt.Sprintf("confirmation: %x\n", preparation.Token)
		output += fmt.Sprintf("pull: plan only; nothing was applied; repeat with --confirm %x\n", preparation.Token)
	default:
		output += "pull: matches; the target is now configured; nothing else was changed\n"
	}
	return writeCommandOutput(input.Command, output)
}

func runPullAcceptPosition(ctx context.Context, input pullApplyPlanRequest, preparation pullApplyPreparation) error {
	output := renderPullSkipped(preparation.Skipped)
	output += renderPullAcceptPosition(preparation.Plan, preparation.Material)
	output += fmt.Sprintf("confirmation: %x\n", preparation.Token)
	if !input.Confirmed {
		output += fmt.Sprintf(
			"pull: acceptance only; nothing was applied; repeat with --confirm %x\n",
			preparation.Token,
		)
		return writeCommandOutput(input.Command, output)
	}
	if preparation.Token != input.Confirmation {
		if writeErr := writeCommandOutput(input.Command, output); writeErr != nil {
			return writeErr
		}
		return urfave.Exit(
			"pull refused: the reviewed acceptance is stale or bound to a different observation; nothing was changed",
			3,
		)
	}
	output, err := acceptPullPosition(ctx, input, preparation, output)
	if err != nil {
		return err
	}
	if err := writeCommandOutput(input.Command, output); err != nil {
		return urfave.Exit("pull accepted the position but its result could not be written", 4)
	}
	return nil
}

func acceptPullPosition(
	ctx context.Context,
	input pullApplyPlanRequest,
	preparation pullApplyPreparation,
	output string,
) (string, error) {
	guard, err := openPullApplyJournalGuard(
		ctx, input.Command, preparation.Sources.stateDir(), "pull",
	)
	if err != nil {
		return output, err
	}
	defer guard.Close()
	if _, err := guard.resolve(ctx, "pull", input.Floor.Revision, preparation.Sources.Settings); err != nil {
		return output, err
	}
	current, err := publicationstate.Inspect(ctx, preparation.Sources.stateDir(), input.Binding)
	if err != nil || current.Present != input.Present || current.Floor.Revision != input.Floor.Revision {
		return output, urfave.Exit(
			"pull refused: the accepted floor changed after the acceptance was prepared; re-run dottie pull",
			3,
		)
	}
	accepted, acceptErr := service.AcceptPublication(ctx, service.PublicationAcceptRequest{
		Directory: preparation.Sources.stateDir(), Binding: input.Binding,
		Mode: preparation.Staged.Mode, FloorRevision: input.Floor.Revision,
		StateToken: preparation.Staged.StateToken, Confirmation: preparation.Staged.Confirmation,
		Observation: preparation.Observation,
		Payloads:    preparation.Material.Payloads, Entries: preparation.Material.Entries,
	})
	if acceptErr != nil {
		return output, pullAcceptPositionFailure(input.Command, output, acceptErr)
	}
	output += fmt.Sprintf(
		"floor: revision=%d generation=%d sequence=%d\n",
		accepted.Revision,
		accepted.Generation,
		accepted.Sequence,
	)
	if err := installPullBinding(input, preparation.Sources.stateDir()); err != nil {
		if errors.Is(err, publicationstate.ErrProvisionalInstalledUndurable) {
			return output, urfave.Exit(
				input.label()+" installed the local binding but could not confirm its durability; the installed store was kept",
				4,
			)
		}
		return output, urfave.Exit(
			input.label()+" accepted the position but could not install the local binding; the provisional store was kept",
			4,
		)
	}
	return output, nil
}

func pullApplyRoots(configuration config.Config, paths platform.Paths) (map[string]string, error) {
	roots := make(map[string]string, len(configuration.Targets))
	for _, target := range configuration.Targets {
		if target.Source != model.SourceFiles || target.Root == nil {
			continue
		}
		resolved, err := target.ResolvedPath(paths)
		if err != nil {
			return nil, err
		}
		canonical, err := platform.RealPath(resolved)
		if err != nil {
			return nil, err
		}
		roots[target.ID] = canonical
	}
	return roots, nil
}

func pullApplySnapshots(
	ctx context.Context,
	remote pullRemote,
	view publicationstate.SuppliedRepositoryView,
	floor publicationstate.Floor,
	present bool,
) (pullApplyMaterial, error) {
	if len(view.Snapshots) == 0 {
		return pullApplyMaterial{}, errPullApplySnapshotUnavailable
	}
	terminalBlock := view.Snapshots[len(view.Snapshots)-1]
	terminal, err := publication.DecodeSnapshot(terminalBlock.Raw)
	if err != nil {
		return pullApplyMaterial{}, errPullApplySnapshotUnavailable
	}
	recordCID, err := publication.RecordCID(terminalBlock.Raw)
	if err != nil {
		return pullApplyMaterial{}, errPullApplySnapshotUnavailable
	}
	payload, payloads, err := pullApplyResolvedPayload(ctx, remote, terminal)
	if err != nil {
		return pullApplyMaterial{}, err
	}
	targets := payload.Snapshot.Targets
	if !present {
		return pullApplyMaterial{
			Base:           model.Snapshot{Version: model.SnapshotVersion},
			Remote:         payload.Snapshot,
			Payloads:       payloads,
			Form:           payload.Form,
			BaseForm:       publication.PayloadFormPacked,
			Entries:        payload.Entries,
			FileSetTargets: pullApplyEntriesTargets(terminal),
			Targets:        targets,
			Record:         bytes.Clone(terminalBlock.Raw),
			RecordCID:      recordCID,
			Sequence:       terminal.PublicationSeq,
		}, nil
	}
	if floor.Sequence >= uint64(len(view.Snapshots)) {
		return pullApplyMaterial{}, errPullApplySnapshotMoved
	}
	block := view.Snapshots[floor.Sequence]
	baseRecord, err := publication.DecodeSnapshot(block.Raw)
	if err != nil {
		return pullApplyMaterial{}, errPullApplySnapshotUnavailable
	}
	baseCID, err := publication.RecordCID(block.Raw)
	if err != nil || block.Key != floor.SnapshotKey || !bytes.Equal(baseCID, floor.RecordCID) ||
		!pullApplyFloorMatchesRecord(floor, baseRecord) {
		return pullApplyMaterial{}, errPullApplySnapshotMoved
	}
	basePayload, _, err := pullApplyResolvedPayload(ctx, remote, baseRecord)
	if err != nil {
		return pullApplyMaterial{}, err
	}
	return pullApplyMaterial{
		Base:           basePayload.Snapshot,
		Remote:         payload.Snapshot,
		Payloads:       payloads,
		Form:           payload.Form,
		BaseForm:       basePayload.Form,
		Entries:        payload.Entries,
		BaseEntries:    basePayload.Entries,
		FileSetTargets: pullApplyEntriesTargets(terminal),
		Targets:        targets,
		Record:         bytes.Clone(terminalBlock.Raw),
		RecordCID:      recordCID,
		Sequence:       terminal.PublicationSeq,
	}, nil
}

func pullApplyEntriesTargets(records ...publication.SnapshotRecord) []string {
	seen := make(map[string]struct{})
	targets := make([]string, 0)
	for _, record := range records {
		for _, segment := range record.Segments {
			if segment.Form != publication.SegmentFormEntries {
				continue
			}
			if _, exists := seen[segment.Target.ID]; exists {
				continue
			}
			seen[segment.Target.ID] = struct{}{}
			targets = append(targets, segment.Target.ID)
		}
	}
	sort.Strings(targets)
	return targets
}

func pullApplyResolvedPayload(
	ctx context.Context,
	remote pullRemote,
	record publication.SnapshotRecord,
) (publication.Payload, [][]byte, error) {
	if remote.Entry == nil {
		return publication.Payload{}, nil, errPullApplySnapshotUnavailable
	}
	limits := publication.PayloadLimits{
		MaxEntries: publication.MaxSnapshotEntries, MaxEntryBytes: pullApplyMaxEntryBytes,
		MaxTotalBytes: pullApplyMaxTotalBytes,
	}
	fetched := make(map[string][]byte, len(record.Segments))
	fetch := func(blob publication.BlobReference) ([]byte, error) {
		if raw, ok := fetched[string(blob.CID)]; ok {
			return raw, nil
		}
		raw, err := remote.Entry(ctx, blob)
		if err != nil {
			return nil, err
		}
		fetched[string(blob.CID)] = raw
		return raw, nil
	}
	payload, err := publication.ResolvePayload(record, limits, fetch)
	if err != nil {
		return publication.Payload{}, nil, err
	}
	payloads := make([][]byte, len(record.Segments))
	for index, segment := range record.Segments {
		if segment.Form != publication.SegmentFormPacked {
			continue
		}
		raw, ok := fetched[string(segment.Blob.CID)]
		if !ok {
			return publication.Payload{}, nil, errPullApplySnapshotUnavailable
		}
		payloads[index] = raw
	}
	return payload, payloads, nil
}

func pullApplyFloorMatchesRecord(floor publicationstate.Floor, record publication.SnapshotRecord) bool {
	return service.PublicationFloorMatchesRecord(floor, record)
}

func pullApplyObservation(view publicationstate.SuppliedRepositoryView) publicationstate.Observation {
	return publicationstate.Observation{
		Origin: view.Origin, SuppliedContext: view.SuppliedContext, Head: view.Head, Snapshots: view.Snapshots,
	}
}

func productionPullApplySourcesFactory(env func(string) string, settings service.SettingsPort) pullApplySourcesFactory {
	return func(ctx context.Context, _ *urfave.Command, binding publicationstate.Binding) (pullApplySources, error) {
		paths, err := platform.Resolve(env)
		if err != nil {
			return pullApplySources{}, err
		}
		snapshot, err := service.FileConfigPort{Paths: paths}.Snapshot(ctx)
		if err != nil {
			return pullApplySources{}, err
		}
		configuration := snapshot.Config
		if err := configuration.Validate(); err != nil {
			return pullApplySources{}, err
		}
		sources := pullApplySources{Paths: paths, Configuration: configuration, Token: snapshot.Token}
		if layout, layoutErr := readPublicationStateLayout(paths); layoutErr == nil {
			sources.StateDir = layout.directoryFor(binding.Vault)
		}
		local, err := service.NewProvisioningLocalContext(paths, service.LocalFilesCapture{}, settings)
		if err != nil {
			return pullApplySources{}, err
		}
		sources.Local = local
		if settings != nil {
			sources.Settings = settings.Backend()
		}
		return sources, nil
	}
}

func pullScopeRefusal(err error, did string) string {
	if _, ok := errors.AsType[*atproto.PublicationScopeError](err); ok {
		return "pull refused: the account authorization does not cover the v2 publication profile; run dottie account login --handle HANDLE to sign in again and grant it; account " + escapeField(
			did,
		) + " is unchanged"
	}
	return "pull refused: the account session cannot prove the v2 publication scope; account " + escapeField(
		did,
	) + " is unchanged"
}

func pullRemoteFailure(err error) string {
	if errors.Is(err, service.ErrPublicationReaderInput) || errors.Is(err, service.ErrPublicationReaderIdentity) {
		return "pull refused: the account identity or publication binding does not match the authorized session"
	}
	return "pull refused: the account identity or provider transport is unavailable"
}

func productionPullRemoteFactory(openKeyring accountKeyringFactory, env func(string) string) pullRemoteFactory {
	return func(ctx context.Context, _ *urfave.Command, session pushSession, binding publicationstate.Binding) (pullRemote, error) {
		identity, transport, reader, closeResources, err := openAuthorizedPublicationReader(
			ctx,
			openKeyring,
			env,
			session,
		)
		if err != nil {
			return pullRemote{}, err
		}
		fail := func(err error) (pullRemote, error) {
			closeResources()
			return pullRemote{}, err
		}
		adapter, err := service.NewATProtoMaterialTransport(service.ATProtoMaterialConfig{
			Binding: binding, DID: identity.DID, Reader: reader, Transport: transport,
			BlobUploadLimit: int64(publication.MaxBlobBytes),
		})
		if err != nil {
			return fail(err)
		}
		blobs := atproto.BlobReader{Transport: transport, Budgets: atproto.DefaultBudgets()}
		publicationReader, err := service.NewPublicationReader(service.PublicationReaderConfig{
			Binding: binding, DID: identity.DID, Session: session.Session, Adapter: adapter,
			Blobs: blobs,
		})
		if err != nil {
			return fail(err)
		}
		entry := func(ctx context.Context, reference publication.BlobReference) ([]byte, error) {
			return blobs.FetchBlob(ctx, identity.DID, reference.CID, int64(reference.Size))
		}
		return pullRemote{Reader: publicationReader, Entry: entry, Close: closeResources}, nil
	}
}

func openAuthorizedPublicationReader(
	ctx context.Context,
	openKeyring accountKeyringFactory,
	env func(string) string,
	session pushSession,
) (atproto.Identity, atproto.Transport, atproto.RevisionReader, func(), error) {
	keyring, err := openKeyring()
	if err != nil {
		return atproto.Identity{}, nil, atproto.RevisionReader{}, func() {}, err
	}
	fail := func(err error) (atproto.Identity, atproto.Transport, atproto.RevisionReader, func(), error) {
		_ = keyring.Close()
		return atproto.Identity{}, nil, atproto.RevisionReader{}, func() {}, err
	}
	client, err := newAuthorizedAccountClient(keyring, env)
	if err != nil {
		return fail(err)
	}
	identity, err := client.Discover(ctx, session.Session.Handle)
	if err != nil || !identityUsableForSession(identity, session.Session.DID) {
		return fail(errors.New("account identity is unavailable"))
	}
	api, err := atproto.NewSessionAPIClient(client, identity, identity.Handle, session.Session)
	if err != nil {
		return fail(err)
	}
	transport := atproto.NewATClientTransport(api)
	reader := atproto.RevisionReader{
		Transport: transport, Budgets: atproto.DefaultBudgets(), DIDDocumentID: identity.DIDDocumentID,
		VerificationMethods: append([]atproto.VerificationMethod(nil), identity.VerificationMethods...),
	}
	return identity, transport, reader, func() { _ = keyring.Close() }, nil
}

func pullSettingsApplyRefusal(
	input pullApplyPlanRequest,
	configuration config.Config,
	material pullApplyMaterial,
	sources pullApplySources,
) error {
	if sources.Settings != nil {
		return nil
	}
	for _, published := range material.Targets {
		if published.Source != model.SourceGNOME {
			continue
		}
		configured, ok := pullTargetByID(configuration, published.ID)
		if !ok || configured.Source != model.SourceGNOME {
			continue
		}
		return urfave.Exit(
			input.label()+" refused: target "+escapeField(published.ID)+
				" is a settings target and this build cannot apply settings; nothing was changed",
			3,
		)
	}
	return nil
}

type pullApplyJournalGuard struct {
	journal *publicationstate.Journal
	lease   *publicationstate.JournalLease
}

func (guard *pullApplyJournalGuard) Close() {
	if guard == nil {
		return
	}
	if guard.lease != nil {
		_ = guard.lease.Close()
	}
	if guard.journal != nil {
		_ = guard.journal.Close()
	}
}

func openPullApplyJournalGuard(
	ctx context.Context,
	command *urfave.Command,
	directory string,
	label string,
) (*pullApplyJournalGuard, error) {
	journal, err := publicationstate.OpenJournal(directory)
	if err != nil {
		writeRebuildRequiredHint(command, err, directory)
		return nil, urfave.Exit(
			label+" refused: the apply journal cannot be opened ("+escapeField(
				pullStoreReason(err),
			)+"); nothing was changed",
			3,
		)
	}
	lease, err := journal.AcquireApplyLease(ctx)
	if err != nil {
		_ = journal.Close()
		return nil, urfave.Exit(
			label+" refused: the apply journal is held by another run ("+escapeField(
				pullStoreReason(err),
			)+"); nothing was changed",
			3,
		)
	}
	return &pullApplyJournalGuard{journal: journal, lease: lease}, nil
}

func (guard *pullApplyJournalGuard) resolve(
	ctx context.Context,
	label string,
	floorRevision uint64,
	settings syncengine.SettingsBackend,
) (int64, error) {
	status, err := service.ResolvePublicationApplyJournal(ctx, guard.journal, floorRevision, settings)
	if err != nil {
		return 0, urfave.Exit(
			label+" refused: an interrupted apply could not be resolved ("+escapeField(
				pullStoreReason(err),
			)+"); nothing was changed",
			4,
		)
	}
	if status.Unsettled != 0 || status.Blocked {
		return 0, urfave.Exit(
			label+" refused: an interrupted apply is unresolved; nothing was changed",
			4,
		)
	}
	return int64(status.Live), nil
}

func pullSkippedUnpublishedTargets(configuration config.Config, material pullApplyMaterial) []string {
	if len(material.Targets) == 0 {
		return nil
	}
	published := make(map[string]struct{}, len(material.Targets))
	for _, target := range material.Targets {
		published[target.ID] = struct{}{}
	}
	projected := ""
	if material.Form == publication.PayloadFormFileSet {
		for _, target := range configuration.Targets {
			if target.ID == material.TargetID {
				projected = target.ID
			}
		}
	}
	skipped := make([]string, 0, len(configuration.Targets))
	for _, target := range configuration.Targets {
		if _, ok := published[target.ID]; ok {
			continue
		}
		if projected != "" && target.ID == projected {
			continue
		}
		skipped = append(skipped, "target "+escapeField(target.ID)+
			" is configured but the published position does not name it; nothing was applied to it; "+
			"publish it again from a machine that configures it")
	}
	sort.Strings(skipped)
	return skipped
}

func pullProjectionBaseEntries(
	material pullApplyMaterial,
) ([]publication.PayloadEntry, bool, error) {
	head := material.Targets[0]
	replaced := ""
	for _, target := range material.Base.Targets {
		if target.Source != model.SourceFiles {
			continue
		}
		if reflect.DeepEqual(target, head) {
			entries, ok := pullPublishedFilePayloadEntries(material.Base, target)
			if !ok {
				return nil, false, urfave.Exit(
					"pull refused: the accepted position for target "+escapeField(target.ID)+
						" cannot be projected onto the local target; nothing was changed",
					3,
				)
			}
			return entries, true, nil
		}
		if target.ID == head.ID {
			return nil, false, urfave.Exit(
				"pull refused: target "+escapeField(head.ID)+
					" was published at a different root than the accepted position; nothing was changed",
				3,
			)
		}
		if replaced == "" {
			replaced = target.ID
		}
	}
	if replaced == "" {
		return nil, false, nil
	}
	return nil, false, urfave.Exit(
		"pull refused: the published position replaced target "+escapeField(replaced)+" with "+
			escapeField(head.ID)+"; the accepted entries cannot be projected onto the replacement; nothing was changed",
		3,
	)
}

func pullPublishedFilePayloadEntries(
	snapshot model.Snapshot,
	published model.Target,
) ([]publication.PayloadEntry, bool) {
	entries := make([]publication.PayloadEntry, 0)
	for _, entry := range snapshot.Entries {
		if entry.TargetID != published.ID {
			continue
		}
		if entry.File == nil || entry.File.State != model.FilePresent {
			return nil, false
		}
		if entry.File.Kind == model.FileDirectory {
			continue
		}
		if entry.File.Kind != model.FileRegular {
			return nil, false
		}
		entries = append(entries, publication.PayloadEntry{
			Path: entry.File.Path, Mode: entry.File.Mode, Size: uint64(len(entry.File.Content)),
			Content: entry.File.Content,
		})
	}
	return entries, true
}

func pullCheckApplyJournalAdmission(
	ctx context.Context,
	directory string,
	guard *pullApplyJournalGuard,
	label string,
	floorRevision uint64,
) error {
	var journal *publicationstate.Journal
	if guard != nil {
		journal = guard.journal
	} else {
		opened, err := publicationstate.OpenJournal(directory)
		if err != nil {
			return urfave.Exit(
				label+" refused: the apply journal cannot be opened ("+escapeField(
					pullStoreReason(err),
				)+"); nothing was published",
				3,
			)
		}
		defer func() { _ = opened.Close() }()
		journal = opened
	}
	admission := journal.CheckAdmission(ctx, floorRevision)
	var blocked *publicationstate.JournalBlockedError
	switch {
	case errors.As(admission, &blocked):
		return urfave.Exit(
			label+" refused: an interrupted apply is unresolved; nothing was published",
			4,
		)
	case admission != nil:
		return urfave.Exit(
			label+" refused: the apply journal cannot be read ("+escapeField(
				pullStoreReason(admission),
			)+"); nothing was published",
			4,
		)
	}
	return nil
}

var errPullAdoptionDescriptor = errors.New("adoption would republish a different portable root")

func pullPublishedDescriptorRefusal(
	input pullApplyPlanRequest,
	configuration config.Config,
	material pullApplyMaterial,
) error {
	if material.Form == publication.PayloadFormFileSet && input.label() == "pull" {
		return nil
	}
	for _, published := range material.Targets {
		if published.Source != model.SourceFiles || published.Root == nil {
			continue
		}
		configured, ok := pullTargetByID(configuration, published.ID)
		if !ok || configured.Source != model.SourceFiles || configured.Root == nil {
			continue
		}
		derived, err := configured.Model()
		if err != nil || reflect.DeepEqual(derived, published) {
			continue
		}
		return urfave.Exit(
			input.label()+" refused: target "+escapeField(published.ID)+" is configured at "+
				pullPortableSelector(*derived.Root)+" and the position published it at "+
				pullPortableSelector(*published.Root)+
				"; re-adopt the target at the published path; nothing was changed",
			3,
		)
	}
	return nil
}

func pullApplyCombinedPlanDigest(files [32]byte, settings [32]byte) [32]byte {
	digest := sha256.New()
	_, _ = digest.Write(files[:])
	_, _ = digest.Write(settings[:])
	var result [32]byte
	copy(result[:], digest.Sum(nil))
	return result
}

func renderPullSettingsPlan(plan service.PublicationSettingsPlan) string {
	var output strings.Builder
	for _, operation := range plan.Operations {
		prefix := "apply: setting set "
		if operation.Reset {
			prefix = "apply: setting reset "
		}
		output.WriteString(prefix)
		output.WriteString(escapeField(operation.TargetID))
		output.WriteString(" ")
		output.WriteString(escapeField(operation.SchemaID))
		output.WriteString(" ")
		output.WriteString(escapeField(operation.Key))
		output.WriteString("\n")
	}
	return output.String()
}

func renderPullSettingsReport(report service.PublicationSettingsReport) string {
	return fmt.Sprintf(
		"pull: settings applied=%d unchanged=%d\n",
		report.Applied,
		report.Unchanged,
	)
}

func pullLiveJournalRefusal(input pullApplyPlanRequest, sources pullApplySources) error {
	live, err := publicationstate.LiveJournalRows(sources.stateDir())
	if err != nil {
		return urfave.Exit(
			input.label()+" refused: the apply journal cannot be read; nothing was changed", 3,
		)
	}
	if live == 0 {
		return nil
	}
	return urfave.Exit(
		input.label()+" refused: an interrupted apply is recorded and no configured target can resolve it; "+
			"configure the target it wrote or keep the state directory as evidence; nothing was changed",
		4,
	)
}

func identityUsableForSession(identity atproto.Identity, did string) bool {
	return discoveredIdentityUsable(identity) && identity.DID == did
}

type statusCoordinatorFactory func() (*service.Coordinator, func(), error)

func runManual(args []string, stdout, stderr io.Writer, env func(string) string) int {
	code := 0
	command := newManualCommand(stdout, stderr, &code, func() (*service.Coordinator, func(), error) {
		return productionStatusCoordinator(env)
	})
	arguments := append([]string{"dottie"}, args...)
	ctx := context.Background()
	if err := command.Run(ctx, arguments); err != nil && code == 0 {
		command.ExitErrHandler(ctx, command, err)
	}
	return code
}

func newManualCommand(stdout, stderr io.Writer, exitCode *int, factory statusCoordinatorFactory) *urfave.Command {
	configure := func(command *urfave.Command) *urfave.Command {
		command.Suggest = false
		command.DefaultCommand = ""
		command.UseShortOptionHandling = false
		command.EnableShellCompletion = false
		command.ReadArgsFromStdin = false
		command.OnUsageError = func(_ context.Context, _ *urfave.Command, err error, _ bool) error {
			return urfave.Exit("usage: "+escapeField(err.Error()), 2)
		}
		return command
	}
	status := configure(
		&urfave.Command{Name: "status", Action: func(ctx context.Context, command *urfave.Command) error {
			coordinator, closeResources, err := factory()
			if err != nil {
				return refused(err)
			}
			defer closeResources()
			result, err := coordinator.Status(ctx)
			if err != nil {
				return refused(err)
			}
			return writeCommandOutput(command, renderManualStatus(result))
		}},
	)
	root := configure(
		&urfave.Command{Name: "dottie", Commands: []*urfave.Command{status}, Writer: stdout, ErrWriter: stderr},
	)
	root.ExitErrHandler = func(_ context.Context, command *urfave.Command, err error) {
		code := 1
		if exitError, ok := errors.AsType[urfave.ExitCoder](err); ok {
			code = exitError.ExitCode()
		}
		if code >= 3 && code <= 4 {
			*exitCode = code
		} else if code == 2 {
			*exitCode = 2
		} else {
			*exitCode = 1
		}
		if message := escapeErrorMessage(err.Error()); message != "" {
			fmt.Fprintf(command.ErrWriter, "dottie: %s\n", message)
		}
	}
	return root
}

func refused(err error) error {
	return urfave.Exit(escapeErrorMessage(err.Error()), 3)
}

func productionStatusCoordinator(env func(string) string) (*service.Coordinator, func(), error) {
	paths, err := platform.Resolve(env)
	if err != nil {
		return nil, func() {}, err
	}
	store, err := state.Open(paths)
	if err != nil {
		return nil, func() {}, err
	}
	closeStore := func() { _ = store.Close() }
	coordinator, err := service.NewCoordinator(service.Dependencies{
		Config: service.FileConfigPort{
			Paths: paths,
		},
		State:    store,
		Settings: manualGNOMESettings(),
		Paths:    paths,
		Clock:    time.Now,
	})
	if err != nil {
		closeStore()
		return nil, func() {}, err
	}
	return coordinator, closeStore, nil
}

func renderManualStatus(status service.Status) string {
	var output strings.Builder
	showAccount := recordedVaultAccounts(status.Vaults) > 1
	for _, selection := range status.Vaults {
		account := ""
		if showAccount {
			account = selection.AccountDID
		}
		fmt.Fprintf(
			&output,
			"vault\t%s\tdevice=%s%s\n",
			escapeField(hex.EncodeToString(selection.Vault[:])),
			escapeField(selection.DeviceID),
			renderVaultAttributes(selection.Alias, account, selection.Backend, selection.Layout),
		)
	}
	if len(status.Vaults) == 0 {
		output.WriteString("no vault selection recorded\n")
	}
	if status.AdoptedVault != ([32]byte{}) && !recordedVault(status.Vaults, status.AdoptedVault) {
		fmt.Fprintf(
			&output,
			"vault-adopted\t%s\tfrom=publication-binding%s\n",
			escapeField(hex.EncodeToString(status.AdoptedVault[:])),
			renderVaultAttributes("", "", status.AdoptedBackend, status.AdoptedLayout),
		)
	}
	for _, target := range status.Targets {
		fmt.Fprintf(
			&output,
			"%s\t%s\t%s\t%s\titems=%d",
			escapeField(target.ID),
			escapeField(target.Source),
			escapeField(string(target.Mode)),
			escapeField(string(target.State)),
			target.Items,
		)
		if target.Reason != "" {
			fmt.Fprintf(&output, "\treason=%s", escapeField(target.Reason))
		}
		output.WriteByte('\n')
	}
	if len(status.Targets) == 0 {
		output.WriteString("no targets selected\n")
	}
	return output.String()
}

func recordedVaultAccounts(selections []service.VaultSelection) int {
	accounts := make(map[string]struct{}, len(selections))
	for _, selection := range selections {
		if selection.AccountDID != "" {
			accounts[selection.AccountDID] = struct{}{}
		}
	}
	return len(accounts)
}

func renderVaultAttributes(alias, account, backend, layout string) string {
	var output strings.Builder
	if alias != "" {
		output.WriteString("\talias=")
		output.WriteString(escapeField(alias))
	}
	if account != "" {
		output.WriteString("\taccount=")
		output.WriteString(escapeField(account))
	}
	if mode := renderVaultMode(backend); mode != "" {
		output.WriteString("\tmode=")
		output.WriteString(escapeField(mode))
	}
	if layout != "" {
		output.WriteString("\tlayout=")
		output.WriteString(escapeField(layout))
	}
	return output.String()
}

func renderVaultMode(backend string) string {
	switch publicationstate.Backend(backend) {
	case "":
		return ""
	case publicationstate.BackendPublicRepo:
		return "public"
	case publicationstate.BackendSpaces:
		return "spaces"
	default:
		return backend
	}
}

func recordedVault(selections []service.VaultSelection, vault [32]byte) bool {
	for _, selection := range selections {
		if selection.Vault == vault {
			return true
		}
	}
	return false
}

func manualGNOMESettings() service.SettingsPort { return clisettings.ManualGNOMESettings() }
