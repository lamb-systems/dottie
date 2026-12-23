package cli

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"path/filepath"
	"reflect"
	"slices"
	"sort"
	"strings"
	"time"

	"github.com/bluesky-social/indigo/atproto/syntax"
	urfave "github.com/urfave/cli/v3"

	"github.com/lamb-systems/dottie/internal/config"
	"github.com/lamb-systems/dottie/internal/model"
	"github.com/lamb-systems/dottie/internal/platform"
	"github.com/lamb-systems/dottie/internal/preset"
	"github.com/lamb-systems/dottie/internal/publication"
	"github.com/lamb-systems/dottie/internal/publicationstate"
	"github.com/lamb-systems/dottie/internal/remote/atproto"
	"github.com/lamb-systems/dottie/internal/service"
	"github.com/lamb-systems/dottie/internal/source/gnome/matrix"
	"github.com/lamb-systems/dottie/internal/state"
)

var errExtraRegistryGrantRequired = errors.New(
	"publishing an additional vault requires the registry grant",
)

var errNoInstalledBinding = errors.New(
	"no installed local publication binding exists; run dottie pull once to adopt the published vault",
)

type pushSession struct {
	Session *atproto.Session
}

type publicationPushSources struct {
	Paths         platform.Paths
	Directory     string
	Binding       publicationstate.Binding
	Vault         resolvedVault
	Coordinator   *service.Coordinator
	Reader        service.PublicationAcceptedSource
	Transport     service.MaterialTransport
	Reviews       service.ReviewSource
	Records       service.PublicationProposalStore
	Configuration config.Config
	Close         func()
}

func (sources publicationPushSources) stateDir() string {
	if sources.Directory != "" {
		return sources.Directory
	}
	return sources.Paths.PublicationStateDir()
}

type pushSessionFactory func(context.Context, *urfave.Command) (pushSession, error)

type pushSourcesFactory func(context.Context, *urfave.Command, pushSession) (publicationPushSources, error)

func runPush(args []string, stdout, stderr io.Writer, openKeyring accountKeyringFactory, env func(string) string) int {
	code := 0
	command := newPushCommand(stdout, stderr, &code,
		productionPushSessionFactory(openKeyring, env), productionPushSourcesFactory(openKeyring, env),
		productionAccountDIDSource(openKeyring, env))
	arguments := append([]string{"dottie"}, args...)
	ctx := context.Background()
	if err := command.Run(ctx, arguments); err != nil && code == 0 {
		command.ExitErrHandler(ctx, command, err)
	}
	return code
}

func newPushCommand(
	stdout, stderr io.Writer,
	exitCode *int,
	sessions pushSessionFactory,
	sources pushSourcesFactory,
	dids accountDIDSource,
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
	push := configure(&urfave.Command{
		Name: "push",
		Flags: []urfave.Flag{
			&urfave.StringFlag{Name: "vault", Usage: "vault fingerprint or local alias", OnlyOnce: true},
			&urfave.StringFlag{Name: "device-id", Usage: "local device identifier", OnlyOnce: true},
			&urfave.StringFlag{Name: "did", Usage: "signed-in account DID", OnlyOnce: true},
			&urfave.StringFlag{Name: "handle", Usage: "signed-in account handle", OnlyOnce: true},
			&urfave.StringFlag{Name: "confirm", Usage: "confirmation printed by an earlier review", OnlyOnce: true},
			&urfave.BoolFlag{
				Name:     "non-interactive",
				Usage:    "publish the reconciled candidate this run prepared, without a token to re-enter",
				OnlyOnce: true,
			},
			&urfave.StringSliceFlag{
				Name: "drop-target", Usage: "leave an accepted target out of the next publication",
			},
		},
		Action: func(ctx context.Context, command *urfave.Command) error {
			return runPushCommand(ctx, command, sessions, sources, dids)
		},
	})
	root := configure(
		&urfave.Command{Name: "dottie", Commands: []*urfave.Command{push}, Writer: stdout, ErrWriter: stderr},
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

func runPushCommand(
	ctx context.Context,
	command *urfave.Command,
	sessions pushSessionFactory,
	sources pushSourcesFactory,
	dids accountDIDSource,
) error {
	if command.NArg() != 0 {
		return usageExit("push takes no positional arguments")
	}
	nonInteractive := command.Bool("non-interactive")
	if nonInteractive && command.IsSet("confirm") {
		return usageExit("push accepts --confirm or --non-interactive, not both")
	}
	if command.IsSet("vault") && command.String("vault") == "" ||
		command.IsSet("device-id") && command.String("device-id") == "" {
		return usageExit("vault or device selector value is missing")
	}
	origin, err := resolveAccountDID(ctx, command, dids)
	if err != nil {
		return accountDIDRefusal("push", err)
	}
	if err := writeResolvedAccount(command, origin); err != nil {
		return err
	}
	var confirmation [32]byte
	if command.IsSet("confirm") {
		decoded, err := decodeFixedHex(command.String("confirm"), 32)
		if err != nil {
			return usageExit("--confirm must be the 32-byte hexadecimal confirmation printed by dottie push")
		}
		copy(confirmation[:], decoded)
	}
	drop, err := publicationDropTargets(command)
	if err != nil {
		return err
	}
	session, err := sessions(ctx, command)
	if err != nil {
		return urfave.Exit("push refused: account session is unavailable", 3)
	}
	if err := session.Session.RequirePublicationScopes(); err != nil {
		return urfave.Exit(pushScopeRefusal(err, command.String("did")), 3)
	}
	ports, err := sources(ctx, command, session)
	if err != nil {
		code := 3
		if errors.Is(err, atproto.ErrRevisionMoving) || errors.Is(err, atproto.ErrAmbiguousTransport) {
			code = 4
		}
		return urfave.Exit(escapeErrorMessage(pushSourceFailure(err)), code)
	}
	defer ports.Close()
	if ports.Binding.AccountDID != session.Session.DID {
		return urfave.Exit("push refused: the publication binding does not match the authorized account", 3)
	}
	if err := writeResolvedVault(command, ports.Vault); err != nil {
		return err
	}
	if err := provisionPublicationStoreDirectory(ports.stateDir()); err != nil {
		return urfave.Exit(escapeErrorMessage(pushStoreFailure(err)), 3)
	}
	records, err := ports.Records.List(ctx)
	if err != nil {
		return urfave.Exit(escapeErrorMessage(err.Error()), 3)
	}
	selected, selectedFound, err := selectPublicationProposal(
		records,
		ports.Binding,
		command.IsSet("confirm"),
		confirmation,
	)
	if err != nil {
		return urfave.Exit(escapeErrorMessage(err.Error()), 3)
	}
	var retained *service.PublicationProposalRecord
	publicationID := [16]byte{}
	if selectedFound {
		retained = &selected
		publicationID = selected.PublicationID
	}
	if !command.IsSet("confirm") && !selectedFound {
		if _, err := rand.Read(publicationID[:]); err != nil || publicationID == ([16]byte{}) {
			return urfave.Exit("push refused: a fresh publication identity is unavailable", 3)
		}
	}
	store, err := openPublicationPositionStore(ports.stateDir(), ports.Binding)
	if err != nil {
		writeRebuildRequiredHint(command, err, ports.stateDir())
		return urfave.Exit(escapeErrorMessage(pushStoreFailure(err)), 3)
	}
	defer func() { _ = store.Close() }()
	request := service.PublicationPushRequest{
		Store: store, Transport: ports.Transport, Reader: ports.Reader, Records: ports.Records,
		Binding: ports.Binding, Configuration: ports.Configuration, Reviews: ports.Reviews,
		Drop: drop, PublicationID: publicationID, Record: retained,
	}
	preparation, err := ports.Coordinator.PreparePublicationPush(ctx, request)
	if err != nil {
		return pushPreparationFailure(command, ports.stateDir(), err)
	}
	if preparation.NoOp {
		output := "push: no-op\nnothing to publish; the accepted position already holds the reviewed snapshot\n"
		if preparation.Present {
			output += fmt.Sprintf(
				"floor: revision=%d generation=%d sequence=%d\n",
				preparation.Floor.Revision,
				preparation.Floor.Generation,
				preparation.Floor.Sequence,
			)
		}
		return writeCommandOutput(command, output)
	}
	output := renderPushProposal(preparation, nonInteractive)
	if !command.IsSet("confirm") && !nonInteractive {
		if err := writeCommandOutput(command, output); err != nil {
			return err
		}
		return urfave.Exit(
			"review the publication above, then repeat with --confirm "+hex.EncodeToString(
				preparation.Proposal.Confirmation[:],
			),
			3,
		)
	}
	if nonInteractive {
		if _, err := io.WriteString(command.Root().ErrWriter, output); err != nil {
			return urfave.Exit("push refused: the review could not be written; nothing was published", 1)
		}
		output = fmt.Sprintf("candidate record: %x\n", preparation.Proposal.Proposal.CandidateRecordCID)
		if selectedFound && selected.Confirmation != preparation.Proposal.Confirmation {
			return urfave.Exit(
				"push refused: the candidate changed since the retained proposal was prepared; repeat without --non-interactive, review it, then repeat with --confirm",
				3,
			)
		}
		confirmation = preparation.Proposal.Confirmation
	}
	if preparation.Proposal.Confirmation != confirmation {
		if err := writeCommandOutput(command, output); err != nil {
			return err
		}
		return urfave.Exit(
			"push refused: the reviewed proposal is stale; state changed since review; re-run dottie push",
			3,
		)
	}
	result, publishErr := ports.Coordinator.ConfirmPublicationPush(ctx, request, preparation, confirmation)
	status := pushMaterialStatus(publishErr)
	if status == service.StatusCommitted {
		output += fmt.Sprintf(
			"floor: revision=%d generation=%d sequence=%d\n",
			result.Floor.Revision,
			result.Floor.Generation,
			result.Floor.Sequence,
		)
	}
	if publishErr != nil {
		output += renderPushFailure(status, publishErr)
		if errors.Is(publishErr, service.ErrMaterialSubmissionRejected) {
			output += renderPushRejection(result)
		}
	} else {
		output += renderPush(status)
		output += renderRegistryOutcome(result.Registry)
	}
	if err := writeCommandOutput(command, output); err != nil {
		if status == service.StatusCommitted {
			fmt.Fprintln(
				command.Root().ErrWriter,
				"dottie: the publication committed but its result could not be written",
			)
			return urfave.Exit("publication committed but its output could not be written", 4)
		}
		return err
	}
	if publishErr != nil && errors.Is(publishErr, service.ErrMaterialSubmissionRejected) {
		return urfave.Exit("push did not publish: the provider refused the submission and no record was written", 4)
	}
	return pushExit(status)
}

func selectPublicationProposal(
	records []service.PublicationProposalRecord,
	binding publicationstate.Binding,
	confirmed bool,
	_ [32]byte,
) (service.PublicationProposalRecord, bool, error) {
	if confirmed {
		var retained *service.PublicationProposalRecord
		matches := 0
		consumed := 0
		for index := range records {
			record := records[index]
			if record.Binding != binding {
				continue
			}
			if record.Consumed {
				consumed++
				continue
			}
			matches++
			if matches > 1 {
				return service.PublicationProposalRecord{}, false, service.ErrPublicationProposal
			}
			retained = &records[index]
		}
		if retained == nil {
			if consumed > 0 {
				return service.PublicationProposalRecord{}, false, service.ErrPublicationProposalConsumed
			}
			return service.PublicationProposalRecord{}, false, service.ErrPublicationProposalAbsent
		}
		return *retained, true, nil
	}
	candidates := make([]service.PublicationProposalRecord, 0, len(records))
	for _, record := range records {
		if record.Binding != binding {
			continue
		}
		if record.Consumed {
			continue
		}
		candidates = append(candidates, record)
	}
	if len(candidates) == 0 {
		return service.PublicationProposalRecord{}, false, nil
	}
	if len(candidates) > 1 {
		return service.PublicationProposalRecord{}, false, service.ErrPublicationProposal
	}
	return candidates[0], true, nil
}

func pushScopeRefusal(err error, did string) string {
	message := "push refused: " + escapeErrorMessage(err.Error())
	if _, ok := errors.AsType[*atproto.PublicationScopeError](err); ok {
		message = "push refused: the account authorization does not cover the v2 publication profile; run dottie account login --handle HANDLE to sign in again and grant it"
	}
	return message + "; account " + escapeField(did) + " is unchanged"
}

func pushSourceFailure(err error) string {
	if errors.Is(err, atproto.ErrRevisionMoving) || errors.Is(err, atproto.ErrAmbiguousTransport) {
		return "push is indeterminate: the published position read did not resolve; re-run dottie push"
	}
	if errors.Is(err, errPublicationStoreUnsafe) {
		return "push refused: " + errPublicationStoreUnsafe.Error() + "; it was left unchanged"
	}
	if errors.Is(err, errNoInstalledBinding) {
		return "push refused: " + err.Error() + "; nothing was published"
	}
	if errors.Is(err, errContestedVault) || errors.Is(err, errPublicationStoreName) {
		return "push refused: " + err.Error() + "; nothing was changed"
	}
	if errors.Is(err, errPublicationStateResidue) {
		return "push refused: " + err.Error() +
			"; keep it as evidence and move it aside yourself; nothing was changed"
	}
	if errors.Is(err, errAmbiguousLocalVault) {
		return "push refused: the local publication state holds several vaults; pass --vault; nothing was changed"
	}
	if errors.Is(err, service.ErrNoVaultSelection) || errors.Is(err, service.ErrAmbiguousVaultSelection) {
		return "push refused: local vault selection is unavailable; checked an explicit --vault, the recorded local vault selection and the local publication binding, and none resolves one vault for this account; pass --vault and --device-id, or run dottie pull --confirm to adopt the published position"
	}
	return "push refused: the local publication position, account identity or transport is unavailable"
}

func pushStoreFailure(err error) string {
	if errors.Is(err, errPublicationStoreUnsafe) || errors.Is(err, errPublicationStoreCreation) {
		return "push refused: " + err.Error() + "; it was left unchanged"
	}
	var storeFailure publicationStoreFailure
	if errors.As(err, &storeFailure) {
		return "push refused: the local publication position store is unusable (" + escapeField(
			string(storeFailure.Reason()),
		) + "); it was left unchanged"
	}
	return "push refused: the local publication position store cannot be opened; it was left unchanged"
}

func pushPreparationFailure(command *urfave.Command, directory string, err error) error {
	switch {
	case errors.Is(err, service.ErrPublicationProposalConsumed):
		return urfave.Exit(escapeErrorMessage(err.Error()), 3)
	case errors.Is(err, service.ErrPublicationProposalActive), errors.Is(err, service.ErrPublicationProposalUnresolved):
		writeUnresolvedAttemptHint(command, directory)
		return urfave.Exit(escapeErrorMessage(err.Error()), 3)
	case errors.Is(err, service.ErrPublicationProposalStale):
		return urfave.Exit(escapeErrorMessage(err.Error()), 3)
	case errors.Is(err, service.ErrPublicationRebind):
		return urfave.Exit("push refused: "+escapeErrorMessage(err.Error()), 3)
	case errors.Is(err, service.ErrPublicationCarry):
		return urfave.Exit(
			"push refused: the drop selection is not a sorted, unique subset of the published targets, "+
				"or it would empty the publication; nothing was published",
			3,
		)
	case errors.Is(err, service.ErrPublicationProposal),
		errors.Is(err, service.ErrReviewMismatch),
		errors.Is(err, service.ErrConfigChangedSincePrepare):
		return urfave.Exit("push refused: the publication cannot be prepared from the current configuration", 3)
	}
	status := pushMaterialStatus(err)
	if writeErr := writeCommandOutput(command, renderPushFailure(status, err)); writeErr != nil {
		return writeErr
	}
	if status == service.StatusRejected || status == service.StatusConflicted {
		return urfave.Exit("push refused", 3)
	}
	return urfave.Exit("push did not complete", 4)
}

type publicationStoreFailure interface {
	Reason() publicationstate.Reason
}

type materialSubmissionFailure interface {
	Stage() string
}

func pushMaterialStatus(err error) service.StatusState {
	if err == nil {
		return service.StatusCommitted
	}
	if errors.Is(err, service.ErrMaterialSubmissionRejected) {
		return service.StatusRejected
	}
	var submissionFailure materialSubmissionFailure
	if errors.As(err, &submissionFailure) && submissionFailure.Stage() == "submission" {
		return service.StatusUnavailable
	}
	switch {
	case errors.Is(err, service.ErrPublicationProposalConsumed),
		errors.Is(err, service.ErrPublicationProposalAbsent),
		errors.Is(err, service.ErrPublicationProposalStale),
		errors.Is(err, service.ErrPublicationProposalActive),
		errors.Is(err, service.ErrReviewMismatch),
		errors.Is(err, service.ErrConfigChangedSincePrepare),
		errors.Is(err, atproto.ErrDottieRegistryGrantRequired),
		errors.Is(err, atproto.ErrInsufficientPublicationScope):
		return service.StatusRejected
	case errors.Is(err, atproto.ErrBatchRejected), errors.Is(err, atproto.ErrPublicationQueued):
		return service.StatusRejected
	case errors.Is(err, atproto.ErrFenceLost):
		return service.StatusFenceLost
	}
	var storeFailure publicationStoreFailure
	if errors.As(err, &storeFailure) {
		switch storeFailure.Reason() {
		case publicationstate.ReasonActiveAttempt,
			publicationstate.ReasonConfirmation,
			publicationstate.ReasonTransition:
			return service.StatusRejected
		case publicationstate.ReasonCommitUnknown:
			return service.StatusUnavailable
		default:
			// Every other store reason leaves the outcome indeterminate: re-run.
			return service.StatusUnavailable
		}
	}
	return service.StatusUnavailable
}

func renderPushProposal(preparation service.PublicationPushPreparation, nonInteractive bool) string {
	var output strings.Builder
	header := "push: review required"
	if nonInteractive {
		header = "push: review skipped by --non-interactive"
	}
	if preparation.Issued {
		output.WriteString(header + "\n")
	} else {
		output.WriteString(header + " (retained proposal)\n")
	}
	fmt.Fprintf(
		&output,
		"form: %s\ntargets: %d\nentries: %d\n",
		preparation.Form,
		preparation.Targets,
		preparation.Entries,
	)
	if preparation.Present {
		fmt.Fprintf(
			&output,
			"accepted floor: revision=%d generation=%d sequence=%d\n",
			preparation.Floor.Revision,
			preparation.Floor.Generation,
			preparation.Floor.Sequence,
		)
	} else {
		output.WriteString("accepted floor: none (first publication)\n")
	}
	fmt.Fprintf(&output, "candidate record: %x\n", preparation.Proposal.Proposal.CandidateRecordCID)
	segments, err := publicationstate.DecodeSegmentSummaries(preparation.Record.Segments)
	if err == nil {
		fmt.Fprintf(
			&output,
			"candidate segments: %d payload-set=%x\n",
			len(segments),
			preparation.Record.PayloadsDigest,
		)
	}
	fmt.Fprintf(&output, "review: selection-digest=%x selection-revision=%d approval-digest=%x approval-revision=%d\n",
		preparation.Proposal.Review.SelectionDigest, preparation.Proposal.Review.SelectionRevision,
		preparation.Proposal.Review.ApprovalDigest, preparation.Proposal.Review.ApprovalRevision)
	if len(preparation.Carried) != 0 {
		fmt.Fprintf(&output, "carried targets: %s\n", strings.Join(escapeFields(preparation.Carried), " "))
	}
	if len(preparation.Dropped) != 0 {
		fmt.Fprintf(&output, "dropped targets: %s\n", strings.Join(escapeFields(preparation.Dropped), " "))
	}
	if !nonInteractive {
		fmt.Fprintf(&output, "confirmation: %x\n", preparation.Proposal.Confirmation)
	}
	return output.String()
}

func escapeFields(values []string) []string {
	escaped := make([]string, 0, len(values))
	for _, value := range values {
		escaped = append(escaped, escapeField(value))
	}
	return escaped
}

func productionPushSessionFactory(openKeyring accountKeyringFactory, env func(string) string) pushSessionFactory {
	return func(ctx context.Context, command *urfave.Command) (pushSession, error) {
		keyring, err := openKeyring()
		if err != nil {
			return pushSession{}, err
		}
		defer keyring.Close()
		client, err := newAuthorizedAccountClient(keyring, env)
		if err != nil {
			return pushSession{}, err
		}
		session, err := client.LoadSession(ctx, command.String("did"))
		if err != nil {
			return pushSession{}, err
		}
		return pushSession{Session: session}, nil
	}
}

func productionPushSourcesFactory(openKeyring accountKeyringFactory, env func(string) string) pushSourcesFactory {
	return func(ctx context.Context, command *urfave.Command, session pushSession) (publicationPushSources, error) {
		selection, err := requestedVaultSelection(command)
		if err != nil {
			return publicationPushSources{}, err
		}
		return openPublicationPushSources(ctx, command, session, selection, openKeyring, env)
	}
}

func openPublicationPushSources(
	ctx context.Context,
	command *urfave.Command,
	session pushSession,
	selection service.VaultSelection,
	openKeyring accountKeyringFactory,
	env func(string) string,
) (publicationPushSources, error) {
	{
		paths, err := platform.Resolve(env)
		if err != nil {
			return publicationPushSources{}, err
		}
		directory := paths.PublicationStateDir()
		if err := checkPublicationStoreDirectory(directory); err != nil {
			return publicationPushSources{}, err
		}
		preChecked := selection.Vault != ([32]byte{})
		preBound := false
		preFound := false
		var preLayout publication.KeyLayout
		var preDirectory string
		if preChecked {
			selectedDirectory, resolveErr := publicationStateDirectory(paths, selection.Vault, session.Session.DID)
			if resolveErr != nil {
				return publicationPushSources{}, resolveErr
			}
			preDirectory = selectedDirectory
			preLayout, preBound, resolveErr = publicationStateKeyLayout(
				selectedDirectory,
				selection.Vault,
				session.Session.DID,
			)
			if resolveErr != nil {
				return publicationPushSources{}, resolveErr
			}
			if !preBound {
				preLayout, preFound, resolveErr = publishedKeyLayoutForVault(
					ctx,
					command,
					"push",
					productionPullVaultFactory(openKeyring, env),
					session,
					selection.Vault,
				)
				if resolveErr != nil {
					return publicationPushSources{}, resolveErr
				}
			}
		}
		store, err := state.Open(paths)
		if err != nil {
			return publicationPushSources{}, err
		}
		configuration := service.FileConfigPort{Paths: paths}
		coordinator, err := service.NewCoordinator(service.Dependencies{
			Config: configuration, State: store, Settings: manualGNOMESettings(), Paths: paths, Clock: time.Now,
		})
		if err != nil {
			_ = store.Close()
			return publicationPushSources{}, err
		}
		preShortcut := preChecked && (preBound || preFound) && selection.DeviceID == ""
		var resolved resolvedVault
		if preShortcut {
			resolved = resolvedVault{
				Vault: selection.Vault, KeyLayout: preLayout, Bound: preBound, Directory: preDirectory,
			}
		} else {
			resolved, err = resolvePublicationSelection(ctx, coordinator, selection, paths, session.Session.DID)
			if err != nil {
				_ = store.Close()
				return publicationPushSources{}, err
			}
			resolved.Directory, err = publicationStateDirectory(paths, resolved.Vault, session.Session.DID)
			if err != nil {
				_ = store.Close()
				return publicationPushSources{}, err
			}
		}
		if preChecked {
			resolved.KeyLayout = preLayout
			resolved.Bound = preBound
		} else if !resolved.Bound {
			resolved.KeyLayout, _, err = publishedKeyLayoutForVault(
				ctx,
				command,
				"push",
				productionPullVaultFactory(openKeyring, env),
				session,
				resolved.Vault,
			)
			if err != nil {
				_ = store.Close()
				return publicationPushSources{}, err
			}
		}
		if !resolved.Bound {
			_ = store.Close()
			return publicationPushSources{}, errNoInstalledBinding
		}
		if resolved.KeyLayout != publication.KeyLayoutOriginal &&
			!atproto.HasRegistryScope(session.Session.Scopes) {
			_ = store.Close()
			return publicationPushSources{}, errExtraRegistryGrantRequired
		}
		if resolved.Origin == pullVaultFromAlias {
			if err := writeResolvedVault(command, resolved); err != nil {
				_ = store.Close()
				return publicationPushSources{}, err
			}
		}
		loaded, err := configuration.Load(ctx)
		if err != nil {
			_ = store.Close()
			return publicationPushSources{}, err
		}
		if err := loaded.Validate(); err != nil {
			_ = store.Close()
			return publicationPushSources{}, err
		}
		keyring, err := openKeyring()
		if err != nil {
			_ = store.Close()
			return publicationPushSources{}, err
		}
		closeResources := func() { _ = keyring.Close(); _ = store.Close() }
		binding := publicationstate.Binding{
			AccountDID: session.Session.DID, Backend: publicationstate.BackendPublicRepo,
			Repository: "at://" + session.Session.DID, Vault: resolved.Vault,
			KeyLayout: resolved.KeyLayout,
		}
		client, err := newAuthorizedAccountClient(keyring, env)
		if err != nil {
			closeResources()
			return publicationPushSources{}, err
		}
		identity, err := client.Discover(ctx, session.Session.Handle)
		if err != nil || identity.DID != session.Session.DID {
			closeResources()
			return publicationPushSources{}, errors.New("account identity is unavailable")
		}
		api, err := atproto.NewSessionAPIClient(client, identity, identity.Handle, session.Session)
		if err != nil {
			closeResources()
			return publicationPushSources{}, err
		}
		transport := atproto.NewATClientTransport(api)
		limit, err := atproto.DescribeBlobUploadLimit(ctx, transport)
		if err != nil {
			closeResources()
			return publicationPushSources{}, err
		}
		adapter, err := service.NewATProtoMaterialTransport(service.ATProtoMaterialConfig{
			Binding: binding,
			DID:     identity.DID,
			Reader: atproto.RevisionReader{
				Transport:           transport,
				Budgets:             atproto.DefaultBudgets(),
				DIDDocumentID:       identity.DIDDocumentID,
				VerificationMethods: append([]atproto.VerificationMethod(nil), identity.VerificationMethods...),
			},
			Transport:          transport,
			BlobUploadLimit:    limit,
			RegistryGrantCheck: func() bool { return atproto.HasRegistryScope(session.Session.Scopes) },
		})
		if err != nil {
			closeResources()
			return publicationPushSources{}, err
		}
		if !resolved.Bound {
			if _, err := adapter.ReadView(ctx); err != nil {
				closeResources()
				return publicationPushSources{}, err
			}
		}
		reader, err := service.NewPublicationReader(service.PublicationReaderConfig{
			Binding: binding,
			DID:     identity.DID,
			Session: session.Session,
			Adapter: adapter,
			Blobs: atproto.BlobReader{
				Transport: transport,
				Budgets:   atproto.DefaultBudgets(),
			},
		})
		if err != nil {
			closeResources()
			return publicationPushSources{}, err
		}
		return publicationPushSources{
			Paths: paths, Directory: resolved.Directory, Binding: binding, Vault: resolved, Coordinator: coordinator,
			Reader: reader, Transport: adapter, Reviews: configuration,
			Records: newPublicationProposalStore(resolved.Directory), Configuration: loaded, Close: closeResources,
		}, nil
	}
}

func renderPushRejection(result service.MaterialPublishResult) string {
	rendered := "push: the provider refused the submission and wrote no record; uploaded candidate blobs may still be retrievable by CID, and an inline settings segment was already sent in the rejected record batch\n"
	if result.Attempt.Lifecycle == publicationstate.AttemptRetiredAbandoned {
		return rendered + "push: the unresolved attempt was retired locally and no longer blocks a review; re-run dottie push to review again\n"
	}
	return rendered + "push: the unresolved attempt was left active and still blocks a review; re-run dottie push for the recovery steps\n"
}

func writeUnresolvedAttemptHint(command *urfave.Command, directory string) {
	writer := command.Root().ErrWriter
	fmt.Fprintln(writer, "dottie: push: a publication attempt is unresolved past submission and blocks this review")
	fmt.Fprintf(writer, "dottie: local state: %s\n", escapeField(directory))
	fmt.Fprintln(
		writer,
		"dottie: the local state cannot prove whether that attempt published a record; its provider outcome is unknown",
	)
	rows, err := publicationstate.LiveJournalRows(directory)
	if err != nil || rows > 0 {
		fmt.Fprintln(writer, "dottie: live apply journal rows remain in that directory")
		fmt.Fprintln(
			writer,
			"dottie: do not delete it: journal.db and its apply backups hold the only copies of the preimage for those rows",
		)
		fmt.Fprintln(
			writer,
			"dottie: resolve those journal rows first with dottie pull and its recovery steps, then re-run dottie push",
		)
		fmt.Fprintln(
			writer,
			"dottie: deleting it would also destroy the pending review, the accepted position and the attempt history held there",
		)
		fmt.Fprintln(
			writer,
			"dottie: this is local, not provider, surgery: resetting local state retracts nothing at the provider and does not prove whether that attempt published a record",
		)
		return
	}
	fmt.Fprintln(
		writer,
		"dottie: local, not provider, surgery: deleting that directory clears the blocking attempt and retracts nothing at the provider",
	)
	fmt.Fprintln(
		writer,
		"dottie: it destroys the pending review, the accepted position, the attempt history, journal.db and every apply backup stored there",
	)
	fmt.Fprintln(
		writer,
		"dottie: no live apply journal row is recorded there, so this discards no retained preimage",
	)
	fmt.Fprintln(
		writer,
		"dottie: after deleting it, run dottie pull to re-record the provider position, then dottie push to review a fresh candidate",
	)
}

func renderPush(status service.StatusState) string {
	return "push: " + escapeField(string(status)) + "\n"
}

func renderRegistryOutcome(outcome service.MaterialRegistryOutcome) string {
	switch outcome.Status {
	case service.MaterialRegistryCreated:
		return "registry: created\n"
	case service.MaterialRegistryPresent:
		return "registry: present; it was not rewritten\n"
	case service.MaterialRegistryMoved:
		return "registry: not created (the repository moved since the publication; the next committed publication retries)\n"
	case service.MaterialRegistryNotGranted:
		return "registry: not written (this session holds no grant for " + publication.RegistryNSID +
			"; sign in again to add it); the publication stands\n"
	case service.MaterialRegistryUnverified:
		return "registry: not written (the existing registry does not verify, so it was left alone); the publication stands\n"
	case service.MaterialRegistryUpdated:
		return "registry: updated\n"
	case service.MaterialRegistryConflict:
		return "registry: not updated (the vault, head or alias conflicts with the existing registry); the publication stands\n"
	case service.MaterialRegistryCapacity:
		return "registry: not updated (the registry would exceed the vault limit); the publication stands\n"
	case service.MaterialRegistryRefused:
		return "registry: refused by the provider; the publication stands\n"
	case service.MaterialRegistryUnknown:
		return "registry: unknown (the write outcome was not resolved); the publication stands\n"
	}
	return ""
}

func renderPushFailure(status service.StatusState, err error) string {
	rendered := "push: " + escapeField(string(status))
	if detail := publicationFailureDetail(err); detail != "" {
		rendered += " (" + detail + ")"
	}
	return rendered + "\n"
}

func publicationFailureDetail(err error) string {
	if err == nil {
		return ""
	}
	fields := make([]string, 0, 3)
	if staged, ok := err.(interface{ Stage() string }); ok {
		fields = append(fields, "stage="+escapeField(staged.Stage()))
	}
	if reasoned, ok := err.(interface{ Reason() string }); ok {
		fields = append(fields, "reason="+escapeField(reasoned.Reason()))
	}
	if class := publicationFailureClass(err); class != "" {
		fields = append(fields, "class="+class)
	}
	if provider := publicationFailureProvider(err); provider != "" {
		fields = append(fields, "provider="+provider)
	}
	return strings.Join(fields, " ")
}

func publicationFailureProvider(err error) string {
	var refused interface {
		Class() error
		Reason() string
	}
	if !errors.As(err, &refused) {
		return ""
	}
	return escapeField(refused.Reason())
}

func publicationFailureClass(err error) string {
	switch {
	case errors.Is(err, atproto.ErrInsufficientPublicationScope):
		return "insufficient_publication_scope"
	case errors.Is(err, atproto.ErrBatchRejected):
		return "batch_rejected"
	case errors.Is(err, atproto.ErrPublicationQueued):
		return "publication_queued"
	case errors.Is(err, atproto.ErrFenceLost):
		return "fence_lost"
	case errors.Is(err, context.Canceled), errors.Is(err, context.DeadlineExceeded):
		return "canceled"
	}
	return ""
}

func pushExit(status service.StatusState) error {
	switch status {
	case service.StatusCommitted, service.StatusNoOp:
		return nil
	case service.StatusRejected, service.StatusConflicted:
		return urfave.Exit("push refused", 3)
	default:
		return urfave.Exit("push did not complete", 4)
	}
}

func publicationDropTargets(command *urfave.Command) ([]string, error) {
	if !command.IsSet("drop-target") {
		return nil, nil
	}
	values := command.StringSlice("drop-target")
	dropped := make([]string, 0, len(values))
	for _, value := range values {
		if value == "" {
			return nil, usageExit("--drop-target requires a target id")
		}
		dropped = append(dropped, value)
	}
	sort.Strings(dropped)
	for index := 1; index < len(dropped); index++ {
		if dropped[index-1] == dropped[index] {
			return nil, usageExit("--drop-target names " + escapeField(dropped[index]) + " more than once")
		}
	}
	return dropped, nil
}

func runTargets(args []string, stdout, stderr io.Writer, env func(string) string) int {
	exitCode := 0
	root := newTargetsCommand(stdout, stderr, env, &exitCode)
	arguments := append([]string{"targets"}, args...)
	ctx := context.Background()
	if err := root.Run(ctx, arguments); err != nil && exitCode == 0 {
		root.ExitErrHandler(ctx, root, err)
	}
	return exitCode
}

func newTargetsCommand(stdout, stderr io.Writer, env func(string) string, exitCode *int) *urfave.Command {
	usageHandler := func(_ context.Context, _ *urfave.Command, err error, _ bool) error {
		return urfave.Exit("usage: "+escapeField(err.Error()), 2)
	}
	commandOptions := func(command *urfave.Command) *urfave.Command {
		command.Suggest = false
		command.DefaultCommand = ""
		command.UseShortOptionHandling = false
		command.EnableShellCompletion = false
		command.ReadArgsFromStdin = false
		command.OnUsageError = usageHandler
		return command
	}

	idFlag := &urfave.StringFlag{Name: "id", Usage: "target identifier", OnlyOnce: true}
	modeFlag := &urfave.StringFlag{Name: "mode", Usage: "target consent mode", OnlyOnce: true}
	excludeFlag := &urfave.StringSliceFlag{Name: "exclude", Usage: "file exclusion pattern"}
	categoryFlag := &urfave.StringSliceFlag{Name: "category", Usage: "GNOME category identifier"}
	sourceFlag := &urfave.StringFlag{Name: "source", Usage: "target source: files or gnome", OnlyOnce: true}
	presetFlag := &urfave.StringFlag{Name: "preset", Usage: "preset identifier", OnlyOnce: true}
	addCategoryFlag := &urfave.StringSliceFlag{Name: "category", Usage: "GNOME category identifier"}

	list := commandOptions(&urfave.Command{
		Name: "list",
		Action: func(_ context.Context, command *urfave.Command) error {
			if command.NArg() != 0 {
				return usageExit("targets list takes no arguments")
			}
			_, current, err := loadTargetsConfig(env)
			if err != nil {
				return err
			}
			return writeCommandOutput(command, listTargets(current))
		},
	})

	add := commandOptions(&urfave.Command{
		Name: "add",
		Flags: []urfave.Flag{
			idFlag, modeFlag, excludeFlag, sourceFlag, presetFlag, addCategoryFlag,
		},
		DisableSliceFlagSeparator: true,
		Action: func(ctx context.Context, command *urfave.Command) error {
			options := addOptions{
				id:         command.String("id"),
				idSet:      command.IsSet("id"),
				mode:       config.Mode(command.String("mode")),
				modeSet:    command.IsSet("mode"),
				excludes:   command.StringSlice("exclude"),
				source:     command.String("source"),
				sourceSet:  command.IsSet("source"),
				preset:     command.String("preset"),
				presetSet:  command.IsSet("preset"),
				categories: command.StringSlice("category"),
			}
			if err := validateAddOptions(command, options, command.Args().Slice()); err != nil {
				return err
			}
			selection, err := resolveAddSelection(options, command.Args().Slice())
			if err != nil {
				return err
			}
			output, err := updateTargetsConfig(
				ctx,
				env,
				func(paths platform.Paths, current config.Config) (config.Config, string, error) {
					return addTarget(options, selection, paths, current)
				},
			)
			if err != nil {
				return err
			}
			return writeCommandOutput(command, output)
		},
	})

	remove := commandOptions(&urfave.Command{
		Name: "remove",
		Action: func(ctx context.Context, command *urfave.Command) error {
			if command.NArg() != 1 || command.Args().First() == "" {
				return usageExit("usage: dottie targets remove <id>")
			}
			output, err := updateTargetsConfig(
				ctx,
				env,
				func(_ platform.Paths, current config.Config) (config.Config, string, error) {
					return removeTarget(command.Args().First(), current)
				},
			)
			if err != nil {
				return err
			}
			return writeCommandOutput(command, output)
		},
	})

	mode := commandOptions(&urfave.Command{
		Name: "mode",
		Action: func(ctx context.Context, command *urfave.Command) error {
			if command.NArg() != 2 || command.Args().First() == "" || command.Args().Get(1) == "" {
				return usageExit("usage: dottie targets mode <id> <auto-apply|review|backup-only>")
			}
			output, err := updateTargetsConfig(
				ctx,
				env,
				func(_ platform.Paths, current config.Config) (config.Config, string, error) {
					return setTargetMode(command.Args().First(), config.Mode(command.Args().Get(1)), current)
				},
			)
			if err != nil {
				return err
			}
			return writeCommandOutput(command, output)
		},
	})

	approve := commandOptions(&urfave.Command{
		Name:                      "approve",
		Flags:                     []urfave.Flag{idFlag, presetFlag, categoryFlag},
		DisableSliceFlagSeparator: true,
		Action: func(ctx context.Context, command *urfave.Command) error {
			id := command.String("id")
			values := []flagValue{
				{name: "id", value: id},
				{name: "preset", value: command.String("preset")},
			}
			for _, category := range command.StringSlice("category") {
				values = append(values, flagValue{name: "category", value: category})
			}
			if err := rejectFlagValues(command, values); err != nil {
				return err
			}
			if command.NArg() != 0 {
				return usageExit("targets approve takes no positional arguments")
			}
			if !command.IsSet("id") || id == "" {
				return usageExit("targets approve requires --id")
			}
			categories, err := approveCategories(command)
			if err != nil {
				return err
			}
			output, err := updateTargetsConfig(
				ctx,
				env,
				func(_ platform.Paths, current config.Config) (config.Config, string, error) {
					return approveGNOMETarget(id, categories, current)
				},
			)
			if err != nil {
				return err
			}
			return writeCommandOutput(command, output)
		},
	})

	categories := commandOptions(&urfave.Command{
		Name: "categories",
		Action: func(_ context.Context, command *urfave.Command) error {
			if command.NArg() != 0 {
				return usageExit("targets categories takes no arguments")
			}
			output, err := listGNOMECategories()
			if err != nil {
				return err
			}
			return writeCommandOutput(command, output)
		},
	})

	root := commandOptions(&urfave.Command{
		Name:     "targets",
		Commands: []*urfave.Command{list, add, remove, mode, approve, categories},
		Action: func(_ context.Context, _ *urfave.Command) error {
			return usageExit("expected list, add, remove, mode, approve or categories")
		},
		Writer:    stdout,
		ErrWriter: stderr,
	})
	root.Writer = stdout
	root.ErrWriter = stderr
	root.ExitErrHandler = func(_ context.Context, command *urfave.Command, err error) {
		code := 1
		if exitError, ok := errors.AsType[urfave.ExitCoder](err); ok {
			code = exitError.ExitCode()
		}
		if code >= 3 {
			code = 2
		}
		if code != 1 && code != 2 {
			code = 1
		}
		if message := escapeErrorMessage(err.Error()); message != "" {
			fmt.Fprintf(command.ErrWriter, "dottie: %s\n", message)
		}
		*exitCode = code
	}
	return root
}

func usageExit(message string) error {
	return urfave.Exit("usage: "+message, 2)
}

func writeCommandOutput(command *urfave.Command, output string) error {
	if _, err := io.WriteString(command.Root().Writer, output); err != nil {
		return urfave.Exit("cannot write command output", 1)
	}
	return nil
}

func loadTargetsConfig(env func(string) string) (platform.Paths, config.Config, error) {
	paths, err := platform.Resolve(env)
	if err != nil {
		return platform.Paths{}, config.Config{}, urfave.Exit(err.Error(), 1)
	}
	current, err := config.Load(paths)
	if err != nil {
		return platform.Paths{}, config.Config{}, urfave.Exit(err.Error(), 1)
	}
	return paths, current, nil
}

func listTargets(current config.Config) string {
	if len(current.Targets) == 0 {
		return "no targets selected\n"
	}
	var output strings.Builder
	for _, target := range current.Targets {
		selector := "gnome"
		count := 0
		if target.Source == model.SourceFiles && target.Root != nil {
			selector = "files:" + string(target.Root.Base)
			if target.Root.Path != "." {
				selector += "/" + target.Root.Path
			}
			count = len(target.Root.Exclude)
		}
		fmt.Fprintf(
			&output,
			"%s\t%s\t%s\texcludes=%d\n",
			escapeField(target.ID),
			escapeField(string(target.ModeOrDefault(current.Defaults))),
			escapeField(selector),
			count,
		)
	}
	return output.String()
}

func filesPresetRoot(p *preset.Preset) (preset.Root, error) {
	if p == nil {
		return preset.Root{}, urfave.Exit("files preset is required", 1)
	}
	if len(p.Roots) == 0 {
		return preset.Root{}, urfave.Exit("preset "+escapeField(p.ID)+" declares no roots", 1)
	}
	if len(p.Roots) != 1 {
		return preset.Root{}, urfave.Exit(
			fmt.Sprintf(
				"preset %s declares %d roots; multi-root files presets are not supported",
				escapeField(p.ID),
				len(p.Roots),
			),
			1,
		)
	}
	return p.Roots[0], nil
}

func addTarget(
	options addOptions,
	selection addSelection,
	paths platform.Paths,
	current config.Config,
) (config.Config, string, error) {
	if selection.source == sourceGNOME {
		return addSettingsTarget(options, selection, paths, current)
	}
	return addFilesTarget(options, selection, paths, current)
}

func addFilesTarget(
	options addOptions,
	selection addSelection,
	paths platform.Paths,
	current config.Config,
) (config.Config, string, error) {
	var root config.Root
	requestedID := options.id
	requestedExcludes := len(options.excludes) > 0
	if selection.preset != nil {
		declared := selection.preset.Roots[0]
		absolute := filepath.Join(rootBasePath(paths, declared.Base), filepath.FromSlash(declared.Path))
		resolved, err := config.ResolveSelectionForAdoption(paths, absolute, declared.Kind)
		if err != nil {
			return current, "", urfave.Exit(err.Error(), 1)
		}
		if resolved.Base != declared.Base || resolved.Path != declared.Path || resolved.Kind != declared.Kind {
			return current, "", urfave.Exit(
				"preset "+escapeField(selection.preset.ID)+" root resolves to files:"+
					escapeField(string(resolved.Base)+"/"+resolved.Path)+" here and cannot be added as files:"+
					escapeField(string(declared.Base)+"/"+declared.Path),
				1,
			)
		}
		root = resolved
		root.Exclude = uniqueStrings(
			append(append([]string(nil), declared.Exclude...), options.excludes...),
		)
		requestedExcludes = true
		if !options.idSet {
			requestedID = selection.preset.ID
		}
	} else {
		resolved, err := config.ResolveSelection(paths, selection.path)
		if err != nil {
			return current, "", urfave.Exit(err.Error(), 1)
		}
		root = resolved
		root.Exclude = uniqueStrings(append([]string(nil), options.excludes...))
	}
	id := requestedID
	if id == "" {
		id = config.DeriveID(root.Base, root.Path)
	}
	target := config.Target{ID: id, Source: model.SourceFiles, Root: &root}
	if options.modeSet {
		target.Mode = options.mode
	}
	if err := (config.Config{Version: config.Version, Targets: []config.Target{target}}).Validate(); err != nil {
		return current, "", urfave.Exit(err.Error(), 1)
	}
	for _, existing := range current.Targets {
		if !sameRoot(existing.Root, target.Root) {
			continue
		}
		if (requestedID != "" && requestedID != existing.ID) || (options.modeSet && options.mode != existing.Mode) ||
			(requestedExcludes && !sameStringSet(root.Exclude, existingExcludes(existing.Root))) {
			return current, "", urfave.Exit(
				fmt.Sprintf(
					"selection already belongs to %s; use 'targets mode' or 'targets remove' to change it",
					escapeField(existing.ID),
				),
				1,
			)
		}
		return current, "already selected " + escapeField(existing.ID) + "\n", nil
	}
	if err := config.CheckAddition(current, paths, target); err != nil {
		return current, "", urfave.Exit(err.Error(), 1)
	}
	current.Targets = append(current.Targets, target)
	selector := "files:" + string(root.Base) + "/" + root.Path
	mode := target.ModeOrDefault(current.Defaults)
	return current, fmt.Sprintf(
		"added %s (%s, mode %s)\n",
		escapeField(id),
		escapeField(selector),
		escapeField(string(mode)),
	), nil
}

func addSettingsTarget(
	options addOptions,
	selection addSelection,
	paths platform.Paths,
	current config.Config,
) (config.Config, string, error) {
	policy, err := config.ApprovedGNOMEPolicy(selection.categories)
	if err != nil {
		return current, "", urfave.Exit(err.Error(), 1)
	}
	if existing, found := current.Target(options.id); found {
		if existing.Source != model.SourceGNOME {
			return current, "", urfave.Exit(
				"target "+escapeField(options.id)+" is already a "+escapeField(string(existing.Source))+
					" target; remove it first",
				1,
			)
		}
		if options.modeSet && options.mode != existing.ModeOrDefault(current.Defaults) {
			return current, "", urfave.Exit(
				"target "+escapeField(options.id)+" is already configured with mode "+
					escapeField(string(existing.ModeOrDefault(current.Defaults)))+"; use 'targets mode' to change it",
				1,
			)
		}
		if sameGNOMEPolicy(existing.GNOMEPolicy, policy) {
			return current, "already approved " + escapeField(options.id) + " (" +
				gnomePolicySummary(policy) + ")\n", nil
		}
		return current, "", urfave.Exit(
			"target "+escapeField(options.id)+" already exists; use 'targets approve' to change its categories",
			1,
		)
	}
	target := config.Target{ID: options.id, Source: model.SourceGNOME, GNOMEPolicy: &policy}
	if options.modeSet {
		target.Mode = options.mode
	}
	if err := (config.Config{Version: config.Version, Targets: []config.Target{target}}).Validate(); err != nil {
		return current, "", urfave.Exit(err.Error(), 1)
	}
	if err := config.CheckAddition(current, paths, target); err != nil {
		return current, "", urfave.Exit(err.Error(), 1)
	}
	current.Targets = append(current.Targets, target)
	mode := target.ModeOrDefault(current.Defaults)
	return current, fmt.Sprintf(
		"added %s (gnome, %s, mode %s)\n",
		escapeField(options.id),
		gnomePolicySummary(policy),
		escapeField(string(mode)),
	), nil
}

func gnomePolicySummary(policy config.GNOMEPolicy) string {
	return fmt.Sprintf(
		"categories=%s, matrix=%d, digest=%s",
		escapeField(strings.Join(policy.Categories, ",")),
		policy.MatrixVersion,
		escapeField(policy.KeyDigest),
	)
}

type modeError struct{ value string }

func (e modeError) Error() string {
	return "invalid mode \"" + escapeField(e.value) + "\""
}

type addOptions struct {
	id         string
	idSet      bool
	mode       config.Mode
	modeSet    bool
	excludes   []string
	source     string
	sourceSet  bool
	preset     string
	presetSet  bool
	categories []string
}

const (
	sourceFiles = "files"
	sourceGNOME = "gnome"
)

type addSelection struct {
	source     string
	path       string
	preset     *preset.Preset
	categories []string
}

func validateAddOptions(command *urfave.Command, options addOptions, arguments []string) error {
	if err := rejectFlagValues(command, options.flagValues()); err != nil {
		return err
	}
	if options.presetSet && len(options.categories) != 0 {
		return usageExit("targets add takes --preset or --category, not both")
	}
	if options.presetSet && len(arguments) != 0 {
		return usageExit("targets add takes a selection path or --preset, not both")
	}
	if options.idSet && options.id == "" {
		return usageExit("missing value for --id")
	}
	if options.modeSet && options.mode == "" {
		return usageExit("missing value for --mode")
	}
	if slices.Contains(options.excludes, "") {
		return usageExit("missing value for --exclude")
	}
	if options.modeSet && !validMode(options.mode) {
		return urfave.Exit(modeError{value: string(options.mode)}.Error(), 1)
	}
	if options.sourceSet && options.source == "" {
		return usageExit("missing value for --source")
	}
	if options.sourceSet && options.source != sourceFiles && options.source != sourceGNOME {
		return usageExit("unknown source " + escapeField(options.source) + "; use files or gnome")
	}
	if options.presetSet && options.preset == "" {
		return usageExit("missing value for --preset")
	}
	if slices.Contains(options.categories, "") {
		return usageExit("missing value for --category")
	}
	return nil
}

func rejectFlagValues(command *urfave.Command, values []flagValue) error {
	for _, candidate := range values {
		if swallowsFlag(command, candidate.value) {
			return usageExit("--" + candidate.name + " must not take another flag as its value; write --" +
				candidate.name + "=VALUE")
		}
	}
	return nil
}

func swallowsFlag(command *urfave.Command, value string) bool {
	name, found := strings.CutPrefix(value, "--")
	if !found || name == "" {
		return false
	}
	for _, flag := range command.Flags {
		if slices.Contains(flag.Names(), name) {
			return true
		}
	}
	return false
}

type flagValue struct {
	name  string
	value string
}

func (options addOptions) flagValues() []flagValue {
	values := []flagValue{
		{name: "id", value: options.id},
		{name: "mode", value: string(options.mode)},
		{name: "source", value: options.source},
		{name: "preset", value: options.preset},
	}
	for _, category := range options.categories {
		values = append(values, flagValue{name: "category", value: category})
	}
	for _, exclude := range options.excludes {
		values = append(values, flagValue{name: "exclude", value: exclude})
	}
	return values
}

func resolveAddSelection(options addOptions, arguments []string) (addSelection, error) {
	selection := addSelection{source: sourceFiles}
	if options.presetSet {
		selected, err := preset.Lookup(options.preset)
		if err != nil {
			return addSelection{}, urfave.Exit(err.Error(), 1)
		}
		selection.preset = &selected
		selection.source = string(selected.Source)
	}
	if options.sourceSet && selection.source != options.source {
		if selection.preset != nil {
			return addSelection{}, usageExit(
				"preset " + escapeField(selection.preset.ID) + " declares source " +
					escapeField(string(selection.preset.Source)) + ", not " + escapeField(options.source),
			)
		}
		selection.source = options.source
	}
	if selection.source == sourceGNOME {
		return resolveGNOMEAddSelection(options, selection, arguments)
	}
	return resolveFilesAddSelection(options, selection, arguments)
}

func resolveGNOMEAddSelection(
	options addOptions,
	selection addSelection,
	arguments []string,
) (addSelection, error) {
	if len(arguments) != 0 {
		return addSelection{}, usageExit("targets add --source gnome takes no selection path")
	}
	if !options.idSet {
		return addSelection{}, usageExit("targets add --source gnome requires --id")
	}
	if selection.preset != nil && len(options.categories) != 0 {
		return addSelection{}, usageExit("targets add takes --preset or --category, not both")
	}
	if selection.preset == nil && len(options.categories) == 0 {
		return addSelection{}, usageExit("targets add --source gnome requires --preset or --category")
	}
	if len(options.excludes) != 0 {
		return addSelection{}, usageExit("targets add --source gnome does not take --exclude")
	}
	if selection.preset != nil {
		selection.categories = append([]string(nil), selection.preset.Categories...)
		return selection, nil
	}
	selection.categories = append([]string(nil), options.categories...)
	return selection, nil
}

func resolveFilesAddSelection(options addOptions, selection addSelection, arguments []string) (
	addSelection,
	error,
) {
	if len(options.categories) != 0 {
		return addSelection{}, usageExit("targets add --category requires --source gnome")
	}
	if selection.preset != nil {
		if len(arguments) != 0 {
			return addSelection{}, usageExit("targets add takes a selection path or --preset, not both")
		}
		if _, err := filesPresetRoot(selection.preset); err != nil {
			return addSelection{}, err
		}
		return selection, nil
	}
	if len(arguments) != 1 {
		return addSelection{}, usageExit("targets add requires exactly one selection path")
	}
	if !filepath.IsAbs(arguments[0]) {
		return addSelection{}, usageExit("selection path must be absolute")
	}
	selection.path = arguments[0]
	return selection, nil
}

func validMode(mode config.Mode) bool {
	return mode == config.AutoApply || mode == config.Review || mode == config.BackupOnly
}

func removeTarget(id string, current config.Config) (config.Config, string, error) {
	index := -1
	for i, target := range current.Targets {
		if target.ID == id {
			index = i
			break
		}
	}
	if index < 0 {
		return current, "", urfave.Exit("unknown target "+escapeField(id), 1)
	}
	current.Targets = append(current.Targets[:index], current.Targets[index+1:]...)
	return current, "removed " + escapeField(id) + "\n", nil
}

func setTargetMode(id string, mode config.Mode, current config.Config) (config.Config, string, error) {
	if !validMode(mode) {
		return current, "", urfave.Exit("invalid target mode "+escapeField(string(mode)), 1)
	}
	for i := range current.Targets {
		if current.Targets[i].ID != id {
			continue
		}
		current.Targets[i].Mode = mode
		return current, fmt.Sprintf("mode for %s set to %s\n", escapeField(id), escapeField(string(mode))), nil
	}
	return current, "", urfave.Exit("unknown target "+escapeField(id), 1)
}

func listGNOMECategories() (string, error) {
	catalog, err := matrix.Categories()
	if err != nil {
		return "", urfave.Exit("cannot read the GNOME category catalog", 1)
	}
	var output strings.Builder
	for _, category := range catalog {
		fmt.Fprintf(&output, "%s\tkeys=%d\n", escapeField(category.ID), len(category.Keys))
	}
	return output.String(), nil
}

func approveCategories(command *urfave.Command) ([]string, error) {
	presetID := command.String("preset")
	presetSet := command.IsSet("preset")
	if presetSet && presetID == "" {
		return nil, usageExit("missing value for --preset")
	}
	categories := command.StringSlice("category")
	if slices.Contains(categories, "") {
		return nil, usageExit("missing value for --category")
	}
	if presetSet && len(categories) != 0 {
		return nil, usageExit("targets approve takes --preset or --category, not both")
	}
	if !presetSet && len(categories) == 0 {
		return nil, usageExit("targets approve requires --preset or --category")
	}
	if !presetSet {
		return categories, nil
	}
	selected, err := preset.Lookup(presetID)
	if err != nil {
		return nil, urfave.Exit(err.Error(), 1)
	}
	if selected.Source != model.SourceGNOME {
		return nil, urfave.Exit("preset "+escapeField(selected.ID)+" is not a GNOME preset", 1)
	}
	return selected.Categories, nil
}

func approveGNOMETarget(id string, categories []string, current config.Config) (config.Config, string, error) {
	policy, err := config.ApprovedGNOMEPolicy(categories)
	if err != nil {
		return current, "", urfave.Exit(err.Error(), 1)
	}
	summary := gnomePolicySummary(policy)
	for index := range current.Targets {
		target := current.Targets[index]
		if target.ID != id {
			continue
		}
		if target.Source != model.SourceGNOME {
			return current, "", urfave.Exit("target "+escapeField(id)+" is not a GNOME settings target", 1)
		}
		if sameGNOMEPolicy(target.GNOMEPolicy, policy) {
			return current, "already approved " + escapeField(id) + " (" + summary + ")\n", nil
		}
		current.Targets[index].GNOMEPolicy = &policy
		return current, "approved " + escapeField(id) + " (" + summary + ")\n", nil
	}
	return current, "", urfave.Exit(
		"unknown target "+escapeField(id)+"; use 'targets add --source gnome' to create it",
		1,
	)
}

func sameGNOMEPolicy(existing *config.GNOMEPolicy, wanted config.GNOMEPolicy) bool {
	if existing == nil {
		return false
	}
	provided := append([]string(nil), existing.Categories...)
	sort.Strings(provided)
	return existing.Approval == wanted.Approval &&
		existing.MatrixVersion == wanted.MatrixVersion &&
		existing.KeyDigest == wanted.KeyDigest &&
		sameStrings(provided, wanted.Categories)
}

const configUpdateAttempts = 3

func updateTargetsConfig(
	ctx context.Context,
	env func(string) string,
	update func(platform.Paths, config.Config) (config.Config, string, error),
) (string, error) {
	paths, err := platform.Resolve(env)
	if err != nil {
		return "", urfave.Exit(err.Error(), 1)
	}
	store, err := state.Open(paths)
	if err != nil {
		return "", urfave.Exit(err.Error(), 1)
	}
	defer store.Close()
	coordinator, err := service.NewCoordinator(
		service.Dependencies{Config: service.FileConfigPort{Paths: paths}, State: store},
	)
	if err != nil {
		return "", urfave.Exit(err.Error(), 1)
	}
	snapshot, err := config.OpenSnapshot(paths)
	if err != nil {
		return "", urfave.Exit(err.Error(), 1)
	}
	previous := cloneTargetConfig(snapshot.Config)
	updated, unchanged, err := update(paths, snapshot.Config)
	if err != nil {
		return "", err
	}
	if reflect.DeepEqual(updated, previous) {
		return unchanged, nil
	}
	var output string
	err = retryConfigStale(configUpdateAttempts, func() error {
		output = ""
		_, err := coordinator.UpdateConfig(ctx, func(current config.Config) (config.Config, error) {
			next, result, updateErr := update(paths, current)
			output = result
			return next, updateErr
		})
		return err
	})
	if err != nil {
		return "", err
	}
	return output, nil
}

func cloneTargetConfig(current config.Config) config.Config {
	cloned := current
	cloned.Targets = make([]config.Target, len(current.Targets))
	for index, target := range current.Targets {
		if target.Root != nil {
			root := *target.Root
			root.Exclude = append([]string(nil), target.Root.Exclude...)
			target.Root = &root
		}
		if target.GNOMEPolicy != nil {
			policy := *target.GNOMEPolicy
			policy.Categories = append([]string(nil), target.GNOMEPolicy.Categories...)
			target.GNOMEPolicy = &policy
		}
		cloned.Targets[index] = target
	}
	return cloned
}

func retryConfigStale(attempts int, run func() error) error {
	var err error
	for range attempts {
		if err = run(); !errors.Is(err, config.ErrConfigStale) {
			return err
		}
	}
	return err
}

func escapeErrorMessage(value string) string {
	var escaped strings.Builder
	for _, r := range value {
		if r < 0x20 || r == 0x7f {
			fmt.Fprintf(&escaped, "\\x%02X", r)
		} else {
			escaped.WriteRune(r)
		}
	}
	return escaped.String()
}

func escapeField(value string) string {
	var escaped strings.Builder
	for _, r := range value {
		switch {
		case r == '\\':
			escaped.WriteString("\\\\")
		case r < 0x20 || r == 0x7f:
			fmt.Fprintf(&escaped, "\\x%02X", r)
		default:
			escaped.WriteRune(r)
		}
	}
	return escaped.String()
}

func uniqueStrings(values []string) []string {
	seen := make(map[string]struct{}, len(values))
	unique := make([]string, 0, len(values))
	for _, value := range values {
		if _, exists := seen[value]; exists {
			continue
		}
		seen[value] = struct{}{}
		unique = append(unique, value)
	}
	return unique
}

func sameStrings(a, b []string) bool {
	if len(a) != len(b) {
		return false
	}
	for i := range a {
		if a[i] != b[i] {
			return false
		}
	}
	return true
}

func sameStringSet(a, b []string) bool {
	left := append([]string(nil), a...)
	right := append([]string(nil), b...)
	sort.Strings(left)
	sort.Strings(right)
	return sameStrings(left, right)
}

func sameRoot(a, b *config.Root) bool {
	if a == nil || b == nil {
		return a == nil && b == nil
	}
	return a.Base == b.Base && a.Path == b.Path && a.Kind == b.Kind
}

func existingExcludes(root *config.Root) []string {
	if root == nil {
		return nil
	}
	return root.Exclude
}

func newAccountDefaultCommand(
	openKeyring accountKeyringFactory,
	options accountSessionOptions,
) *urfave.Command {
	return &urfave.Command{
		Name:  "default",
		Usage: "set, show or clear the account DID used when neither --did nor --handle is given",
		Flags: []urfave.Flag{
			&urfave.StringFlag{Name: "did", Usage: "account DID to select by default", OnlyOnce: true},
			&urfave.StringFlag{
				Name:     "handle",
				Usage:    "account handle to resolve and select by default",
				OnlyOnce: true,
			},
			&urfave.BoolFlag{Name: "clear", Usage: "remove the configured default account DID", OnlyOnce: true},
		},
		Action: func(ctx context.Context, command *urfave.Command) error {
			if command.NArg() != 0 {
				return usageExit("account default accepts no positional arguments")
			}
			if command.Bool("clear") && (command.IsSet("did") || command.IsSet("handle")) {
				return usageExit("account default accepts --did, --handle or --clear, not more than one")
			}
			if command.Bool("clear") {
				return setAndRenderDefaultAccountDID(command, options.env, "")
			}
			if command.IsSet("did") && command.IsSet("handle") {
				return usageExit("account default accepts --did or --handle, not both")
			}
			if command.IsSet("did") {
				did := command.String("did")
				if did == "" {
					return usageExit("missing value for --did")
				}
				if _, err := syntax.ParseDID(did); err != nil {
					return usageExit("--did must be a valid account DID")
				}
				return setAndRenderDefaultAccountDID(command, options.env, did)
			}
			if command.IsSet("handle") {
				handle := command.String("handle")
				if handle == "" {
					return usageExit("missing value for --handle")
				}
				if _, err := syntax.ParseHandle(handle); err != nil {
					return usageExit("--handle must be a valid account handle")
				}
				did, _, err := accountTarget(ctx, command, openKeyring, options)
				if err != nil {
					return accountCommandFailure(err)
				}
				return setAndRenderDefaultAccountDID(command, options.env, did)
			}
			current, err := loadDefaultAccountDID(options.env)
			if err != nil {
				return err
			}
			return writeCommandOutput(command, renderDefaultAccountDID(current))
		},
	}
}

func setAndRenderDefaultAccountDID(command *urfave.Command, env func(string) string, did string) error {
	if err := setDefaultAccountDID(env, did); err != nil {
		return err
	}
	return writeCommandOutput(command, renderDefaultAccountDID(did))
}

func renderDefaultAccountDID(did string) string {
	if did == "" {
		return "default account DID: none\n"
	}
	return "default account DID: " + escapeField(did) + "\n"
}

func loadDefaultAccountDID(env func(string) string) (string, error) {
	paths, err := platform.Resolve(env)
	if err != nil {
		return "", err
	}
	current, err := config.Load(paths)
	if err != nil {
		return "", err
	}
	return current.DefaultDID, nil
}

func setDefaultAccountDID(env func(string) string, did string) error {
	paths, err := platform.Resolve(env)
	if err != nil {
		return err
	}
	for range configUpdateAttempts {
		snapshot, err := config.OpenSnapshot(paths)
		if err != nil {
			return err
		}
		if snapshot.Config.DefaultDID == did {
			return nil
		}
		_, err = config.Update(paths, snapshot.Token, func(current config.Config) (config.Config, error) {
			current.DefaultDID = did
			return current, nil
		})
		if err == nil {
			return nil
		}
		if !errors.Is(err, config.ErrConfigStale) {
			return err
		}
	}
	return errors.New("configuration changed while the default account DID was being stored; retry")
}
