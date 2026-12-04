package cli

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"sort"
	"strings"
	"time"

	urfave "github.com/urfave/cli/v3"

	"github.com/lamb-systems/dottie/internal/config"
	"github.com/lamb-systems/dottie/internal/platform"
	"github.com/lamb-systems/dottie/internal/publication"
	"github.com/lamb-systems/dottie/internal/publicationstate"
	"github.com/lamb-systems/dottie/internal/remote/atproto"
	"github.com/lamb-systems/dottie/internal/service"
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
