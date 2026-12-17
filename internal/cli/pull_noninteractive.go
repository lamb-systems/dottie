package cli

import (
	"context"
	"io"
	"strconv"
	"strings"

	urfave "github.com/urfave/cli/v3"

	"github.com/lamb-systems/dottie/internal/config"
	"github.com/lamb-systems/dottie/internal/model"
	"github.com/lamb-systems/dottie/internal/platform"
	"github.com/lamb-systems/dottie/internal/publicationstate"
	"github.com/lamb-systems/dottie/internal/service"
)

const pullNonInteractiveReviewHeader = "pull: review skipped by --non-interactive"

func runPullNonInteractive(
	ctx context.Context,
	input pullApplyPlanRequest,
	preparation pullApplyPreparation,
) error {
	if !preparation.AcceptOnly && !preparation.applies() && preparation.Adoption == nil {
		if len(preparation.Skipped) == 0 {
			return nil
		}
		if _, err := io.WriteString(
			input.Command.Root().ErrWriter,
			renderPullSkipped(preparation.Skipped),
		); err != nil {
			return urfave.Exit(nonInteractiveRefusal("the skip report could not be written"), 3)
		}
		return nil
	}
	if input.Bound && preparation.Staged.StateToken == ([32]byte{}) {
		staged, err := service.StagePublicationAccept(ctx, service.PublicationAcceptStageRequest{
			Directory: preparation.Sources.stateDir(), Binding: input.Binding,
			FloorRevision: input.Floor.Revision, Observation: pullApplyObservation(input.View),
			Payloads: preparation.Material.Payloads, Entries: preparation.Material.Entries,
		})
		if err != nil {
			return pullAcceptStagingFailure(input.label(), err)
		}
		preparation.Observation = pullApplyObservation(input.View)
		preparation.Staged = staged
	}
	if _, err := io.WriteString(
		input.Command.Root().ErrWriter,
		renderPullNonInteractiveReview(preparation),
	); err != nil {
		return urfave.Exit(nonInteractiveRefusal("the review could not be written"), 3)
	}
	current, err := publicationstate.Inspect(ctx, preparation.Sources.stateDir(), input.Binding)
	if err != nil {
		if input.Bound || !publicationPositionAbsent(err) {
			return urfave.Exit(
				nonInteractiveRefusal("the accepted floor changed after the review was written"),
				3,
			)
		}
	} else if current.Present != input.Present || current.Floor.Revision != input.Floor.Revision {
		return urfave.Exit(
			nonInteractiveRefusal("the accepted floor changed after the review was written"),
			3,
		)
	}
	if deletes := pullPlanDeletes(preparation.Plan); len(deletes) != 0 {
		return urfave.Exit(nonInteractiveDeleteRefusal(len(deletes)), 3)
	}
	summary := ""
	expected := preparation.Sources.Token
	if preparation.Adoption != nil {
		committed, err := commitPullAdoption(ctx, preparation.Sources.Paths, preparation.Adoption)
		if err != nil {
			return err
		}
		if err := pullVerifyCommittedAdoption(committed, preparation); err != nil {
			return err
		}
		preparation.Sources.Configuration = committed.Config
		preparation.Request.Configuration = committed.Config
		preparation.SettingsRequest.Configuration = committed.Config
		expected = committed.Token
		summary = renderPullApplyAdoptionCreated(preparation.Adoption)
	}
	guard, err := pullHoldConfigurationGuard(ctx, preparation.Sources.Paths, expected)
	if err != nil {
		return err
	}
	defer guard.Release()
	if preparation.Staged.StateToken == ([32]byte{}) {
		if !input.Bound {
			store, err := openPublicationPositionStore(preparation.Sources.stateDir(), input.Binding)
			if err != nil {
				return pullProvisionRefusal(input.Command, err)
			}
			if err := store.Close(); err != nil {
				return pullProvisionRefusal(input.Command, err)
			}
		}
		staged, err := service.StagePublicationAccept(ctx, service.PublicationAcceptStageRequest{
			Directory: preparation.Sources.stateDir(), Binding: input.Binding,
			FloorRevision: input.Floor.Revision, Observation: pullApplyObservation(input.View),
			Payloads: preparation.Material.Payloads, Entries: preparation.Material.Entries,
		})
		if err != nil {
			if preparation.AcceptOnly {
				return pullAcceptPositionStagingFailure(input.label(), preparation.Adopted, err)
			}
			return pullAcceptStagingFailure(input.label(), err)
		}
		preparation.Observation = pullApplyObservation(input.View)
		preparation.Staged = staged
	}
	switch {
	case preparation.AcceptOnly:
		if err := pullNonInteractiveAcceptFence(ctx, input, preparation); err != nil {
			return err
		}
		output, acceptErr := acceptPullPosition(ctx, input, preparation, summary)
		if acceptErr != nil {
			return acceptErr
		}
		return writePullNonInteractiveResult(input, output)
	case preparation.applies():
		output, applyErr := applyPullPreparation(ctx, input, preparation, summary)
		if applyErr != nil {
			return applyErr
		}
		return writePullNonInteractiveResult(input, output)
	}
	if summary == "" {
		return nil
	}
	summary += "pull: matches; the target is now configured; nothing else was changed\n"
	return writePullNonInteractiveResult(input, summary)
}

func nonInteractiveRefusal(reason string) string {
	return "pull refused: " + reason + "; no target, file, setting or floor changed"
}

func nonInteractiveDeleteRefusal(count int) string {
	return "pull refused: the plan deletes " + strconv.Itoa(count) +
		" local file(s) and --non-interactive never applies a delete; " +
		"re-run dottie pull without the flag, review it, then confirm; " +
		"no target, file, setting or floor changed"
}

func pullPlanDeletes(plan service.PublicationApplyPlan) []service.PublicationApplyPlanEntry {
	deletes := make([]service.PublicationApplyPlanEntry, 0)
	for _, entry := range plan.Entries {
		if entry.Operation == service.PublicationApplyDelete {
			deletes = append(deletes, entry)
		}
	}
	return deletes
}

func writePullNonInteractiveResult(input pullApplyPlanRequest, output string) error {
	if err := writeCommandOutput(input.Command, output); err != nil {
		return urfave.Exit(input.label()+" changed local state but its result could not be written", 4)
	}
	return nil
}

func pullVerifyCommittedAdoption(committed config.Snapshot, preparation pullApplyPreparation) error {
	if preparation.Adoption == nil {
		return nil
	}
	proposed := preparation.Request.Configuration.Targets
	if len(committed.Config.Targets) != len(proposed) ||
		!pullAdoptionApplied(committed.Config, proposed) {
		return urfave.Exit(
			"pull refused: the adopted targets saved to the configuration are not the ones reviewed; "+
				"no file, setting or floor changed",
			3,
		)
	}
	return nil
}

func pullHoldConfigurationGuard(
	ctx context.Context,
	paths platform.Paths,
	expected config.Token,
) (service.ConfigGuard, error) {
	_, token, guard, err := service.FileConfigPort{Paths: paths}.Acquire(ctx)
	if err != nil {
		return nil, urfave.Exit(
			nonInteractiveRefusal("the local configuration cannot be locked or read"),
			3,
		)
	}
	if token != expected {
		guard.Release()
		return nil, urfave.Exit(
			nonInteractiveRefusal("the local configuration changed after the review was written"),
			3,
		)
	}
	return guard, nil
}

func pullNonInteractiveAcceptFence(
	ctx context.Context,
	input pullApplyPlanRequest,
	preparation pullApplyPreparation,
) error {
	request := preparation.Request
	request.Configuration = preparation.Sources.Configuration
	plan, err := service.PlanPublicationApply(ctx, request)
	if err != nil {
		return pullApplyRefusal(input.Command, input.label(), err)
	}
	if plan.Changes != 0 {
		return urfave.Exit(
			"pull refused: local files changed after the review was written; nothing was accepted",
			3,
		)
	}
	if len(preparation.SettingsPlan.Operations) == 0 || preparation.SettingsRequest.Backend == nil {
		return nil
	}
	settings := preparation.SettingsRequest
	settings.Configuration = preparation.Sources.Configuration
	settingsPlan, err := service.PlanPublicationSettings(ctx, settings)
	if err != nil {
		return urfave.Exit(
			"pull refused: the published settings changed after the review was written; nothing was accepted",
			3,
		)
	}
	if settingsPlan.Changes != 0 {
		return urfave.Exit(
			"pull refused: local settings changed after the review was written; nothing was accepted",
			3,
		)
	}
	return nil
}

func renderPullNonInteractiveReview(preparation pullApplyPreparation) string {
	var output strings.Builder
	output.WriteString(pullNonInteractiveReviewHeader + "\n")
	output.WriteString(renderPullApplyAdoption(preparation.Adoption))
	if preparation.AcceptOnly {
		output.WriteString(renderPullAcceptPosition(preparation.Plan, preparation.Material))
		output.WriteString(renderPullSkipped(preparation.Skipped))
		return output.String()
	}
	output.WriteString(renderPullApplyPlan(preparation.Plan))
	output.WriteString(renderPullSettingsReview(preparation.Sources.Configuration, preparation.SettingsPlan))
	output.WriteString(renderPullSkipped(preparation.Skipped))
	return output.String()
}

func renderPullSettingsReview(configuration config.Config, plan service.PublicationSettingsPlan) string {
	if len(plan.Operations) == 0 {
		return ""
	}
	var output strings.Builder
	for _, operation := range plan.Operations {
		prefix := "apply: setting set "
		if operation.Reset {
			prefix = "apply: setting reset "
		}
		output.WriteString(prefix)
		output.WriteString(escapeField(operation.TargetID) + " " + escapeField(operation.SchemaID) + " " +
			escapeField(operation.Path) + " " + escapeField(operation.Key) + "\n")
	}
	for _, target := range configuration.Targets {
		if target.Source != model.SourceGNOME || target.GNOMEPolicy == nil {
			continue
		}
		output.WriteString("pull: settings policy " + escapeField(target.ID) + " " +
			renderPullGNOMEPolicy(target.GNOMEPolicy) + "\n")
	}
	return output.String()
}
