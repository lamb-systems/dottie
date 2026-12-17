package cli

import (
	"context"
	"errors"
	"fmt"
	"path/filepath"
	"reflect"
	"slices"
	"strconv"
	"strings"

	urfave "github.com/urfave/cli/v3"

	"github.com/lamb-systems/dottie/internal/config"
	"github.com/lamb-systems/dottie/internal/model"
	"github.com/lamb-systems/dottie/internal/platform"
	"github.com/lamb-systems/dottie/internal/preset"
	"github.com/lamb-systems/dottie/internal/service"
)

func pullApplyAdoption(
	sources pullApplySources,
	material pullApplyMaterial,
	input pullApplyPlanRequest,
) (config.Config, *pullApplyTargetAdoption, []string, error) {
	if input.Label != "" && input.Label != "pull" {
		return sources.Configuration, nil, nil, nil
	}
	if len(material.Targets) == 0 {
		return sources.Configuration, nil, nil, nil
	}
	return pullAdoptPublishedTargets(sources, material, input)
}

func pullAdoptPublishedTargets(
	sources pullApplySources,
	material pullApplyMaterial,
	input pullApplyPlanRequest,
) (config.Config, *pullApplyTargetAdoption, []string, error) {
	selected := make(map[string]struct{}, len(input.Settings))
	for _, settings := range input.Settings {
		selected[settings.TargetID] = struct{}{}
		if _, ok := pullPublishedTarget(material.Targets, settings.TargetID, model.SourceGNOME); !ok {
			return config.Config{}, nil, nil, pullAdoptionRefusal(
				input, "the published position names no settings target "+escapeField(settings.TargetID),
			)
		}
		existing, found := pullTargetByID(sources.Configuration, settings.TargetID)
		if !found {
			continue
		}
		if existing.Source != model.SourceGNOME {
			return config.Config{}, nil, nil, pullAdoptionRefusal(
				input, "target "+escapeField(settings.TargetID)+" is not a settings target",
			)
		}
		policy, err := config.ApprovedGNOMEPolicy(settings.Categories)
		if err != nil {
			return config.Config{}, nil, nil, pullAdoptionFailure(input, err)
		}
		if !samePullGNOMEPolicy(existing.GNOMEPolicy, policy) {
			return config.Config{}, nil, nil, pullAdoptionRefusal(
				input,
				"settings target "+escapeField(
					settings.TargetID,
				)+" is already configured; run dottie targets approve to change it",
			)
		}
	}

	configuration := sources.Configuration
	adopted := make([]config.Target, 0, len(material.Targets))
	skipped := make([]string, 0)
	appendTarget := func(target config.Target) error {
		if err := config.CheckAddition(configuration, sources.Paths, target); err != nil {
			return pullAdoptionFailure(
				input, fmt.Errorf("target %s cannot be adopted (%w)", pullTargetSelector(target), err),
			)
		}
		next := configuration
		next.Targets = append(append([]config.Target(nil), configuration.Targets...), target)
		configuration = next
		adopted = append(adopted, target)
		return nil
	}

	for _, published := range material.Targets {
		if published.Source != model.SourceFiles || published.Root == nil || published.Validate() != nil {
			continue
		}
		selector := pullPortableSelector(*published.Root)
		if _, configured := pullTargetByID(sources.Configuration, published.ID); configured {
			continue
		}
		if owner, configured := pullFilesRootOwner(sources.Paths, configuration, *published.Root); configured {
			if owner.ID != published.ID {
				return config.Config{}, nil, nil, pullAdoptionRefusal(
					input,
					"the published target "+escapeField(published.ID)+" shares its root with local target "+escapeField(
						owner.ID,
					)+"; align the target identifiers",
				)
			}
			continue
		}
		target, err := pullAdoptFilesTarget(sources, published)
		if errors.Is(err, errPullAdoptionDescriptor) {
			return config.Config{}, nil, nil, pullAdoptionRefusal(input, err.Error())
		}
		if err != nil {
			skipped = append(skipped, pullAdoptionSkipReason(selector, published.Root.Kind, err))
			continue
		}
		if err := appendTarget(target); err != nil {
			skipped = append(skipped, "target "+escapeField(selector)+" is not configured; "+escapeField(err.Error()))
			continue
		}
	}

	for _, settings := range input.Settings {
		if _, found := pullTargetByID(configuration, settings.TargetID); found {
			continue
		}
		published, ok := pullPublishedTarget(material.Targets, settings.TargetID, model.SourceGNOME)
		if !ok {
			continue
		}
		policy, err := config.ApprovedGNOMEPolicy(settings.Categories)
		if err != nil {
			return config.Config{}, nil, nil, pullAdoptionFailure(input, err)
		}
		target := config.Target{
			ID: published.ID, Source: model.SourceGNOME, Mode: config.Review, GNOMEPolicy: &policy,
		}
		if err := appendTarget(target); err != nil {
			return config.Config{}, nil, nil, err
		}
	}

	for _, published := range material.Targets {
		if published.Source != model.SourceGNOME {
			continue
		}
		if _, configured := pullTargetByID(sources.Configuration, published.ID); configured {
			continue
		}
		if _, chosen := selected[published.ID]; chosen {
			continue
		}
		skipped = append(skipped, "settings target "+escapeField(published.ID)+
			" is not configured; this build does not apply settings")
	}
	slices.Sort(skipped)

	if len(adopted) == 0 {
		return sources.Configuration, nil, skipped, nil
	}
	return configuration, &pullApplyTargetAdoption{ConfigToken: sources.Token, Targets: adopted}, skipped, nil
}

func pullAdoptionSkipReason(selector string, kind model.SelectionKind, err error) string {
	if errors.Is(err, config.ErrSelectionRootMissing) && kind == model.SelectionFile {
		return "target " + escapeField(selector) +
			" is not configured; create its containing directory and re-run dottie pull"
	}
	return "target " + escapeField(selector) +
		" is not configured; create the root and run dottie targets add, or omit it with --drop-target <id> on your next push"
}

func pullAdoptFilesTarget(sources pullApplySources, published model.Target) (config.Target, error) {
	selector := pullPortableSelector(*published.Root)
	provisional := config.Target{
		ID: published.ID, Source: model.SourceFiles,
		Root: &config.Root{Base: published.Root.Base, Path: published.Root.Path, Kind: published.Root.Kind},
	}
	absolute, err := provisional.ResolvedPath(sources.Paths)
	if err != nil {
		return config.Target{}, errors.New("the published target " + selector + " cannot be resolved")
	}
	root, err := config.ResolveSelectionForAdoption(sources.Paths, absolute, published.Root.Kind)
	if err != nil {
		return config.Target{}, err
	}
	if root.Kind != published.Root.Kind {
		return config.Target{}, errors.New("the published target " + selector + " resolves to a different kind")
	}
	adopted := config.Target{ID: published.ID, Source: model.SourceFiles, Mode: config.Review, Root: &root}
	derived, err := adopted.Model()
	if err != nil {
		return config.Target{}, errors.New("the published target " + selector + " cannot be adopted")
	}
	if !reflect.DeepEqual(derived, published) {
		return config.Target{}, fmt.Errorf(
			"%w: the published target %s resolves to %s here and would be republished under a different root",
			errPullAdoptionDescriptor, selector, pullPortableSelector(*derived.Root),
		)
	}
	return adopted, nil
}

func pullFilesRootOwner(
	paths platform.Paths,
	configuration config.Config,
	published model.FileRoot,
) (config.Target, bool) {
	for _, target := range configuration.Targets {
		if target.Source != model.SourceFiles || target.Root == nil {
			continue
		}
		if target.Root.Base == published.Base && target.Root.Path == published.Path &&
			target.Root.Kind == published.Kind {
			return target, true
		}
		resolved, err := target.ResolvedPath(paths)
		if err != nil {
			continue
		}
		canonical, err := platform.RealPath(resolved)
		if err != nil {
			continue
		}
		publishedPath, err := platform.RealPath(filepath.Join(rootBasePath(paths, published.Base), published.Path))
		if err != nil || canonical != publishedPath {
			continue
		}
		return target, true
	}
	return config.Target{}, false
}

func rootBasePath(paths platform.Paths, base model.RootBase) string {
	if base == model.RootHome {
		return paths.Home
	}
	return paths.ConfigHome
}

func pullTargetByID(configuration config.Config, id string) (config.Target, bool) {
	for _, target := range configuration.Targets {
		if target.ID == id {
			return target, true
		}
	}
	return config.Target{}, false
}

func pullPublishedTarget(targets []model.Target, id string, source model.SourceKind) (model.Target, bool) {
	for _, target := range targets {
		if target.ID == id && target.Source == source {
			return target, true
		}
	}
	return model.Target{}, false
}

func samePullGNOMEPolicy(existing *config.GNOMEPolicy, wanted config.GNOMEPolicy) bool {
	if existing == nil {
		return false
	}
	categories := append([]string(nil), existing.Categories...)
	slices.Sort(categories)
	return existing.Approval == wanted.Approval &&
		existing.MatrixVersion == wanted.MatrixVersion &&
		existing.KeyDigest == wanted.KeyDigest &&
		slices.Equal(categories, wanted.Categories)
}

func parsePullSettings(values []string) ([]pullSettingsSelection, error) {
	selections := make([]pullSettingsSelection, 0, len(values))
	seen := make(map[string]struct{}, len(values))
	for _, value := range values {
		id, list, ok := strings.Cut(value, "=")
		if !ok || id == "" || list == "" {
			return nil, usageExit("--settings must be id=CATEGORY[,CATEGORY] or id=@PRESET")
		}
		if _, duplicate := seen[id]; duplicate {
			return nil, usageExit("--settings names target " + escapeField(id) + " more than once")
		}
		seen[id] = struct{}{}
		if presetID, aliased := strings.CutPrefix(list, "@"); aliased {
			if presetID == "" || strings.Contains(presetID, ",") {
				return nil, usageExit("--settings must be id=CATEGORY[,CATEGORY] or id=@PRESET")
			}
			selections = append(selections, pullSettingsSelection{TargetID: id, Preset: presetID})
			continue
		}
		categories := strings.Split(list, ",")
		if slices.Contains(categories, "") || slices.ContainsFunc(categories, func(category string) bool {
			return strings.HasPrefix(category, "@")
		}) {
			return nil, usageExit("--settings must be id=CATEGORY[,CATEGORY] or id=@PRESET")
		}
		selections = append(selections, pullSettingsSelection{TargetID: id, Categories: categories})
	}
	return selections, nil
}

func resolvePullSettingsPresets(selections []pullSettingsSelection) ([]pullSettingsSelection, error) {
	resolved := make([]pullSettingsSelection, 0, len(selections))
	for _, selection := range selections {
		if selection.Preset == "" {
			resolved = append(resolved, selection)
			continue
		}
		selected, err := preset.Lookup(selection.Preset)
		if err != nil {
			return nil, urfave.Exit("pull refused: "+escapeField(err.Error()), 3)
		}
		if selected.Source != model.SourceGNOME {
			return nil, urfave.Exit(
				"pull refused: preset "+escapeField(selected.ID)+" is not a GNOME preset; nothing was changed",
				3,
			)
		}
		selection.Categories = append([]string(nil), selected.Categories...)
		selection.Preset = ""
		resolved = append(resolved, selection)
	}
	return resolved, nil
}

func pullAdoptionFailure(input pullApplyPlanRequest, err error) error {
	return urfave.Exit(input.label()+" refused: "+escapeField(err.Error())+"; nothing was changed", 3)
}

func pullAdoptionRefusal(input pullApplyPlanRequest, reason string) error {
	return urfave.Exit(input.label()+" refused: "+reason+"; nothing was changed", 3)
}

func pullTargetSelector(target config.Target) string {
	if target.Root == nil {
		return string(target.Source)
	}
	return "files:" + string(target.Root.Base) + "/" + target.Root.Path
}

func pullPortableSelector(root model.FileRoot) string {
	return "files:" + string(root.Base) + "/" + root.Path
}

func pullAdoptionSelector(adoption *pullApplyTargetAdoption) string {
	if adoption == nil || len(adoption.Targets) == 0 {
		return ""
	}
	return pullTargetSelector(adoption.Targets[0])
}

func renderPullApplyAdoption(adoption *pullApplyTargetAdoption) string {
	return renderPullApplyAdoptionVerb(adoption, "create")
}

func renderPullApplyAdoptionCreated(adoption *pullApplyTargetAdoption) string {
	return renderPullApplyAdoptionVerb(adoption, "created")
}

func renderPullApplyAdoptionVerb(adoption *pullApplyTargetAdoption, verb string) string {
	if adoption == nil {
		return ""
	}
	var output strings.Builder
	for _, target := range adoption.Targets {
		if target.Source == model.SourceGNOME {
			output.WriteString("adopt: " + verb + " target " + escapeField(target.ID) + " (gnome, " +
				renderPullGNOMEPolicy(target.GNOMEPolicy) + ")\n")
			continue
		}
		output.WriteString("adopt: " + verb + " target " + escapeField(target.ID) + " (" + escapeField(
			pullTargetSelector(target),
		) + ", " + escapeField(string(target.Root.Kind)) + ", mode " + escapeField(string(target.Mode)) + ")\n")
	}
	return output.String()
}

func renderPullGNOMEPolicy(policy *config.GNOMEPolicy) string {
	if policy == nil {
		return "no policy"
	}
	return "categories=" + escapeField(strings.Join(policy.Categories, ",")) +
		", matrix=" + strconv.FormatUint(uint64(policy.MatrixVersion), 10) +
		", digest=" + escapeField(policy.KeyDigest)
}

func renderPullSkipped(lines []string) string {
	var output strings.Builder
	for _, line := range lines {
		output.WriteString("skip: " + line + "\n")
	}
	return output.String()
}

func commitPullAdoption(
	ctx context.Context,
	paths platform.Paths,
	adoption *pullApplyTargetAdoption,
) (config.Snapshot, error) {
	if adoption == nil {
		return config.Snapshot{}, nil
	}
	snapshot, err := service.FileConfigPort{Paths: paths}.Update(
		ctx,
		adoption.ConfigToken,
		func(current config.Config) (config.Config, error) {
			for _, target := range adoption.Targets {
				if err := config.CheckAddition(current, paths, target); err != nil {
					return current, err
				}
				current.Targets = append(current.Targets, target)
			}
			return current, nil
		},
	)
	if err != nil {
		return config.Snapshot{}, urfave.Exit(
			"pull refused: the adopted target could not be created ("+escapeField(err.Error())+"); nothing was applied",
			3,
		)
	}
	if !pullAdoptionApplied(snapshot.Config, adoption.Targets) {
		return config.Snapshot{}, urfave.Exit(
			"pull refused: the configuration does not carry the adopted target; nothing was applied",
			3,
		)
	}
	return snapshot, nil
}

func pullAdoptionApplied(configuration config.Config, targets []config.Target) bool {
	for _, wanted := range targets {
		found := false
		for _, existing := range configuration.Targets {
			if existing.ID != wanted.ID || existing.Source != wanted.Source || existing.Mode != wanted.Mode {
				continue
			}
			if !samePullRoot(existing.Root, wanted.Root) {
				continue
			}
			if !samePullPolicyPointer(existing.GNOMEPolicy, wanted.GNOMEPolicy) {
				continue
			}
			found = true
			break
		}
		if !found {
			return false
		}
	}
	return true
}

func samePullRoot(existing, wanted *config.Root) bool {
	if existing == nil || wanted == nil {
		return existing == nil && wanted == nil
	}
	return existing.Base == wanted.Base && existing.Path == wanted.Path && existing.Kind == wanted.Kind
}

func samePullPolicyPointer(existing, wanted *config.GNOMEPolicy) bool {
	if existing == nil || wanted == nil {
		return existing == nil && wanted == nil
	}
	return samePullGNOMEPolicy(existing, *wanted)
}
