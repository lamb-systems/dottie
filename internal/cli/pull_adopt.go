package cli

import (
	"bytes"
	"context"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"reflect"
	"slices"
	"sort"
	"strconv"
	"strings"

	"github.com/bluesky-social/indigo/atproto/syntax"
	urfave "github.com/urfave/cli/v3"

	"github.com/lamb-systems/dottie/internal/config"
	"github.com/lamb-systems/dottie/internal/model"
	"github.com/lamb-systems/dottie/internal/platform"
	"github.com/lamb-systems/dottie/internal/preset"
	"github.com/lamb-systems/dottie/internal/publication"
	"github.com/lamb-systems/dottie/internal/publicationstate"
	"github.com/lamb-systems/dottie/internal/service"
	"github.com/lamb-systems/dottie/internal/state"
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

const (
	publicationProposalFileVersion = 1
	publicationProposalFilePrefix  = "proposal-"
	publicationProposalFileSuffix  = ".json"
	publicationProposalFileLimit   = 2 * publication.MaxFileSetRecordBytes
)

var (
	errProposalRecordUnsafe    = errors.New("retained publication proposal is not an owned private regular file")
	errProposalRecordInvalid   = errors.New("retained publication proposal is unreadable or invalid")
	errProposalRecordDuplicate = errors.New("retained publication proposal already exists")
	errProposalRecordTooLarge  = errors.New("retained publication proposal exceeds the size bound")
)

type proposalBindingFile struct {
	AccountDID string `json:"account_did"`
	Backend    string `json:"backend"`
	Repository string `json:"repository"`
	Vault      string `json:"vault"`
	Layout     string `json:"layout,omitempty"`
}

func (binding *proposalBindingFile) UnmarshalJSON(data []byte) error {
	decoder := json.NewDecoder(bytes.NewReader(data))
	token, err := decoder.Token()
	if err != nil {
		return errProposalRecordInvalid
	}
	if delim, ok := token.(json.Delim); !ok || delim != '{' {
		return errProposalRecordInvalid
	}
	seen := make(map[string]struct{}, 5)
	for decoder.More() {
		keyToken, err := decoder.Token()
		if err != nil {
			return errProposalRecordInvalid
		}
		key, ok := keyToken.(string)
		if !ok {
			return errProposalRecordInvalid
		}
		if _, exists := seen[key]; exists {
			return errProposalRecordInvalid
		}
		seen[key] = struct{}{}
		switch key {
		case "account_did":
			err = decoder.Decode(&binding.AccountDID)
		case "backend":
			err = decoder.Decode(&binding.Backend)
		case "repository":
			err = decoder.Decode(&binding.Repository)
		case "vault":
			err = decoder.Decode(&binding.Vault)
		case "layout":
			var raw json.RawMessage
			if err = decoder.Decode(&raw); err == nil {
				if bytes.Equal(raw, []byte("null")) {
					return errProposalRecordInvalid
				}
				var value string
				if err = json.Unmarshal(raw, &value); err == nil {
					if value == "" {
						return errProposalRecordInvalid
					}
					binding.Layout = value
				}
			}
		default:
			return errProposalRecordInvalid
		}
		if err != nil {
			return errProposalRecordInvalid
		}
	}
	if _, err := decoder.Token(); err != nil {
		return errProposalRecordInvalid
	}
	if _, err := decoder.Token(); !errors.Is(err, io.EOF) {
		return errProposalRecordInvalid
	}
	return nil
}

type proposalRecordFile struct {
	Version            uint64              `json:"version"`
	Binding            proposalBindingFile `json:"binding"`
	DatabaseID         string              `json:"database_id"`
	Generation         uint64              `json:"generation"`
	FloorRevision      uint64              `json:"floor_revision"`
	CandidateRecordCID string              `json:"candidate_record_cid"`
	Form               string              `json:"form,omitempty"`
	Segments           string              `json:"segments"`
	Drop               []string            `json:"drop,omitempty"`
	PayloadsDigest     string              `json:"payloads_digest"`
	SelectionDigest    string              `json:"selection_digest"`
	SelectionRevision  uint64              `json:"selection_revision"`
	ApprovalDigest     string              `json:"approval_digest"`
	ApprovalRevision   uint64              `json:"approval_revision"`
	PublicationID      string              `json:"publication_id"`
	Lifecycle          string              `json:"lifecycle"`
	Consumed           bool                `json:"consumed"`
	Confirmation       string              `json:"confirmation"`
}

type publicationProposalStore struct {
	directory string
}

func newPublicationProposalStore(directory string) publicationProposalStore {
	return publicationProposalStore{directory: directory}
}

func encodeProposalRecord(record service.PublicationProposalRecord) ([]byte, error) {
	file := proposalRecordFile{
		Version: record.Version,
		Binding: proposalBindingFile{
			AccountDID: record.Binding.AccountDID, Backend: string(record.Binding.Backend),
			Repository: record.Binding.Repository, Vault: hex.EncodeToString(record.Binding.Vault[:]),
			Layout: string(record.Binding.KeyLayout),
		},
		DatabaseID:         hex.EncodeToString(record.DatabaseID[:]),
		Generation:         record.Generation,
		FloorRevision:      record.FloorRevision,
		CandidateRecordCID: hex.EncodeToString(record.CandidateRecordCID),
		Form:               string(record.Form),
		Segments:           base64.StdEncoding.EncodeToString(record.Segments),
		Drop:               append([]string(nil), record.Drop...),
		PayloadsDigest:     hex.EncodeToString(record.PayloadsDigest[:]),
		SelectionDigest:    hex.EncodeToString(record.Review.SelectionDigest[:]),
		SelectionRevision:  record.Review.SelectionRevision,
		ApprovalDigest:     hex.EncodeToString(record.Review.ApprovalDigest[:]),
		ApprovalRevision:   record.Review.ApprovalRevision,
		PublicationID:      hex.EncodeToString(record.PublicationID[:]),
		Lifecycle:          string(record.Lifecycle),
		Consumed:           record.Consumed,
		Confirmation:       hex.EncodeToString(record.Confirmation[:]),
	}
	encoded, err := json.Marshal(file)
	if err != nil {
		return nil, errProposalRecordInvalid
	}
	return append(encoded, '\n'), nil
}

func encodeProposalFile(record service.PublicationProposalRecord) ([]byte, error) {
	encoded, err := encodeProposalRecord(record)
	if err != nil {
		return nil, err
	}
	if len(encoded) > publicationProposalFileLimit {
		return nil, errProposalRecordTooLarge
	}
	return encoded, nil
}

func decodeProposalRecord(encoded []byte) (service.PublicationProposalRecord, error) {
	decoder := json.NewDecoder(bytes.NewReader(encoded))
	decoder.DisallowUnknownFields()
	var file proposalRecordFile
	if err := decoder.Decode(&file); err != nil {
		return service.PublicationProposalRecord{}, errProposalRecordInvalid
	}
	var trailing any
	if err := decoder.Decode(&trailing); !errors.Is(err, io.EOF) {
		return service.PublicationProposalRecord{}, errProposalRecordInvalid
	}
	vaultID, err := decodeFixedHex(file.Binding.Vault, 32)
	if err != nil {
		return service.PublicationProposalRecord{}, errProposalRecordInvalid
	}
	if layout := publication.KeyLayout(file.Binding.Layout); !layout.Valid() {
		return service.PublicationProposalRecord{}, errProposalRecordInvalid
	}
	record := service.PublicationProposalRecord{
		Version: file.Version,
		Binding: publicationstate.Binding{
			AccountDID: file.Binding.AccountDID, Backend: publicationstate.Backend(file.Binding.Backend),
			Repository: file.Binding.Repository, KeyLayout: publication.KeyLayout(file.Binding.Layout),
		},
		Generation:    file.Generation,
		FloorRevision: file.FloorRevision,
		Form:          publication.PayloadForm(file.Form),
		Review: publicationstate.LocalReviewContext{
			SelectionRevision: file.SelectionRevision, ApprovalRevision: file.ApprovalRevision,
		},
		Lifecycle: publicationstate.AttemptLifecycle(file.Lifecycle),
		Consumed:  file.Consumed,
		Drop:      append([]string(nil), file.Drop...),
	}
	copy(record.Binding.Vault[:], vaultID)
	for _, field := range []struct {
		encoded string
		length  int
		target  []byte
	}{
		{file.DatabaseID, 32, record.DatabaseID[:]},
		{file.PublicationID, 16, record.PublicationID[:]},
		{file.Confirmation, 32, record.Confirmation[:]},
		{file.SelectionDigest, 32, record.Review.SelectionDigest[:]},
		{file.ApprovalDigest, 32, record.Review.ApprovalDigest[:]},
	} {
		decoded, err := decodeFixedHex(field.encoded, field.length)
		if err != nil {
			return service.PublicationProposalRecord{}, errProposalRecordInvalid
		}
		copy(field.target, decoded)
	}
	if record.CandidateRecordCID, err = decodeHexField(file.CandidateRecordCID); err != nil {
		return service.PublicationProposalRecord{}, err
	}
	if record.Segments, err = decodeProposalSegments(file.Segments); err != nil {
		return service.PublicationProposalRecord{}, err
	}
	payloadsDigest, err := decodeFixedHex(file.PayloadsDigest, 32)
	if err != nil {
		return service.PublicationProposalRecord{}, errProposalRecordInvalid
	}
	copy(record.PayloadsDigest[:], payloadsDigest)
	if err := service.VerifyPublicationProposalRecord(record); err != nil {
		return service.PublicationProposalRecord{}, errProposalRecordInvalid
	}
	return record, nil
}

func decodeProposalSegments(value string) ([]byte, error) {
	for _, decode := range []func(string) ([]byte, error){
		base64.StdEncoding.DecodeString,
		hex.DecodeString,
	} {
		decoded, err := decode(value)
		if err != nil || len(decoded) == 0 {
			continue
		}
		if _, err := publicationstate.DecodeSegmentSummaries(decoded); err != nil {
			continue
		}
		return decoded, nil
	}
	return nil, errProposalRecordInvalid
}

func decodeHexField(value string) ([]byte, error) {
	decoded, err := hex.DecodeString(value)
	if err != nil || len(decoded) == 0 {
		return nil, errProposalRecordInvalid
	}
	return decoded, nil
}

func proposalRecordName(publicationID [16]byte) string {
	return publicationProposalFilePrefix + hex.EncodeToString(publicationID[:]) + publicationProposalFileSuffix
}

func (store publicationProposalStore) path(publicationID [16]byte) string {
	return filepath.Join(store.directory, proposalRecordName(publicationID))
}

func (store publicationProposalStore) List(ctx context.Context) ([]service.PublicationProposalRecord, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	entries, err := os.ReadDir(store.directory)
	if err != nil {
		return nil, errProposalRecordInvalid
	}
	names := make([]string, 0, len(entries))
	for _, entry := range entries {
		if strings.HasPrefix(entry.Name(), publicationProposalFilePrefix) &&
			strings.HasSuffix(entry.Name(), publicationProposalFileSuffix) {
			names = append(names, entry.Name())
		}
	}
	sort.Strings(names)
	records := make([]service.PublicationProposalRecord, 0, len(names))
	for _, name := range names {
		record, err := store.read(filepath.Join(store.directory, name))
		if err != nil {
			return nil, err
		}
		records = append(records, record)
	}
	return records, nil
}

func (store publicationProposalStore) read(path string) (service.PublicationProposalRecord, error) {
	encoded, err := readProposalFile(path)
	if err != nil {
		return service.PublicationProposalRecord{}, err
	}
	defer clear(encoded)
	return decodeProposalRecord(encoded)
}

func readProposalFile(path string) ([]byte, error) {
	before, err := os.Lstat(path)
	if err != nil || !ownedPrivateRegularFile(before) {
		return nil, errProposalRecordUnsafe
	}
	file, err := os.Open(path)
	if err != nil {
		return nil, errProposalRecordUnsafe
	}
	defer file.Close()
	info, err := file.Stat()
	if err != nil || !ownedPrivateRegularFile(info) || !os.SameFile(before, info) {
		return nil, errProposalRecordUnsafe
	}
	encoded, err := io.ReadAll(io.LimitReader(file, publicationProposalFileLimit+1))
	if err != nil || len(encoded) > publicationProposalFileLimit {
		clear(encoded)
		return nil, errProposalRecordInvalid
	}
	return encoded, nil
}

func (store publicationProposalStore) Issue(ctx context.Context, record service.PublicationProposalRecord) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	if err := service.VerifyPublicationProposalRecord(record); err != nil {
		return err
	}
	encoded, err := encodeProposalFile(record)
	if err != nil {
		return err
	}
	defer clear(encoded)
	file, err := os.OpenFile(store.path(record.PublicationID), os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0o600)
	if err != nil {
		return errProposalRecordDuplicate
	}
	if _, err := file.Write(encoded); err != nil {
		_ = file.Close()
		_ = os.Remove(store.path(record.PublicationID))
		return errProposalRecordInvalid
	}
	if err := file.Sync(); err != nil {
		_ = file.Close()
		_ = os.Remove(store.path(record.PublicationID))
		return errProposalRecordInvalid
	}
	if err := file.Close(); err != nil {
		_ = os.Remove(store.path(record.PublicationID))
		return errProposalRecordInvalid
	}
	return nil
}

func (store publicationProposalStore) Consume(ctx context.Context, publicationID [16]byte) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	record, err := store.read(store.path(publicationID))
	if err != nil {
		return err
	}
	if record.Consumed {
		return nil
	}
	record.Consumed = true
	encoded, err := encodeProposalFile(record)
	if err != nil {
		return err
	}
	defer clear(encoded)
	path := store.path(publicationID)
	temporary, err := os.CreateTemp(store.directory, ".dottie-proposal-*")
	if err != nil {
		return errProposalRecordInvalid
	}
	temporaryPath := temporary.Name()
	defer os.Remove(temporaryPath)
	if err := temporary.Chmod(0o600); err != nil {
		_ = temporary.Close()
		return errProposalRecordInvalid
	}
	if _, err := temporary.Write(encoded); err != nil {
		_ = temporary.Close()
		return errProposalRecordInvalid
	}
	if err := temporary.Sync(); err != nil {
		_ = temporary.Close()
		return errProposalRecordInvalid
	}
	if err := temporary.Close(); err != nil {
		return errProposalRecordInvalid
	}
	if err := os.Rename(temporaryPath, path); err != nil {
		return errProposalRecordInvalid
	}
	return nil
}

func (store publicationProposalStore) Delete(ctx context.Context, publicationID [16]byte) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	if err := os.Remove(store.path(publicationID)); err != nil && !errors.Is(err, os.ErrNotExist) {
		return errProposalRecordInvalid
	}
	return nil
}

func ownedPrivateRegularFile(info os.FileInfo) bool {
	return info.Mode().IsRegular() && info.Mode().Perm()&0o077 == 0
}

func runPosition(
	args []string,
	stdout, stderr io.Writer,
	env func(string) string,
	openKeyring accountKeyringFactory,
) int {
	exitCode := 0
	command := newPositionCommand(stdout, stderr, &exitCode, env, productionAccountDIDSource(openKeyring, env))
	arguments := append([]string{"dottie"}, args...)
	ctx := context.Background()
	if err := command.Run(ctx, arguments); err != nil && exitCode == 0 {
		command.ExitErrHandler(ctx, command, err)
	}
	return exitCode
}

func newPositionCommand(
	stdout, stderr io.Writer,
	exitCode *int,
	env func(string) string,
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
	status := configure(&urfave.Command{
		Name:  "status",
		Usage: "inspect local publication positions",
		Flags: []urfave.Flag{
			&urfave.StringFlag{Name: "did", Usage: "signed-in account DID", OnlyOnce: true},
			&urfave.StringFlag{Name: "handle", Usage: "signed-in account handle", OnlyOnce: true},
			&urfave.StringFlag{
				Name:     "vault",
				Usage:    "vault fingerprint or local alias; defaults to every local publication binding",
				OnlyOnce: true,
			},
		},
		Action: func(ctx context.Context, command *urfave.Command) error {
			return runPositionStatus(ctx, command, env, dids)
		},
	})
	root := configure(&urfave.Command{
		Name:     "dottie position",
		Usage:    "inspect the local publication position store",
		Commands: []*urfave.Command{status},
		Action: func(context.Context, *urfave.Command) error {
			return usageExit("expected position status")
		},
		Writer:    stdout,
		ErrWriter: stderr,
	})
	root.ExitErrHandler = func(_ context.Context, command *urfave.Command, err error) {
		code := 1
		if exitError, ok := errors.AsType[urfave.ExitCoder](err); ok {
			code = exitError.ExitCode()
		}
		if code != 2 && code != 3 {
			code = 1
		}
		*exitCode = code
		if message := escapeErrorMessage(err.Error()); message != "" {
			fmt.Fprintf(command.ErrWriter, "dottie: %s\n", message)
		}
	}
	return root
}

func runPositionStatus(
	ctx context.Context,
	command *urfave.Command,
	env func(string) string,
	dids accountDIDSource,
) error {
	if command.NArg() != 0 {
		return usageExit("position status takes no positional arguments")
	}
	origin, err := resolveAccountDID(ctx, command, dids)
	if err != nil {
		return accountDIDRefusal("position status", err)
	}
	if err := writeResolvedAccount(command, origin); err != nil {
		return err
	}
	did, err := syntax.ParseDID(command.String("did"))
	if err != nil {
		return usageExit("--did must be a valid account DID")
	}
	selector := vaultSelector{}
	if command.IsSet("vault") {
		selector, err = parseVaultSelector(command.String("vault"))
		if err != nil {
			return usageExit("--vault must be a 32-byte hexadecimal identifier or a lowercase alias")
		}
	}
	paths, err := platform.Resolve(env)
	if err != nil {
		return refused(errors.New("publication state location is unavailable"))
	}
	layout, layoutErr := readPublicationStateLayout(paths)
	if selector.Alias != "" {
		vault, aliasErr := resolveLocalVaultAlias(ctx, selector.Alias, did.String(), paths)
		if aliasErr != nil {
			return positionAliasRefusal(selector.Alias, aliasErr)
		}
		selector.Fingerprint = vault
	}
	if selector.Fingerprint != ([32]byte{}) {
		return inspectPositionVault(ctx, command, paths, layout, layoutErr, did.String(), selector.Fingerprint)
	}
	if layoutErr != nil {
		return refused(layoutErr)
	}
	directories := layout.forAccountAll(did.String())
	switch len(directories) {
	case 0:
		if _, bindingErr := publicationstate.ReadBinding(paths.PublicationStateDir()); bindingErr != nil {
			return refused(bindingErr)
		}
		return refused(errors.New("no local publication position is recorded for this account"))
	case 1:
		inspection, inspectErr := publicationstate.Inspect(ctx, directories[0].Directory, directories[0].Binding)
		if inspectErr != nil {
			return refused(inspectErr)
		}
		return writeCommandOutput(command, renderInspection(inspection))
	default:
		aliases := positionVaultAliases(ctx, paths, did.String())
		var output strings.Builder
		for _, directory := range directories {
			inspection, inspectErr := publicationstate.Inspect(ctx, directory.Directory, directory.Binding)
			if inspectErr != nil {
				return refused(inspectErr)
			}
			output.WriteString(renderVaultInspection(
				directory.Binding.Vault,
				aliases[directory.Binding.Vault],
				inspection,
			))
		}
		return writeCommandOutput(command, output.String())
	}
}

func inspectPositionVault(
	ctx context.Context,
	command *urfave.Command,
	paths platform.Paths,
	layout publicationStateLayout,
	layoutErr error,
	accountDID string,
	vault [32]byte,
) error {
	directory := paths.PublicationStateDir()
	binding := publicationstate.Binding{
		AccountDID: accountDID,
		Backend:    publicationstate.BackendPublicRepo,
		Repository: "at://" + accountDID,
		Vault:      vault,
	}
	found := false
	if layoutErr == nil {
		for _, entry := range layout.forAccountAll(accountDID) {
			if entry.Binding.Vault == vault {
				directory = entry.Directory
				binding = entry.Binding
				found = true
				break
			}
		}
	}
	if !found && layoutErr == nil {
		selected, selectionErr := publicationStateDirectory(paths, vault, accountDID)
		if selectionErr == nil {
			directory = selected
		} else if !errors.Is(selectionErr, errPublicationStoreUnsafe) {
			return refused(selectionErr)
		}
	}
	inspection, err := publicationstate.Inspect(ctx, directory, binding)
	if err != nil {
		return refused(err)
	}
	return writeCommandOutput(command, renderInspection(inspection))
}

func positionAliasRefusal(alias string, err error) error {
	switch {
	case errors.Is(err, service.ErrAmbiguousVaultSelection):
		return urfave.Exit(
			"position status refused: the alias "+escapeField(alias)+
				" names more than one local vault; pass the 32-byte fingerprint; nothing was changed",
			3,
		)
	case errors.Is(err, state.ErrStateLocked):
		return urfave.Exit(
			"position status refused: the local state store is in use, so the alias "+
				escapeField(alias)+" cannot be resolved; pass the 32-byte fingerprint or retry; nothing was changed",
			3,
		)
	case errors.Is(err, service.ErrNoVaultSelection):
		return urfave.Exit(
			"position status refused: no local vault records the alias "+escapeField(alias)+
				"; pass the 32-byte fingerprint; nothing was changed",
			3,
		)
	default:
		return refused(err)
	}
}

func positionVaultAliases(
	ctx context.Context,
	paths platform.Paths,
	accountDID string,
) map[[32]byte]string {
	aliases := make(map[[32]byte]string)
	if _, err := os.Lstat(filepath.Join(paths.AppStateDir(), "state.db")); err != nil {
		return aliases
	}
	store, err := state.Open(paths)
	if err != nil {
		return aliases
	}
	defer func() { _ = store.Close() }()
	selections, err := store.VaultSelections(ctx)
	if err != nil {
		return aliases
	}
	for _, selection := range selections {
		if selection.AccountDID == accountDID && selection.Alias != "" {
			aliases[selection.Vault] = selection.Alias
		}
	}
	for _, selection := range selections {
		if selection.AccountDID == "" && selection.Alias != "" {
			if _, exists := aliases[selection.Vault]; !exists {
				aliases[selection.Vault] = selection.Alias
			}
		}
	}
	return aliases
}

func renderVaultInspection(
	vault [32]byte,
	alias string,
	inspection publicationstate.Inspection,
) string {
	prefix := "position: vault=" + hex.EncodeToString(vault[:])
	if alias != "" {
		prefix += " alias=" + escapeField(alias)
	}
	if !inspection.Present {
		return prefix + " empty\n"
	}
	provenance := "first"
	if inspection.Floor.Provenance == publicationstate.ProvenanceReplace {
		provenance = "replace"
	}
	return fmt.Sprintf(
		"%s revision=%d generation=%d provenance=%s sequence=%d\n",
		prefix,
		inspection.Floor.Revision,
		inspection.Floor.Generation,
		provenance,
		inspection.Floor.Sequence,
	)
}

func renderInspection(inspection publicationstate.Inspection) string {
	if !inspection.Present {
		return "position: empty\n"
	}
	provenance := "first"
	if inspection.Floor.Provenance == publicationstate.ProvenanceReplace {
		provenance = "replace"
	}
	return fmt.Sprintf(
		"position: revision=%d generation=%d provenance=%s sequence=%d\n",
		inspection.Floor.Revision,
		inspection.Floor.Generation,
		provenance,
		inspection.Floor.Sequence,
	)
}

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

const help = `Dottie — directory-first preference sync for Linux and GNOME, through your Atmosphere account

Usage:
  dottie help
  dottie version
  dottie targets list
  dottie targets add [--source SOURCE] [--id ID] [--mode MODE] [--exclude PATTERN]... (PATH | --preset PRESET)
  dottie targets add --source gnome --id ID [--mode MODE] (--preset PRESET | --category CATEGORY)...
  dottie targets remove <id>
  dottie targets mode <id> <auto-apply|review|backup-only>
  dottie targets approve --id ID (--preset PRESET | --category CATEGORY)...
  dottie targets categories
  dottie plan --from FILE [--json]
  dottie status
  dottie position status [--did DID | --handle HANDLE] [--vault ID]
  dottie push [--did DID | --handle HANDLE] [--vault HEX] [--device-id ID] [--confirm HEX | --non-interactive]
  dottie pull [--did DID | --handle HANDLE] [--vault HEX] [--settings ID=(CATEGORY[,CATEGORY] | @PRESET)]... [--confirm HEX | --non-interactive]
  dottie sync [--did DID | --handle HANDLE] [--vault HEX] [--confirm HEX]
  dottie account login --handle HANDLE [--no-browser] [--timeout DURATION]
  dottie account default [--did DID | --handle HANDLE | --clear]
  dottie account status [--did DID | --handle HANDLE] [--refresh]
  dottie account logout [--did DID | --handle HANDLE] [--remote]
  dottie account bootstrap --vault-name NAME --device-id ID [--did DID | --handle HANDLE]
`

func Run(args []string, stdout, stderr io.Writer) int {
	if len(args) == 0 {
		return printOutput(stdout, stderr, help)
	}
	if args[0] == "targets" {
		return runTargets(args[1:], stdout, stderr, os.Getenv)
	}
	if args[0] == "position" {
		return runPosition(
			args[1:],
			stdout,
			stderr,
			os.Getenv,
			func() (accountKeyring, error) { return platform.NewKeyring() },
		)
	}
	switch args[0] {
	case "status":
		return runManual(args, stdout, stderr, os.Getenv)
	case "pull":
		return runPull(args, stdout, stderr, func() (accountKeyring, error) { return platform.NewKeyring() }, os.Getenv)
	case "push":
		return runPush(args, stdout, stderr, func() (accountKeyring, error) { return platform.NewKeyring() }, os.Getenv)
	case "sync":
		return runSync(args, stdout, stderr, func() (accountKeyring, error) { return platform.NewKeyring() }, os.Getenv)
	}
	if args[0] == "plan" {
		return runPlan(args[1:], stdout, stderr)
	}
	if args[0] == "account" {
		return runAccount(args[1:], stdout, stderr, func() (accountKeyring, error) {
			return platform.NewKeyring()
		})
	}
	if len(args) != 1 {
		switch args[0] {
		case "help", "--help", "-h", "version", "--version":
			fmt.Fprintln(stderr, "dottie: expected one command; run 'dottie help'")
		default:
			fmt.Fprintf(stderr, "dottie: unsupported command %q; run 'dottie help'\n", args[0])
		}
		return 2
	}

	switch args[0] {
	case "help", "--help", "-h":
		return printOutput(stdout, stderr, help)
	case "version", "--version":
		return printOutput(stdout, stderr, "dottie dev (scaffold)\n")
	default:
		fmt.Fprintf(stderr, "dottie: unsupported command %q; run 'dottie help'\n", args[0])
		return 2
	}
}

func printOutput(stdout, stderr io.Writer, text string) int {
	if _, err := io.WriteString(stdout, text); err != nil {
		fmt.Fprintln(stderr, "dottie: cannot write command output")
		return 1
	}
	return 0
}
