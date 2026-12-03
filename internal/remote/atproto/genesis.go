package atproto

import (
	"context"
	"errors"
	"fmt"

	"github.com/lamb-systems/dottie/internal/publication"
)

var (
	ErrDottiePublicationPresent = errors.New(
		"genesis refused: the account repository already contains a Dottie publication",
	)
	ErrDottieVaultPresent = errors.New(
		"genesis refused: the repository already publishes this vault fingerprint",
	)
	ErrDottiePublicationAmbiguous = errors.New(
		"genesis refused: the repository has unclassifiable Dottie state",
	)
	ErrDottieRegistryGrantRequired = errors.New(
		"genesis refused: an additional vault requires the registry grant",
	)
	ErrGenesisPreflightUnavailable = errors.New("genesis preflight could not verify the repository")
)

var dottiePublicationCollections = map[string]struct{}{
	VaultHeadNSID:            {},
	VaultControlNSID:         {},
	VaultSnapshotNSID:        {},
	VaultPolicyNSID:          {},
	VaultCertificateNSID:     {},
	VaultCheckpointNSID:      {},
	VaultAttestationNSID:     {},
	publication.HeadNSID:     {},
	publication.SnapshotNSID: {},
	publication.RegistryNSID: {},
}

func PreflightPublicationLayout(
	ctx context.Context,
	reader RevisionReader,
	transport Transport,
	did string,
	vault [32]byte,
) (publication.KeyLayout, error) {
	if transport == nil || did == "" || !validDID(did) || reader.DIDDocumentID != did {
		return "", fmt.Errorf("%w: authenticated revision reader and DID are required", ErrBatchRejected)
	}
	reader.Transport = transport
	revision, err := reader.Read(ctx, did)
	if err != nil {
		return "", fmt.Errorf(
			"%w: cannot verify whether the repository holds a Dottie publication: %w",
			ErrGenesisPreflightUnavailable,
			err,
		)
	}
	records := revision.Records()
	for key := range revision.Membership() {
		if _, present := dottiePublicationCollections[key.Collection]; present &&
			key.Collection != publication.HeadNSID &&
			key.Collection != publication.SnapshotNSID &&
			key.Collection != publication.RegistryNSID {
			return "", fmt.Errorf("%w: collection %s", ErrDottiePublicationPresent, key.Collection)
		}
	}
	heads := make(map[[32]byte]publication.KeyLayout)
	selfPresent := false
	for key := range revision.Membership() {
		if key.Collection != publication.HeadNSID {
			continue
		}
		layout, keyVault, err := publication.SplitHeadRKey(key.RKey)
		if err != nil {
			return "", fmt.Errorf("%w: invalid head key", ErrGenesisPreflightUnavailable)
		}
		proven, found := records[key]
		if !found {
			return "", fmt.Errorf("%w: missing head record", ErrGenesisPreflightUnavailable)
		}
		head, err := publication.DecodeHead(proven.Data)
		if err != nil {
			return "", fmt.Errorf("%w: invalid head record", ErrGenesisPreflightUnavailable)
		}
		if layout == publication.KeyLayoutExtra && keyVault != head.Vault {
			return "", fmt.Errorf("%w: head key does not match its record", ErrGenesisPreflightUnavailable)
		}
		if _, duplicate := heads[head.Vault]; duplicate {
			return "", fmt.Errorf("%w: duplicate head for one vault", ErrGenesisPreflightUnavailable)
		}
		heads[head.Vault] = layout
		if layout == publication.KeyLayoutOriginal {
			selfPresent = true
		}
	}
	if _, present := heads[vault]; present {
		return "", fmt.Errorf("%w: vault %x", ErrDottieVaultPresent, vault)
	}
	if len(heads) == 0 {
		for key := range revision.Membership() {
			if key.Collection == publication.SnapshotNSID || key.Collection == publication.RegistryNSID {
				return "", fmt.Errorf("%w: collection %s", ErrDottiePublicationAmbiguous, key.Collection)
			}
		}
		return publication.KeyLayoutOriginal, nil
	}
	if !selfPresent {
		return "", ErrDottiePublicationAmbiguous
	}
	return publication.KeyLayoutExtra, nil
}
