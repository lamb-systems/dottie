package service

import (
	"context"
	"errors"

	"github.com/lamb-systems/dottie/internal/publication"
	"github.com/lamb-systems/dottie/internal/remote/atproto"
)

type RegistryStatus string

const (
	RegistryVerified    RegistryStatus = "verified"
	RegistryAbsent      RegistryStatus = "absent"
	RegistryUnavailable RegistryStatus = "unavailable"
)

var (
	ErrPublicationRegistryInput    = errors.New("publication registry configuration is incomplete")
	ErrPublicationRegistryIdentity = errors.New("publication registry reader refuses the configured identity")
)

type PublicationRegistryConfig struct {
	DID     string
	Session *atproto.Session
	Reader  atproto.RevisionReader
}

type PublishedRegistry struct {
	Status  RegistryStatus
	Vaults  []publication.RegistryEntry
	Default [32]byte
}

type PublishedVault struct {
	Vault     [32]byte
	KeyLayout publication.KeyLayout
	Registry  PublishedRegistry
}

func ReadPublishedRegistry(ctx context.Context, config PublicationRegistryConfig) (PublishedRegistry, error) {
	revision, err := readPublicationRevision(ctx, config)
	if err != nil {
		return PublishedRegistry{}, err
	}
	return publishedRegistryFromRevision(revision, config.Session.Scopes)
}

func ResolvePublishedVault(ctx context.Context, config PublicationRegistryConfig) (PublishedVault, error) {
	revision, err := readPublicationRevision(ctx, config)
	if err != nil {
		return PublishedVault{}, err
	}
	registry, err := publishedRegistryFromRevision(revision, config.Session.Scopes)
	if err != nil {
		return PublishedVault{}, err
	}
	if registry.Status == RegistryVerified {
		heads, _, err := atprotoMaterialHeads(revision)
		if err != nil {
			return PublishedVault{}, err
		}
		if registry.Default != ([32]byte{}) {
			_, selfPresent := heads[publication.HeadRKeySelf]
			for _, entry := range registry.Vaults {
				if entry.Vault != registry.Default {
					continue
				}
				layout, layoutErr := publication.RegistryEntryLayout(entry)
				if layoutErr != nil {
					return PublishedVault{}, atprotoMaterialRefusal(ErrATProtoMaterialView, "registry_head", layoutErr)
				}
				if layout == publication.KeyLayoutExtra && !selfPresent {
					return PublishedVault{Registry: registry}, nil
				}
				return PublishedVault{Vault: entry.Vault, KeyLayout: layout, Registry: registry}, nil
			}
			return PublishedVault{}, atprotoMaterialRefusal(ErrATProtoMaterialView, "registry_default", nil)
		}
		if len(registry.Vaults) != 1 || len(heads) != 1 {
			return PublishedVault{Registry: registry}, nil
		}
		entry := registry.Vaults[0]
		layout, err := publication.RegistryEntryLayout(entry)
		if err != nil {
			return PublishedVault{}, atprotoMaterialRefusal(ErrATProtoMaterialView, "registry_head", err)
		}
		return PublishedVault{Vault: entry.Vault, KeyLayout: layout, Registry: registry}, nil
	}
	head, present, ambiguous, err := atprotoMaterialPublishedFallback(revision)
	if err != nil {
		return PublishedVault{}, err
	}
	if ambiguous {
		return PublishedVault{Registry: registry}, nil
	}
	if !present {
		return PublishedVault{}, ErrPublicationHeadAbsent
	}
	return PublishedVault{
		Vault: head.Vault, KeyLayout: publication.KeyLayoutOriginal, Registry: registry,
	}, nil
}

func readPublicationRevision(ctx context.Context, config PublicationRegistryConfig) (*atproto.Revision, error) {
	if ctx == nil || config.DID == "" || config.Session == nil || config.Reader.Transport == nil {
		return nil, ErrPublicationRegistryInput
	}
	if config.Reader.DIDDocumentID != config.DID || config.Session.DID != config.DID {
		return nil, ErrPublicationRegistryIdentity
	}
	if err := config.Session.RequirePublicationScopes(); err != nil {
		return nil, err
	}
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	return config.Reader.Read(ctx, config.DID)
}

func publishedRegistryFromRevision(
	revision *atproto.Revision,
	granted []string,
) (PublishedRegistry, error) {
	if !atproto.HasRegistryScope(granted) {
		return PublishedRegistry{Status: RegistryUnavailable}, nil
	}
	record, present, err := atprotoMaterialRegistry(revision)
	if err != nil {
		return PublishedRegistry{}, err
	}
	if !present {
		return PublishedRegistry{Status: RegistryAbsent}, nil
	}
	return PublishedRegistry{Status: RegistryVerified, Vaults: record.Vaults, Default: record.Default}, nil
}
