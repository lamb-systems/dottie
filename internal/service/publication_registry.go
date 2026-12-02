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
	Status RegistryStatus
	Vaults []publication.RegistryEntry
}

func ReadPublishedRegistry(ctx context.Context, config PublicationRegistryConfig) (PublishedRegistry, error) {
	if ctx == nil || config.DID == "" || config.Session == nil || config.Reader.Transport == nil {
		return PublishedRegistry{}, ErrPublicationRegistryInput
	}
	if config.Reader.DIDDocumentID != config.DID || config.Session.DID != config.DID {
		return PublishedRegistry{}, ErrPublicationRegistryIdentity
	}
	if err := config.Session.RequirePublicationScopes(); err != nil {
		return PublishedRegistry{}, err
	}
	if !atproto.HasRegistryScope(config.Session.Scopes) {
		return PublishedRegistry{Status: RegistryUnavailable}, nil
	}
	if err := ctx.Err(); err != nil {
		return PublishedRegistry{}, err
	}
	revision, err := config.Reader.Read(ctx, config.DID)
	if err != nil {
		return PublishedRegistry{}, err
	}
	record, _, present, err := atprotoMaterialRegistry(revision)
	if err != nil {
		return PublishedRegistry{}, err
	}
	if !present {
		return PublishedRegistry{Status: RegistryAbsent}, nil
	}
	return PublishedRegistry{Status: RegistryVerified, Vaults: record.Vaults}, nil
}
