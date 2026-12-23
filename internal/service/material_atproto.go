package service

import (
	"bytes"
	"context"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"reflect"
	"slices"
	"sort"
	"strings"
	"sync"
	"unicode/utf8"

	"github.com/bluesky-social/indigo/atproto/syntax"
	"github.com/ipfs/go-cid"
	"github.com/multiformats/go-multihash"

	"github.com/lamb-systems/dottie/internal/config"
	"github.com/lamb-systems/dottie/internal/model"
	"github.com/lamb-systems/dottie/internal/platform"
	"github.com/lamb-systems/dottie/internal/publication"
	"github.com/lamb-systems/dottie/internal/publicationstate"
	"github.com/lamb-systems/dottie/internal/remote/atproto"
	"github.com/lamb-systems/dottie/internal/source/gnome/matrix"
)

var _ MaterialTransport = (*ATProtoMaterialTransport)(nil)

var (
	ErrATProtoMaterialIdentity    = errors.New("AT Protocol material refuses the bound identity")
	ErrATProtoMaterialBatch       = errors.New("AT Protocol material refuses the write batch")
	ErrATProtoMaterialPayload     = errors.New("AT Protocol material refuses the payload")
	ErrATProtoMaterialPrepared    = errors.New("AT Protocol material holds no dispatchable write for that value")
	ErrATProtoMaterialView        = errors.New("AT Protocol material refuses the repository view")
	ErrATProtoMaterialRegistry    = errors.New("AT Protocol material refuses the vault registry write")
	ErrATProtoMaterialProvider    = errors.New("AT Protocol material provider outcome was not a commit")
	ErrMaterialSubmissionRejected = errors.New(
		"the provider definitively refused the submission batch and committed no record",
	)
)

const (
	atprotoMaterialUploadEndpoint = "com.atproto.repo.uploadBlob"
	atprotoMaterialApplyEndpoint  = "com.atproto.repo.applyWrites"
	atprotoMaterialCreateAction   = "com.atproto.repo.applyWrites#create"
	atprotoMaterialUpdateAction   = "com.atproto.repo.applyWrites#update"
	atprotoMaterialBlobType       = "blob"
)

var atprotoMaterialLegacyCollections = map[string]struct{}{
	atproto.VaultHeadNSID:        {},
	atproto.VaultControlNSID:     {},
	atproto.VaultSnapshotNSID:    {},
	atproto.VaultPolicyNSID:      {},
	atproto.VaultCertificateNSID: {},
	atproto.VaultCheckpointNSID:  {},
	atproto.VaultAttestationNSID: {},
}

type atprotoMaterialError struct {
	class  error
	reason string
	cause  error
}

func (e *atprotoMaterialError) Error() string { return e.class.Error() + ": " + e.reason }

func (e *atprotoMaterialError) Unwrap() error { return errors.Join(e.class, e.cause) }

func (e *atprotoMaterialError) Class() error { return e.class }

func (e *atprotoMaterialError) Reason() string { return e.reason }

func atprotoMaterialRefusal(class error, reason string, cause error) error {
	return &atprotoMaterialError{class: class, reason: reason, cause: cause}
}

type atprotoMaterialPreparedWrites struct {
	mu     sync.Mutex
	writes map[string][]byte
}

func (prepared *atprotoMaterialPreparedWrites) retain(body []byte) (string, error) {
	secret := make([]byte, 32)
	if _, err := rand.Read(secret); err != nil {
		return "", err
	}
	token := hex.EncodeToString(secret)
	prepared.mu.Lock()
	defer prepared.mu.Unlock()
	if prepared.writes == nil {
		prepared.writes = make(map[string][]byte)
	}
	prepared.writes[token] = bytes.Clone(body)
	return token, nil
}

func (prepared *atprotoMaterialPreparedWrites) take(secret string) ([]byte, bool) {
	prepared.mu.Lock()
	defer prepared.mu.Unlock()
	body, retained := prepared.writes[secret]
	if !retained {
		return nil, false
	}
	delete(prepared.writes, secret)
	return body, true
}

type ATProtoMaterialConfig struct {
	Binding            publicationstate.Binding
	DID                string
	Reader             atproto.RevisionReader
	Transport          atproto.Transport
	BlobUploadLimit    int64
	RegistryGranted    bool
	RegistryGrantCheck func() bool
}

type ATProtoMaterialTransport struct {
	binding            publicationstate.Binding
	did                string
	reader             atproto.RevisionReader
	transport          atproto.Transport
	blobUploadLimit    int64
	registryGranted    bool
	registryGrantCheck func() bool
	prepared           *atprotoMaterialPreparedWrites
}

func NewATProtoMaterialTransport(config ATProtoMaterialConfig) (*ATProtoMaterialTransport, error) {
	transport := &ATProtoMaterialTransport{
		binding: config.Binding, did: config.DID, reader: config.Reader,
		transport: config.Transport, blobUploadLimit: config.BlobUploadLimit,
		registryGranted:    config.RegistryGranted,
		registryGrantCheck: config.RegistryGrantCheck,
		prepared:           &atprotoMaterialPreparedWrites{writes: make(map[string][]byte)},
	}
	if err := transport.join(); err != nil {
		return nil, err
	}
	if atprotoMaterialPayloadLimit(transport.blobUploadLimit) == 0 {
		return nil, atprotoMaterialRefusal(ErrATProtoMaterialPayload, "payload_limit", nil)
	}
	return transport, nil
}

func (transport *ATProtoMaterialTransport) join() error {
	if transport == nil || transport.prepared == nil || transport.transport == nil ||
		transport.reader.Transport == nil {
		return atprotoMaterialRefusal(ErrATProtoMaterialIdentity, "identity", nil)
	}
	if transport.did == "" || len(transport.did) > 2048 || transport.binding.AccountDID != transport.did {
		return atprotoMaterialRefusal(ErrATProtoMaterialIdentity, "identity", nil)
	}
	did, err := syntax.ParseDID(transport.did)
	if err != nil || did.String() != transport.did {
		return atprotoMaterialRefusal(ErrATProtoMaterialIdentity, "identity", nil)
	}
	if transport.binding.Backend != publicationstate.BackendPublicRepo {
		return atprotoMaterialRefusal(ErrATProtoMaterialIdentity, "identity", nil)
	}
	if !transport.binding.KeyLayout.Valid() {
		return atprotoMaterialRefusal(ErrATProtoMaterialIdentity, "layout", nil)
	}
	if transport.binding.Repository != "at://"+transport.did || transport.binding.Vault == ([32]byte{}) {
		return atprotoMaterialRefusal(ErrATProtoMaterialIdentity, "identity", nil)
	}
	if transport.reader.DIDDocumentID != transport.did {
		return atprotoMaterialRefusal(ErrATProtoMaterialIdentity, "identity", nil)
	}
	return nil
}

func (transport *ATProtoMaterialTransport) UploadPayload(
	ctx context.Context,
	payload []byte,
) (publication.BlobReference, error) {
	if err := transport.join(); err != nil {
		return publication.BlobReference{}, err
	}
	if err := ctx.Err(); err != nil {
		return publication.BlobReference{}, atprotoMaterialRefusal(ErrATProtoMaterialPayload, "canceled", err)
	}
	if len(payload) == 0 || uint64(len(payload)) > atprotoMaterialPayloadLimit(transport.blobUploadLimit) {
		return publication.BlobReference{}, atprotoMaterialRefusal(ErrATProtoMaterialPayload, "payload_size", nil)
	}
	payloadCID, err := publication.RawPayloadCID(payload)
	if err != nil {
		return publication.BlobReference{}, atprotoMaterialRefusal(ErrATProtoMaterialPayload, "payload_cid", err)
	}
	if transport.binding.KeyLayout == publication.KeyLayoutExtra {
		ctx = atproto.RequireRegistryGrant(ctx)
	}
	status, response, err := transport.transport.Do(
		ctx,
		"POST",
		atprotoMaterialUploadEndpoint,
		nil,
		payload,
		publication.BlobMIMEType,
	)
	if err != nil {
		if status >= 400 && status < 500 {
			return publication.BlobReference{}, atprotoMaterialRefusal(
				ErrATProtoMaterialProvider,
				"upload_rejected",
				atprotoMaterialUploadStatus(status, response),
			)
		}
		return publication.BlobReference{}, atprotoMaterialRefusal(
			ErrATProtoMaterialProvider,
			"upload_ambiguous",
			atprotoMaterialAmbiguous(ctx),
		)
	}
	if status < 200 || status >= 300 {
		return publication.BlobReference{}, atprotoMaterialRefusal(
			ErrATProtoMaterialProvider,
			"upload_rejected",
			atprotoMaterialUploadStatus(status, response),
		)
	}
	reference, err := atprotoMaterialUploadReference(response)
	if err != nil {
		return publication.BlobReference{}, atprotoMaterialRefusal(ErrATProtoMaterialProvider, "upload_ambiguous",
			errors.Join(atproto.ErrAmbiguousTransport, atproto.ErrCandidateMayBeDisclosed, err))
	}
	if reference.mimeType == "" {
		return publication.BlobReference{}, atprotoMaterialRefusal(
			ErrATProtoMaterialProvider,
			"upload_reference_mime:empty",
			errors.Join(
				atproto.ErrCandidateMayBeDisclosed,
				errors.New("provider blob reference reports no media type"),
			),
		)
	}
	if reference.size != uint64(len(payload)) {
		return publication.BlobReference{}, atprotoMaterialRefusal(
			ErrATProtoMaterialProvider,
			"upload_reference_size",
			errors.Join(
				atproto.ErrCandidateMayBeDisclosed,
				fmt.Errorf(
					"provider blob reference reports %d bytes for a %d byte payload",
					reference.size,
					len(payload),
				),
			),
		)
	}
	if !bytes.Equal(reference.cid, payloadCID) {
		return publication.BlobReference{}, atprotoMaterialRefusal(
			ErrATProtoMaterialProvider,
			"upload_reference_cid",
			errors.Join(
				atproto.ErrCandidateMayBeDisclosed,
				errors.New("provider blob reference CID does not match the uploaded payload CID"),
			),
		)
	}
	return publication.BlobReference{CID: reference.cid, Size: reference.size, MIMEType: reference.mimeType}, nil
}

func (transport *ATProtoMaterialTransport) PrepareWrites(
	ctx context.Context,
	batch MaterialWriteBatch,
) (MaterialPreparedWrites, error) {
	if err := transport.join(); err != nil {
		return MaterialPreparedWrites{}, err
	}
	if err := ctx.Err(); err != nil {
		return MaterialPreparedWrites{}, atprotoMaterialRefusal(ErrATProtoMaterialBatch, "canceled", err)
	}
	body, err := transport.encodeWriteBatch(batch)
	if err != nil {
		return MaterialPreparedWrites{}, err
	}
	if err := transport.validateGenesis(ctx, batch); err != nil {
		return MaterialPreparedWrites{}, err
	}
	secret, err := transport.prepared.retain(body)
	if err != nil {
		return MaterialPreparedWrites{}, atprotoMaterialRefusal(ErrATProtoMaterialPrepared, "secret", err)
	}
	return MaterialPreparedWrites{Secret: secret, Dispatch: 1}, nil
}

func (transport *ATProtoMaterialTransport) SendWrites(
	ctx context.Context,
	prepared MaterialPreparedWrites,
) (MaterialWriteOutcome, error) {
	if err := transport.join(); err != nil {
		return MaterialWriteOutcome{}, err
	}
	if prepared.Secret == "" || prepared.Dispatch != 1 {
		return MaterialWriteOutcome{}, atprotoMaterialRefusal(ErrATProtoMaterialPrepared, "prepared", nil)
	}
	if err := ctx.Err(); err != nil {
		return MaterialWriteOutcome{}, atprotoMaterialRefusal(ErrATProtoMaterialPrepared, "canceled", err)
	}
	body, retained := transport.prepared.take(prepared.Secret)
	if !retained {
		return MaterialWriteOutcome{}, atprotoMaterialRefusal(ErrATProtoMaterialPrepared, "consumed", nil)
	}
	if transport.binding.KeyLayout == publication.KeyLayoutExtra {
		ctx = atproto.RequireRegistryGrant(ctx)
	}
	status, response, err := transport.transport.Do(
		ctx,
		"POST",
		atprotoMaterialApplyEndpoint,
		nil,
		body,
		"application/json",
	)
	if err != nil {
		if errors.Is(err, atproto.ErrDottieRegistryGrantRequired) {
			return MaterialWriteOutcome{}, atprotoMaterialRefusal(ErrATProtoMaterialPrepared, "registry_grant", err)
		}
		if status >= 400 && status < 500 {
			return MaterialWriteOutcome{}, atprotoMaterialRefusal(
				ErrATProtoMaterialProvider,
				atprotoMaterialDispatchReason(status, response),
				atprotoMaterialApplyStatus(status, response),
			)
		}
		return MaterialWriteOutcome{}, atprotoMaterialRefusal(
			ErrATProtoMaterialProvider,
			"dispatch_ambiguous",
			atprotoMaterialAmbiguous(ctx),
		)
	}
	if status < 200 || status >= 300 {
		return MaterialWriteOutcome{}, atprotoMaterialRefusal(
			ErrATProtoMaterialProvider,
			atprotoMaterialDispatchReason(status, response),
			atprotoMaterialApplyStatus(status, response),
		)
	}
	if err := atprotoMaterialCommitReference(response); err != nil {
		return MaterialWriteOutcome{}, atprotoMaterialRefusal(ErrATProtoMaterialProvider, "dispatch_ambiguous",
			errors.Join(atproto.ErrAmbiguousTransport, atproto.ErrCandidateMayBeDisclosed, err))
	}
	return MaterialWriteOutcome{Committed: true}, nil
}

func (transport *ATProtoMaterialTransport) registryGrantedNow() bool {
	if transport.registryGrantCheck != nil {
		return transport.registryGrantCheck()
	}
	return transport.registryGranted
}

func (transport *ATProtoMaterialTransport) CreateRegistry(
	ctx context.Context,
	expected publicationstate.SuppliedContext,
	request MaterialRegistryRequest,
) (MaterialRegistryOutcome, error) {
	if err := transport.join(); err != nil {
		return MaterialRegistryOutcome{}, err
	}
	if err := ctx.Err(); err != nil {
		return MaterialRegistryOutcome{}, atprotoMaterialRefusal(ErrATProtoMaterialRegistry, "canceled", err)
	}
	if request.Vault != transport.binding.Vault {
		return MaterialRegistryOutcome{}, atprotoMaterialRefusal(ErrATProtoMaterialRegistry, "vault", nil)
	}
	if !transport.registryGrantedNow() {
		return MaterialRegistryOutcome{Status: MaterialRegistryNotGranted}, nil
	}
	digest, err := atprotoMaterialCommitDigest(expected)
	if err != nil {
		return MaterialRegistryOutcome{}, atprotoMaterialRefusal(ErrATProtoMaterialRegistry, "context", err)
	}
	revision, err := transport.reader.Read(ctx, transport.did)
	if err != nil {
		return MaterialRegistryOutcome{}, err
	}
	if !transport.registryGrantedNow() {
		return MaterialRegistryOutcome{Status: MaterialRegistryNotGranted}, nil
	}
	if revision.Rev() != expected.RepositoryRevision || revision.CommitCID() != digest {
		return MaterialRegistryOutcome{Status: MaterialRegistryMoved}, nil
	}
	record, present, err := atprotoMaterialRegistry(revision)
	if err != nil {
		return MaterialRegistryOutcome{Status: MaterialRegistryUnverified}, err
	}
	heads, _, err := atprotoMaterialHeads(revision)
	if err != nil {
		return MaterialRegistryOutcome{Status: MaterialRegistryUnverified}, err
	}
	headRKey, err := transport.binding.KeyLayout.HeadRKey(request.Vault)
	if err != nil {
		return MaterialRegistryOutcome{}, atprotoMaterialRefusal(ErrATProtoMaterialRegistry, "head_key", err)
	}
	head, found := heads[headRKey]
	if !found || head.Vault != request.Vault {
		return MaterialRegistryOutcome{Status: MaterialRegistryUnverified}, errors.New(
			"the published head does not match the registry request",
		)
	}
	entry := publication.RegistryEntry{
		Vault: request.Vault,
		Head:  publication.HeadNSID + "/" + headRKey,
		Alias: request.Alias,
	}
	action := atprotoMaterialCreateAction
	var entries []publication.RegistryEntry
	if present {
		action = atprotoMaterialUpdateAction
		entries = append([]publication.RegistryEntry(nil), record.Vaults...)
		if entry.Alias != "" {
			for _, existing := range entries {
				if existing.Alias == entry.Alias && existing.Vault != request.Vault {
					return MaterialRegistryOutcome{Status: MaterialRegistryConflict}, nil
				}
			}
		}
		for _, existing := range entries {
			if existing.Vault != request.Vault {
				continue
			}
			if existing.Head == entry.Head &&
				(entry.Alias == "" || existing.Alias == "" || existing.Alias == entry.Alias) {
				return MaterialRegistryOutcome{Status: MaterialRegistryPresent}, nil
			}
			return MaterialRegistryOutcome{Status: MaterialRegistryConflict}, nil
		}
		entries = append(entries, entry)
	} else {
		entries, err = atprotoMaterialRegistryEntriesFromHeads(heads, entry)
		if err != nil {
			return MaterialRegistryOutcome{Status: MaterialRegistryUnverified}, err
		}
	}
	if len(entries) > publication.MaxRegistryVaults {
		return MaterialRegistryOutcome{Status: MaterialRegistryCapacity}, nil
	}
	defaultVault := record.Default
	if !present {
		defaultVault = [32]byte{}
	}
	if defaultVault == ([32]byte{}) && len(entries) > 1 {
		for _, entry := range entries {
			if entry.Head == publication.HeadNSID+"/"+publication.HeadRKeySelf {
				defaultVault = entry.Vault
				break
			}
		}
		if defaultVault == ([32]byte{}) {
			defaultVault = request.Vault
		}
	}
	encoded, err := publication.EncodeRegistry(publication.RegistryRecord{
		SchemaVersion: publication.SchemaVersion,
		Vaults:        entries,
		Default:       defaultVault,
	})
	if err != nil {
		return MaterialRegistryOutcome{}, atprotoMaterialRefusal(ErrATProtoMaterialRegistry, "record", err)
	}
	value, err := publication.RecordToJSON(encoded)
	if err != nil {
		return MaterialRegistryOutcome{}, atprotoMaterialRefusal(ErrATProtoMaterialRegistry, "value", err)
	}
	body, err := json.Marshal(atprotoMaterialApplyWrites{
		Repo:       transport.did,
		SwapCommit: digest,
		Writes: []atprotoMaterialWrite{{
			Type:       action,
			Collection: publication.RegistryNSID,
			RKey:       materialRegistryKey,
			Value:      value,
		}},
	})
	if err != nil {
		return MaterialRegistryOutcome{}, atprotoMaterialRefusal(ErrATProtoMaterialRegistry, "request", err)
	}
	if !transport.registryGrantedNow() {
		return MaterialRegistryOutcome{Status: MaterialRegistryNotGranted}, nil
	}
	ctx = atproto.RequireRegistryGrant(ctx)
	status, response, err := transport.transport.Do(
		ctx,
		"POST",
		atprotoMaterialApplyEndpoint,
		nil,
		body,
		"application/json",
	)
	if err != nil {
		if errors.Is(err, atproto.ErrDottieRegistryGrantRequired) {
			return MaterialRegistryOutcome{Status: MaterialRegistryNotGranted}, nil
		}
		return MaterialRegistryOutcome{Status: MaterialRegistryUnknown}, err
	}
	if status == 408 || status == 429 || status >= 500 {
		return MaterialRegistryOutcome{Status: MaterialRegistryUnknown}, errors.New(
			"the provider registry write outcome was not resolved",
		)
	}
	if status < 200 || status >= 300 {
		return MaterialRegistryOutcome{Status: MaterialRegistryRefused}, errors.New(
			"the provider refused the vault registry write",
		)
	}
	if status == 202 || len(response) == 0 {
		return MaterialRegistryOutcome{Status: MaterialRegistryUnknown}, errors.New(
			"the provider did not return a registry commit reference",
		)
	}
	if err := atprotoMaterialCommitReference(response); err != nil {
		return MaterialRegistryOutcome{Status: MaterialRegistryUnknown}, err
	}
	if present {
		return MaterialRegistryOutcome{Status: MaterialRegistryUpdated}, nil
	}
	return MaterialRegistryOutcome{Status: MaterialRegistryCreated}, nil
}

func atprotoMaterialRegistryEntriesFromHeads(
	heads map[string]publication.HeadRecord,
	current publication.RegistryEntry,
) ([]publication.RegistryEntry, error) {
	entries := make([]publication.RegistryEntry, 0, len(heads))
	for rkey, head := range heads {
		layout, keyVault, err := publication.SplitHeadRKey(rkey)
		if err != nil {
			return nil, err
		}
		if layout == publication.KeyLayoutExtra && keyVault != head.Vault {
			return nil, errors.New("an extra head key does not match its record")
		}
		entry := publication.RegistryEntry{Vault: head.Vault, Head: publication.HeadNSID + "/" + rkey}
		if head.Vault == current.Vault {
			entry.Alias = current.Alias
		}
		entries = append(entries, entry)
	}
	sort.Slice(entries, func(left, right int) bool {
		return bytes.Compare(entries[left].Vault[:], entries[right].Vault[:]) < 0
	})
	return entries, nil
}

func (transport *ATProtoMaterialTransport) ReadView(
	ctx context.Context,
) (publicationstate.SuppliedRepositoryView, error) {
	if err := transport.join(); err != nil {
		return publicationstate.SuppliedRepositoryView{}, err
	}
	if err := ctx.Err(); err != nil {
		return publicationstate.SuppliedRepositoryView{}, atprotoMaterialRefusal(
			ErrATProtoMaterialView,
			"canceled",
			err,
		)
	}
	revision, err := transport.reader.Read(ctx, transport.did)
	if err != nil {
		return publicationstate.SuppliedRepositoryView{}, atprotoMaterialRefusal(
			ErrATProtoMaterialView,
			"revision",
			err,
		)
	}
	if revision.DID() != transport.did {
		return publicationstate.SuppliedRepositoryView{}, atprotoMaterialRefusal(
			ErrATProtoMaterialView,
			"identity",
			nil,
		)
	}
	return transport.view(revision)
}

func atprotoMaterialHeads(
	revision *atproto.Revision,
) (map[string]publication.HeadRecord, map[string][]byte, error) {
	membership := revision.Membership()
	records := revision.Records()
	for key := range membership {
		if _, legacy := atprotoMaterialLegacyCollections[key.Collection]; legacy {
			return nil, nil, atprotoMaterialRefusal(ErrATProtoMaterialView, "legacy_profile", nil)
		}
		if key.Collection != publication.HeadNSID {
			continue
		}
		if _, _, err := publication.SplitHeadRKey(key.RKey); err != nil {
			return nil, nil, atprotoMaterialRefusal(ErrATProtoMaterialView, "head_key", nil)
		}
	}
	heads := make(map[string]publication.HeadRecord)
	raw := make(map[string][]byte)
	for key := range membership {
		if key.Collection != publication.HeadNSID {
			continue
		}
		proven, found := records[key]
		if !found {
			return nil, nil, atprotoMaterialRefusal(ErrATProtoMaterialView, "head", nil)
		}
		if err := atprotoMaterialRoundTrip(proven, membership[key]); err != nil {
			return nil, nil, atprotoMaterialRefusal(ErrATProtoMaterialView, "round_trip", err)
		}
		head, err := publication.DecodeHead(proven.Data)
		if err != nil {
			return nil, nil, atprotoMaterialRefusal(ErrATProtoMaterialView, "head", err)
		}
		layout, keyVault, err := publication.SplitHeadRKey(key.RKey)
		if err != nil {
			return nil, nil, atprotoMaterialRefusal(ErrATProtoMaterialView, "head_key", nil)
		}
		if layout == publication.KeyLayoutExtra && keyVault != head.Vault {
			return nil, nil, atprotoMaterialRefusal(ErrATProtoMaterialView, "head_key", nil)
		}
		for _, existing := range heads {
			if existing.Vault == head.Vault {
				return nil, nil, atprotoMaterialRefusal(ErrATProtoMaterialView, "head_key", nil)
			}
		}
		heads[key.RKey] = head
		raw[key.RKey] = bytes.Clone(proven.Data)
	}
	return heads, raw, nil
}

func atprotoMaterialHead(revision *atproto.Revision) (publication.HeadRecord, bool, error) {
	heads, _, err := atprotoMaterialHeads(revision)
	if err != nil {
		return publication.HeadRecord{}, false, err
	}
	head, present := heads[publication.HeadRKeySelf]
	return head, present, nil
}

func atprotoMaterialHeadFor(
	revision *atproto.Revision,
	layout publication.KeyLayout,
	vault [32]byte,
) (publication.HeadRecord, []byte, bool, error) {
	rkey, err := layout.HeadRKey(vault)
	if err != nil {
		return publication.HeadRecord{}, nil, false, atprotoMaterialRefusal(
			ErrATProtoMaterialView,
			"head_key",
			err,
		)
	}
	heads, raw, err := atprotoMaterialHeads(revision)
	if err != nil {
		return publication.HeadRecord{}, nil, false, err
	}
	head, present := heads[rkey]
	if !present {
		for _, candidate := range heads {
			if candidate.Vault == vault {
				return publication.HeadRecord{}, nil, false, atprotoMaterialRefusal(
					ErrATProtoMaterialView,
					"head_key",
					nil,
				)
			}
		}
		return publication.HeadRecord{}, nil, false, nil
	}
	return head, raw[rkey], true, nil
}

func atprotoMaterialPublishedFallback(
	revision *atproto.Revision,
) (publication.HeadRecord, bool, bool, error) {
	heads, _, err := atprotoMaterialHeads(revision)
	if err != nil {
		return publication.HeadRecord{}, false, false, err
	}
	if len(heads) == 0 {
		return publication.HeadRecord{}, false, false, nil
	}
	head, present := heads[publication.HeadRKeySelf]
	if len(heads) == 1 && present {
		return head, true, false, nil
	}
	return publication.HeadRecord{}, false, true, nil
}

func atprotoMaterialRegistry(revision *atproto.Revision) (publication.RegistryRecord, bool, error) {
	membership := revision.Membership()
	records := revision.Records()
	key := atproto.RecordKey{Collection: publication.RegistryNSID, RKey: materialRegistryKey}
	present := false
	for member := range membership {
		if member.Collection != publication.RegistryNSID {
			continue
		}
		if member.RKey != materialRegistryKey {
			return publication.RegistryRecord{}, false, atprotoMaterialRefusal(
				ErrATProtoMaterialView,
				"registry_key",
				nil,
			)
		}
		present = true
	}
	if !present {
		return publication.RegistryRecord{}, false, nil
	}
	proven, found := records[key]
	if !found {
		return publication.RegistryRecord{}, false, atprotoMaterialRefusal(
			ErrATProtoMaterialView,
			"registry",
			nil,
		)
	}
	if err := atprotoMaterialRoundTrip(proven, membership[key]); err != nil {
		return publication.RegistryRecord{}, false, atprotoMaterialRefusal(
			ErrATProtoMaterialView,
			"registry_round_trip",
			err,
		)
	}
	record, err := publication.DecodeRegistry(proven.Data)
	if err != nil {
		return publication.RegistryRecord{}, false, atprotoMaterialRefusal(
			ErrATProtoMaterialView,
			"registry",
			err,
		)
	}
	if err := atprotoMaterialRegistryEntries(revision, record); err != nil {
		return publication.RegistryRecord{}, false, err
	}
	return record, true, nil
}

func atprotoMaterialRegistryEntries(revision *atproto.Revision, record publication.RegistryRecord) error {
	heads, _, err := atprotoMaterialHeads(revision)
	if err != nil {
		return err
	}
	for _, entry := range record.Vaults {
		collection, rkey, err := publication.DecodeHeadPath(entry.Head)
		if err != nil {
			return atprotoMaterialRefusal(ErrATProtoMaterialView, "registry_head", err)
		}
		if collection != publication.HeadNSID {
			return atprotoMaterialRefusal(ErrATProtoMaterialView, "registry_head", nil)
		}
		if _, err := publication.RegistryEntryLayout(entry); err != nil {
			return atprotoMaterialRefusal(ErrATProtoMaterialView, "registry_head", err)
		}
		head, present := heads[rkey]
		if !present {
			return atprotoMaterialRefusal(ErrATProtoMaterialView, "registry_head", nil)
		}
		if head.Vault != entry.Vault {
			return atprotoMaterialRefusal(ErrATProtoMaterialView, "registry_vault", nil)
		}
	}
	return nil
}

func (transport *ATProtoMaterialTransport) view(
	revision *atproto.Revision,
) (publicationstate.SuppliedRepositoryView, error) {
	membership := revision.Membership()
	records := revision.Records()
	head, headRaw, headPresent, err := atprotoMaterialHeadFor(
		revision,
		transport.binding.KeyLayout,
		transport.binding.Vault,
	)
	if err != nil {
		return publicationstate.SuppliedRepositoryView{}, err
	}
	if headPresent && head.Vault != transport.binding.Vault {
		return publicationstate.SuppliedRepositoryView{}, atprotoMaterialRefusal(ErrATProtoMaterialView, "vault", nil)
	}
	if transport.binding.KeyLayout == publication.KeyLayoutExtra {
		_, selfPresent, err := atprotoMaterialHead(revision)
		if err != nil {
			return publicationstate.SuppliedRepositoryView{}, err
		}
		if !selfPresent {
			return publicationstate.SuppliedRepositoryView{}, atprotoMaterialRefusal(
				ErrATProtoMaterialView,
				"head",
				nil,
			)
		}
	} else {
		heads, _, err := atprotoMaterialHeads(revision)
		if err != nil {
			return publicationstate.SuppliedRepositoryView{}, err
		}
		if _, present := heads[publication.HeadRKeySelf]; !present {
			if len(heads) != 0 {
				return publicationstate.SuppliedRepositoryView{}, atprotoMaterialRefusal(
					ErrATProtoMaterialView,
					"head",
					nil,
				)
			}
			for key := range membership {
				if key.Collection == publication.SnapshotNSID || key.Collection == publication.RegistryNSID {
					return publicationstate.SuppliedRepositoryView{}, atprotoMaterialRefusal(
						ErrATProtoMaterialView,
						"head",
						nil,
					)
				}
			}
		}
	}
	snapshotKeys := make([]string, 0, len(membership))
	snapshotRecords := make(map[string]atproto.RecordKey, len(membership))
	bareSnapshotForBoundVault := false
	for key := range membership {
		if key.Collection != publication.SnapshotNSID {
			continue
		}
		layout, vault, canonical, err := publication.SplitSnapshotRKey(key.RKey)
		if err != nil {
			return publicationstate.SuppliedRepositoryView{}, atprotoMaterialRefusal(
				ErrATProtoMaterialView,
				"record_key",
				nil,
			)
		}
		if layout != transport.binding.KeyLayout {
			if layout == publication.KeyLayoutExtra && vault == transport.binding.Vault {
				return publicationstate.SuppliedRepositoryView{}, atprotoMaterialRefusal(
					ErrATProtoMaterialView,
					"snapshot_key",
					nil,
				)
			}
			if layout == publication.KeyLayoutOriginal &&
				transport.binding.KeyLayout == publication.KeyLayoutExtra {
				proven, found := records[key]
				if !found {
					return publicationstate.SuppliedRepositoryView{}, atprotoMaterialRefusal(
						ErrATProtoMaterialView,
						"snapshot",
						nil,
					)
				}
				vault, err := publication.DecodeSnapshotVault(proven.Data)
				if err != nil {
					return publicationstate.SuppliedRepositoryView{}, atprotoMaterialRefusal(
						ErrATProtoMaterialView,
						"snapshot",
						err,
					)
				}
				if vault == transport.binding.Vault {
					bareSnapshotForBoundVault = true
				}
			}
			continue
		}
		if layout == publication.KeyLayoutExtra && vault != transport.binding.Vault {
			continue
		}
		snapshotKeys = append(snapshotKeys, canonical)
		snapshotRecords[canonical] = key
	}
	sort.Strings(snapshotKeys)
	if bareSnapshotForBoundVault {
		return publicationstate.SuppliedRepositoryView{}, atprotoMaterialRefusal(
			ErrATProtoMaterialView,
			"head",
			nil,
		)
	}
	view := publicationstate.SuppliedRepositoryView{
		Origin: transport.binding, Scope: publicationstate.ViewScopeWholeRepository,
		SuppliedContext: publicationstate.SuppliedContext{
			RepositoryRevision: revision.Rev(),
			RepositoryDigest:   []byte(revision.CommitCID()),
		},
		Snapshots: []publicationstate.SnapshotBlock{},
	}
	if len(snapshotKeys) == 0 {
		if headPresent {
			return publicationstate.SuppliedRepositoryView{}, atprotoMaterialRefusal(
				ErrATProtoMaterialView,
				"snapshot",
				nil,
			)
		}
		return view, nil
	}
	if !headPresent {
		return publicationstate.SuppliedRepositoryView{}, atprotoMaterialRefusal(ErrATProtoMaterialView, "head", nil)
	}
	var previous []byte
	for index, key := range snapshotKeys {
		recordKey := snapshotRecords[key]
		proven, found := records[recordKey]
		if !found {
			return publicationstate.SuppliedRepositoryView{}, atprotoMaterialRefusal(
				ErrATProtoMaterialView,
				"snapshot",
				nil,
			)
		}
		if err := atprotoMaterialRoundTrip(proven, membership[recordKey]); err != nil {
			return publicationstate.SuppliedRepositoryView{}, atprotoMaterialRefusal(
				ErrATProtoMaterialView,
				"round_trip",
				err,
			)
		}
		record, err := publication.DecodeSnapshot(proven.Data)
		if err != nil {
			return publicationstate.SuppliedRepositoryView{}, atprotoMaterialRefusal(
				ErrATProtoMaterialView,
				"snapshot",
				err,
			)
		}
		if record.Vault != transport.binding.Vault {
			return publicationstate.SuppliedRepositoryView{}, atprotoMaterialRefusal(
				ErrATProtoMaterialView,
				"vault",
				nil,
			)
		}
		if record.PublicationSeq != uint64(index) {
			return publicationstate.SuppliedRepositoryView{}, atprotoMaterialRefusal(
				ErrATProtoMaterialView,
				"chain",
				nil,
			)
		}
		if index > 0 {
			if err := publication.VerifySuccessor(previous, proven.Data, key); err != nil {
				return publicationstate.SuppliedRepositoryView{}, atprotoMaterialRefusal(
					ErrATProtoMaterialView,
					"chain",
					err,
				)
			}
		}
		previous = proven.Data
		view.Snapshots = append(view.Snapshots, publicationstate.SnapshotBlock{Key: key, Raw: bytes.Clone(proven.Data)})
	}
	terminal := view.Snapshots[len(view.Snapshots)-1]
	terminalCID, err := publication.RecordCID(terminal.Raw)
	if err != nil {
		return publicationstate.SuppliedRepositoryView{}, atprotoMaterialRefusal(
			ErrATProtoMaterialView,
			"head_join",
			err,
		)
	}
	if head.PublicationSeq != uint64(len(view.Snapshots)-1) || !bytes.Equal(head.SnapshotCID, terminalCID) {
		return publicationstate.SuppliedRepositoryView{}, atprotoMaterialRefusal(
			ErrATProtoMaterialView,
			"head_join",
			nil,
		)
	}
	if err := publication.VerifyHeadBinding(headRaw, terminal.Raw, terminal.Key); err != nil {
		return publicationstate.SuppliedRepositoryView{}, atprotoMaterialRefusal(
			ErrATProtoMaterialView,
			"head_join",
			err,
		)
	}
	view.Head = headRaw
	return view, nil
}

func (transport *ATProtoMaterialTransport) encodeWriteBatch(batch MaterialWriteBatch) ([]byte, error) {
	swapCommit, err := transport.validateWriteBatch(batch)
	if err != nil {
		return nil, err
	}
	snapshotValue, err := publication.RecordToJSON(batch.SnapshotRecord)
	if err != nil {
		return nil, atprotoMaterialRefusal(ErrATProtoMaterialBatch, "snapshot_record", err)
	}
	headValue, err := publication.RecordToJSON(batch.HeadRecord)
	if err != nil {
		return nil, atprotoMaterialRefusal(ErrATProtoMaterialBatch, "head_record", err)
	}
	headAction := atprotoMaterialUpdateAction
	if batch.HeadCreate {
		headAction = atprotoMaterialCreateAction
	}
	snapshotRKey, err := transport.binding.KeyLayout.SnapshotRKey(
		transport.binding.Vault,
		batch.SnapshotKey,
	)
	if err != nil {
		return nil, atprotoMaterialRefusal(ErrATProtoMaterialBatch, "snapshot_key", err)
	}
	headRKey, err := transport.binding.KeyLayout.HeadRKey(transport.binding.Vault)
	if err != nil {
		return nil, atprotoMaterialRefusal(ErrATProtoMaterialBatch, "head_key", err)
	}
	body, err := json.Marshal(atprotoMaterialApplyWrites{
		Repo: transport.did, SwapCommit: swapCommit,
		Writes: []atprotoMaterialWrite{
			{
				Type:       atprotoMaterialCreateAction,
				Collection: publication.SnapshotNSID,
				RKey:       snapshotRKey,
				Value:      snapshotValue,
			},
			{Type: headAction, Collection: publication.HeadNSID, RKey: headRKey, Value: headValue},
		},
	})
	if err != nil {
		return nil, atprotoMaterialRefusal(ErrATProtoMaterialBatch, "request", err)
	}
	return body, nil
}

func (transport *ATProtoMaterialTransport) validateWriteBatch(batch MaterialWriteBatch) (string, error) {
	if batch.SnapshotCollection != publication.SnapshotNSID || batch.HeadCollection != publication.HeadNSID ||
		batch.HeadKey != materialHeadKey {
		return "", atprotoMaterialRefusal(ErrATProtoMaterialBatch, "collection", nil)
	}
	if !batch.SnapshotCreateOnly {
		return "", atprotoMaterialRefusal(ErrATProtoMaterialBatch, "create_only", nil)
	}
	if !batch.RequiresAtomicBatch || !batch.RequiresCreateExclude || batch.RequiresPolicyCheck {
		return "", atprotoMaterialRefusal(ErrATProtoMaterialBatch, "conditions", nil)
	}
	if len(batch.SnapshotRecord) == 0 || len(batch.ExpectedSnapshotCID) == 0 || len(batch.HeadRecord) == 0 {
		return "", atprotoMaterialRefusal(ErrATProtoMaterialBatch, "record", nil)
	}
	if batch.ExpectedContext.Policy != nil {
		return "", atprotoMaterialRefusal(ErrATProtoMaterialBatch, "policy", nil)
	}
	swapCommit, err := atprotoMaterialCommitDigest(batch.ExpectedContext)
	if err != nil {
		return "", atprotoMaterialRefusal(ErrATProtoMaterialBatch, "context", err)
	}
	snapshot, err := publication.DecodeSnapshot(batch.SnapshotRecord)
	if err != nil {
		return "", atprotoMaterialRefusal(ErrATProtoMaterialBatch, "snapshot_record", err)
	}
	if snapshot.Vault != transport.binding.Vault {
		return "", atprotoMaterialRefusal(ErrATProtoMaterialBatch, "vault", nil)
	}
	key, err := publication.SequenceKey(snapshot.PublicationSeq)
	if err != nil || key != batch.SnapshotKey {
		return "", atprotoMaterialRefusal(ErrATProtoMaterialBatch, "snapshot_key", nil)
	}
	snapshotCID, err := publication.RecordCID(batch.SnapshotRecord)
	if err != nil || !bytes.Equal(snapshotCID, batch.ExpectedSnapshotCID) {
		return "", atprotoMaterialRefusal(ErrATProtoMaterialBatch, "snapshot_cid", nil)
	}
	head, err := publication.DecodeHead(batch.HeadRecord)
	if err != nil {
		return "", atprotoMaterialRefusal(ErrATProtoMaterialBatch, "head_record", err)
	}
	if head.Vault != transport.binding.Vault {
		return "", atprotoMaterialRefusal(ErrATProtoMaterialBatch, "vault", nil)
	}
	if err := publication.VerifyHeadBinding(batch.HeadRecord, batch.SnapshotRecord, batch.SnapshotKey); err != nil {
		return "", atprotoMaterialRefusal(ErrATProtoMaterialBatch, "head_join", err)
	}
	if batch.HeadCreate {
		if batch.ExpectedPredecessor != nil || snapshot.PublicationSeq != 0 || len(snapshot.Parent) != 0 {
			return "", atprotoMaterialRefusal(ErrATProtoMaterialBatch, "predecessor", nil)
		}
		return swapCommit, nil
	}
	if batch.ExpectedPredecessor == nil {
		return "", atprotoMaterialRefusal(ErrATProtoMaterialBatch, "predecessor", nil)
	}
	predecessor := *batch.ExpectedPredecessor
	key, err = publication.SequenceKey(predecessor.Sequence)
	if err != nil || key != predecessor.Key {
		return "", atprotoMaterialRefusal(ErrATProtoMaterialBatch, "predecessor", nil)
	}
	if err := atprotoMaterialRecordCID(predecessor.CID); err != nil {
		return "", atprotoMaterialRefusal(ErrATProtoMaterialBatch, "predecessor", err)
	}
	if snapshot.PublicationSeq != predecessor.Sequence+1 || !bytes.Equal(snapshot.Parent, predecessor.CID) {
		return "", atprotoMaterialRefusal(ErrATProtoMaterialBatch, "predecessor", nil)
	}
	return swapCommit, nil
}

func (transport *ATProtoMaterialTransport) validateGenesis(
	ctx context.Context,
	batch MaterialWriteBatch,
) error {
	if !batch.HeadCreate {
		return nil
	}
	revision, err := transport.reader.Read(ctx, transport.did)
	if err != nil {
		return atprotoMaterialRefusal(ErrATProtoMaterialBatch, "context", err)
	}
	digest, err := atprotoMaterialCommitDigest(batch.ExpectedContext)
	if err != nil {
		return atprotoMaterialRefusal(ErrATProtoMaterialBatch, "context", err)
	}
	if revision.Rev() != batch.ExpectedContext.RepositoryRevision || revision.CommitCID() != digest {
		return atprotoMaterialRefusal(ErrATProtoMaterialBatch, "context", nil)
	}
	heads, _, err := atprotoMaterialHeads(revision)
	if err != nil {
		return err
	}
	if transport.binding.KeyLayout == publication.KeyLayoutOriginal {
		if len(heads) != 0 {
			return atprotoMaterialRefusal(ErrATProtoMaterialBatch, "genesis", nil)
		}
		for key := range revision.Membership() {
			if key.Collection == publication.SnapshotNSID || key.Collection == publication.RegistryNSID {
				return atprotoMaterialRefusal(ErrATProtoMaterialBatch, "genesis", nil)
			}
		}
		return nil
	}
	if !transport.registryGrantedNow() {
		return atprotoMaterialRefusal(ErrATProtoMaterialBatch, "registry_grant", nil)
	}
	self, present := heads[publication.HeadRKeySelf]
	if !present || self.Vault == transport.binding.Vault {
		return atprotoMaterialRefusal(ErrATProtoMaterialBatch, "genesis", nil)
	}
	return nil
}

func atprotoMaterialCommitDigest(context publicationstate.SuppliedContext) (string, error) {
	if context.RepositoryRevision == "" || len(context.RepositoryRevision) > 1024 ||
		len(context.RepositoryDigest) == 0 ||
		len(context.RepositoryDigest) > 128 {
		return "", errors.New("expected repository context is incomplete")
	}
	encoded := string(context.RepositoryDigest)
	identifier, err := cid.Parse(encoded)
	if err != nil || identifier.String() != encoded {
		return "", errors.New("expected repository digest is not a canonical CID")
	}
	if err := atprotoMaterialCommitCID(identifier); err != nil {
		return "", err
	}
	return encoded, nil
}

func atprotoMaterialCommitCID(identifier cid.Cid) error {
	prefix := identifier.Prefix()
	if prefix.Version != 1 || prefix.Codec != cid.DagCBOR || prefix.MhType != multihash.SHA2_256 ||
		prefix.MhLength != 32 {
		return errors.New("repository commit CID has the wrong role")
	}
	return nil
}

func atprotoMaterialRecordCID(encoded []byte) error {
	if len(encoded) == 0 || len(encoded) > publication.MaxCIDBytes {
		return errors.New("record CID has the wrong length")
	}
	identifier, err := cid.Cast(encoded)
	if err != nil || !bytes.Equal(identifier.Bytes(), encoded) {
		return errors.New("record CID is not canonical")
	}
	return atprotoMaterialCommitCID(identifier)
}

func atprotoMaterialRoundTrip(record atproto.ProvenRecord, provenCID string) error {
	computed, err := publication.RecordCID(record.Data)
	if err != nil {
		return err
	}
	identifier, err := cid.Cast(computed)
	if err != nil || identifier.String() != provenCID {
		return errors.New("committed record bytes do not match their proven record CID")
	}
	return nil
}

func atprotoMaterialPayloadLimit(configured int64) uint64 {
	if configured <= 0 {
		return 0
	}
	limit := min(uint64(configured), publication.MaxBlobBytes)
	return limit
}

func atprotoMaterialAmbiguous(ctx context.Context) error {
	return errors.Join(atproto.ErrAmbiguousTransport, atproto.ErrCandidateMayBeDisclosed, ctx.Err())
}

type atprotoMaterialApplyWrites struct {
	Repo       string                 `json:"repo"`
	SwapCommit string                 `json:"swapCommit"`
	Writes     []atprotoMaterialWrite `json:"writes"`
}

type atprotoMaterialWrite struct {
	Type       string          `json:"$type"`
	Collection string          `json:"collection"`
	RKey       string          `json:"rkey"`
	Value      json.RawMessage `json:"value"`
}

type atprotoMaterialBlobReference struct {
	cid      []byte
	mimeType string
	size     uint64
}

func atprotoMaterialUploadReference(response []byte) (atprotoMaterialBlobReference, error) {
	var parsed struct {
		Blob struct {
			Type string `json:"$type"`
			Ref  struct {
				Link string `json:"$link"`
			} `json:"ref"`
			MimeType string `json:"mimeType"`
			Size     int64  `json:"size"`
		} `json:"blob"`
	}
	if err := json.Unmarshal(response, &parsed); err != nil {
		return atprotoMaterialBlobReference{}, errors.New("upload response is not a blob reference")
	}
	if parsed.Blob.Type != atprotoMaterialBlobType || parsed.Blob.Size <= 0 {
		return atprotoMaterialBlobReference{}, errors.New("upload response is not a blob reference")
	}
	identifier, err := cid.Parse(parsed.Blob.Ref.Link)
	if err != nil || identifier.String() != parsed.Blob.Ref.Link {
		return atprotoMaterialBlobReference{}, errors.New("uploaded blob CID is not canonical")
	}
	prefix := identifier.Prefix()
	if prefix.Version != 1 || prefix.Codec != cid.Raw || prefix.MhType != multihash.SHA2_256 || prefix.MhLength != 32 {
		return atprotoMaterialBlobReference{}, errors.New("uploaded blob CID has the wrong role")
	}
	return atprotoMaterialBlobReference{
		cid:      identifier.Bytes(),
		mimeType: parsed.Blob.MimeType,
		size:     uint64(parsed.Blob.Size),
	}, nil
}

func atprotoMaterialCommitReference(response []byte) error {
	if len(response) == 0 {
		return nil
	}
	var parsed struct {
		Commit struct {
			CID string `json:"cid"`
		} `json:"commit"`
	}
	if err := json.Unmarshal(response, &parsed); err != nil || parsed.Commit.CID == "" {
		return errors.New("applyWrites response is not a commit reference")
	}
	identifier, err := cid.Parse(parsed.Commit.CID)
	if err != nil || identifier.String() != parsed.Commit.CID {
		return errors.New("applyWrites commit CID is not canonical")
	}
	return atprotoMaterialCommitCID(identifier)
}

var atprotoMaterialRefusalCodes = map[string]struct{}{
	"InvalidRequest":       {},
	"InvalidRecord":        {},
	"InvalidMimeType":      {},
	"InvalidSwap":          {},
	"QuotaExceeded":        {},
	"StorageQuotaExceeded": {},
	"RateLimitExceeded":    {},
	"PayloadTooLarge":      {},
	"RequestTooLarge":      {},
}

func atprotoMaterialDispatchReason(status int, response []byte) string {
	if code := atprotoMaterialRefusalCode(response); code != "" {
		return fmt.Sprintf("dispatch_rejected:%d:%s", status, code)
	}
	return fmt.Sprintf("dispatch_rejected:%d:unrecognized", status)
}

func atprotoMaterialRefusalCode(body []byte) string {
	var response struct {
		Error string `json:"error"`
	}
	if json.Unmarshal(body, &response) != nil {
		return ""
	}
	if _, ok := atprotoMaterialRefusalCodes[response.Error]; !ok {
		return ""
	}
	return response.Error
}

func atprotoMaterialApplyStatus(status int, response []byte) error {
	failure := atprotoMaterialApplyRejection(status, response)
	if atprotoMaterialDefiniteRejection(status, response) {
		return errors.Join(failure, ErrMaterialSubmissionRejected)
	}
	return failure
}

func atprotoMaterialDefiniteRejection(status int, response []byte) bool {
	if status < 400 || status >= 500 || status == 401 || status == 403 {
		return false
	}
	return atprotoMaterialRefusalCode(response) != ""
}

func atprotoMaterialApplyRejection(status int, response []byte) error {
	code := atprotoMaterialSafeCode(response)
	statusError := atprotoMaterialProviderStatus(status, response)
	switch {
	case status >= 400 && status < 500 && code == "InvalidSwap":
		return errors.Join(atproto.ErrFenceLost, atproto.ErrCandidateMayBeDisclosed, statusError)
	case status == 429:
		return errors.Join(atproto.ErrPublicationRateLimited, atproto.ErrCandidateMayBeDisclosed, statusError)
	case status >= 400 && status < 500 && (code == "QuotaExceeded" || code == "StorageQuotaExceeded"):
		return errors.Join(atproto.ErrPublicationQuota, atproto.ErrCandidateMayBeDisclosed, statusError)
	case status >= 400 && status < 500 && code == "RateLimitExceeded":
		return errors.Join(atproto.ErrPublicationRateLimited, atproto.ErrCandidateMayBeDisclosed, statusError)
	case status == 401 || status == 403:
		return errors.Join(
			atproto.ErrPublicationQueued,
			atproto.ErrBatchRejected,
			atproto.ErrCandidateMayBeDisclosed,
			statusError,
		)
	case status >= 400 && status < 500 && (status == 413 || code == "RequestTooLarge" || code == "PayloadTooLarge"):
		return errors.Join(atproto.ErrPublicationBatchTooLarge, atproto.ErrCandidateMayBeDisclosed, statusError)
	case status >= 400 && status < 500:
		return errors.Join(atproto.ErrBatchRejected, atproto.ErrCandidateMayBeDisclosed, statusError)
	default:
		return errors.Join(atproto.ErrAmbiguousTransport, atproto.ErrCandidateMayBeDisclosed, statusError)
	}
}

func atprotoMaterialUploadStatus(status int, response []byte) error {
	code := atprotoMaterialSafeCode(response)
	statusError := atprotoMaterialProviderStatus(status, response)
	switch {
	case status == 429:
		return errors.Join(atproto.ErrPublicationRateLimited, atproto.ErrCandidateMayBeDisclosed, statusError)
	case status >= 400 && status < 500 && (code == "QuotaExceeded" || code == "StorageQuotaExceeded"):
		return errors.Join(atproto.ErrPublicationQuota, atproto.ErrCandidateMayBeDisclosed, statusError)
	case status >= 400 && status < 500 && code == "RateLimitExceeded":
		return errors.Join(atproto.ErrPublicationRateLimited, atproto.ErrCandidateMayBeDisclosed, statusError)
	case status == 401 || status == 403:
		return errors.Join(
			atproto.ErrPublicationQueued,
			atproto.ErrBatchRejected,
			atproto.ErrCandidateMayBeDisclosed,
			statusError,
		)
	case status >= 400 && status < 500 && (status == 413 || code == "BlobTooLarge"):
		return errors.Join(atproto.ErrCandidateExceedsBlobUploadLimit, atproto.ErrCandidateMayBeDisclosed, statusError)
	case status >= 400 && status < 500:
		return errors.Join(atproto.ErrBatchRejected, atproto.ErrCandidateMayBeDisclosed, statusError)
	default:
		return errors.Join(atproto.ErrAmbiguousTransport, atproto.ErrCandidateMayBeDisclosed, statusError)
	}
}

func atprotoMaterialProviderStatus(status int, response []byte) *atproto.ProviderStatusError {
	return &atproto.ProviderStatusError{StatusCode: status, Code: atprotoMaterialSafeCode(response)}
}

func atprotoMaterialSafeCode(body []byte) string {
	var response struct {
		Error string `json:"error"`
	}
	if json.Unmarshal(body, &response) != nil {
		return ""
	}
	switch response.Error {
	case "InvalidRequest",
		"InvalidRecord",
		"InvalidMimeType",
		"InvalidSwap",
		"QuotaExceeded",
		"StorageQuotaExceeded",
		"RateLimitExceeded",
		"BlobTooLarge",
		"RequestTooLarge",
		"PayloadTooLarge",
		"AuthRequired":
		return response.Error
	default:
		return ""
	}
}

const publicationSelectionMaxTargets = 256
const publicationSelectionMaxStringBytes = 1 << 20
const publicationSelectionMaxExcludes = 64
const publicationSelectionMaxExcludeBytes = 4096

type publicationSelectionStageCode string
type publicationSelectionReasonCode string

type publicationContextAffinity struct {
	identity byte
}

type PublicationLocalContext struct {
	paths        platform.Paths
	files        CapturePort
	settings     SettingsPort
	affinity     *publicationContextAffinity
	pathBytes    int
	provisioning bool
}

type publicationSelection struct {
	context      *PublicationLocalContext
	target       config.Target
	portable     model.Target
	mode         config.Mode
	excludes     []string
	settingRefs  []SettingRef
	resolvedPath string
	anchorPath   string
	anchorName   string
	anchorInfo   os.FileInfo
}

const (
	publicationSelectionStage = publicationSelectionStageCode("selection")

	publicationSelectionReasonInput    = publicationSelectionReasonCode("input_invalid")
	publicationSelectionReasonConfig   = publicationSelectionReasonCode("config_invalid")
	publicationSelectionReasonTarget   = publicationSelectionReasonCode("target_mismatch")
	publicationSelectionReasonBounds   = publicationSelectionReasonCode("bounds_exceeded")
	publicationSelectionReasonRoot     = publicationSelectionReasonCode("root_invalid")
	publicationSelectionReasonSettings = publicationSelectionReasonCode("settings_invalid")
	publicationSelectionReasonCanceled = publicationSelectionReasonCode("canceled")
)

func samePublicationContext(left, right *PublicationLocalContext) bool {
	return left != nil && right != nil && left.affinity != nil && left.affinity == right.affinity
}

func NewPublicationLocalContext(
	paths platform.Paths,
	capture CapturePort,
	settings SettingsPort,
) (*PublicationLocalContext, error) {
	return newPublicationLocalContext(paths, capture, settings, false)
}

func NewProvisioningLocalContext(
	paths platform.Paths,
	capture CapturePort,
	settings SettingsPort,
) (*PublicationLocalContext, error) {
	return newPublicationLocalContext(paths, capture, settings, true)
}

func newPublicationLocalContext(
	paths platform.Paths,
	capture CapturePort,
	settings SettingsPort,
	provisioning bool,
) (*PublicationLocalContext, error) {
	budget := publicationStringBudget{}
	for _, value := range []string{paths.Home, paths.ConfigHome, paths.StateHome, paths.CacheHome, paths.DataHome} {
		if value == "" || len(value) > model.MaxRelativePathBytes || !filepath.IsAbs(value) ||
			!utf8.ValidString(value) ||
			strings.IndexByte(value, 0) >= 0 ||
			!budget.add(value) {
			return nil, publicationSelectionFailure(context.Background(), publicationSelectionReasonInput)
		}
	}
	if nilPublicationDependency(capture) {
		capture = LocalFilesCapture{}
	}
	if nilPublicationDependency(settings) {
		settings = nil
	}
	return &PublicationLocalContext{
		paths: paths, files: capture, settings: settings,
		affinity: &publicationContextAffinity{identity: 1}, pathBytes: budget.used,
		provisioning: provisioning,
	}, nil
}

func selectPublicationTarget(
	ctx context.Context,
	local *PublicationLocalContext,
	configuration config.Config,
	selectedID string,
	expected model.Target,
) (publicationSelection, error) {
	if ctx == nil || local == nil || local.affinity == nil || local.files == nil ||
		!validPublicationContextPaths(local.paths) {
		return publicationSelection{}, publicationSelectionFailure(ctx, publicationSelectionReasonInput)
	}
	if err := ctx.Err(); err != nil {
		return publicationSelection{}, publicationSelectionFailure(ctx, publicationSelectionReasonCanceled)
	}
	if len(configuration.Targets) > publicationSelectionMaxTargets {
		return publicationSelection{}, publicationSelectionFailure(ctx, publicationSelectionReasonBounds)
	}
	for _, target := range configuration.Targets {
		if target.Root != nil {
			if len(target.Root.Exclude) > publicationSelectionMaxExcludes {
				return publicationSelection{}, publicationSelectionFailure(ctx, publicationSelectionReasonBounds)
			}
			for _, pattern := range target.Root.Exclude {
				if len(pattern) > publicationSelectionMaxExcludeBytes {
					return publicationSelection{}, publicationSelectionFailure(ctx, publicationSelectionReasonBounds)
				}
			}
		}
		if target.GNOMEPolicy != nil && len(target.GNOMEPolicy.Categories) > matrix.MaxKeys {
			return publicationSelection{}, publicationSelectionFailure(ctx, publicationSelectionReasonBounds)
		}
	}
	budget := publicationStringBudget{used: local.pathBytes}
	if !addPublicationConfigStrings(&budget, configuration) || !budget.add(selectedID) ||
		!addPortableTargetStrings(&budget, expected) {
		return publicationSelection{}, publicationSelectionFailure(ctx, publicationSelectionReasonBounds)
	}
	if configuration.Version != config.Version || configuration.Validate() != nil {
		return publicationSelection{}, publicationSelectionFailure(ctx, publicationSelectionReasonConfig)
	}
	if expected.Validate() != nil || selectedID == "" {
		return publicationSelection{}, publicationSelectionFailure(ctx, publicationSelectionReasonTarget)
	}

	selectedIndex := -1
	var selected config.Target
	for index, target := range configuration.Targets {
		if target.ID != selectedID {
			continue
		}
		if selectedIndex != -1 {
			return publicationSelection{}, publicationSelectionFailure(ctx, publicationSelectionReasonTarget)
		}
		selectedIndex = index
		selected = target
	}
	if selectedIndex == -1 {
		return publicationSelection{}, publicationSelectionFailure(ctx, publicationSelectionReasonTarget)
	}
	portable, err := selected.Model()
	if err != nil || !reflect.DeepEqual(portable, expected) {
		return publicationSelection{}, publicationSelectionFailure(ctx, publicationSelectionReasonTarget)
	}
	others := configuration
	others.Targets = make([]config.Target, 0, len(configuration.Targets)-1)
	for index, target := range configuration.Targets {
		if index != selectedIndex {
			others.Targets = append(others.Targets, target)
		}
	}
	if config.CheckAddition(others, local.paths, selected) != nil {
		return publicationSelection{}, publicationSelectionFailure(ctx, publicationSelectionReasonRoot)
	}

	selection := publicationSelection{context: local}
	if selected.Source == model.SourceFiles {
		var derivedPaths []string
		selection.resolvedPath, selection.anchorPath, selection.anchorName, selection.anchorInfo, derivedPaths, err = resolvePublicationFileAnchor(
			selected,
			local.paths,
			local.provisioning,
		)
		if err != nil {
			return publicationSelection{}, publicationSelectionFailure(ctx, publicationSelectionReasonRoot)
		}
		for _, path := range derivedPaths {
			if !budget.add(path) {
				return publicationSelection{}, publicationSelectionFailure(ctx, publicationSelectionReasonBounds)
			}
		}
	} else {
		if local.settings == nil || selected.GNOMEPolicy == nil ||
			len(selected.GNOMEPolicy.Categories) > matrix.MaxKeys {
			return publicationSelection{}, publicationSelectionFailure(ctx, publicationSelectionReasonSettings)
		}
		refs, resolveErr := approvedSettings(ctx, local.settings, selected)
		if resolveErr != nil || len(refs) > matrix.MaxKeys {
			return publicationSelection{}, publicationSelectionFailure(ctx, publicationSelectionReasonSettings)
		}
		for _, ref := range refs {
			if !budget.add(ref.SchemaID) || !budget.add(ref.Path) || !budget.add(ref.Key) {
				return publicationSelection{}, publicationSelectionFailure(ctx, publicationSelectionReasonBounds)
			}
		}
		selection.settingRefs, resolveErr = validatePublicationSettingRefs(selected.ID, refs)
		if resolveErr != nil {
			return publicationSelection{}, publicationSelectionFailure(ctx, publicationSelectionReasonSettings)
		}
	}
	if err := ctx.Err(); err != nil {
		return publicationSelection{}, publicationSelectionFailure(ctx, publicationSelectionReasonCanceled)
	}
	selection.target = cloneSelectionTarget(selected)
	selection.portable = cloneSelectionTargetModel(portable)
	selection.mode = selected.ModeOrDefault(configuration.Defaults)
	if selected.Root != nil {
		selection.excludes = append([]string(nil), selected.Root.Exclude...)
	}
	return selection, nil
}

type publicationStringBudget struct {
	used int
}

func (budget *publicationStringBudget) add(value string) bool {
	remaining := publicationSelectionMaxStringBytes - budget.used
	if remaining < 0 || len(value) > remaining {
		return false
	}
	if !utf8.ValidString(value) {
		return false
	}
	budget.used += len(value)
	return true
}

func addPublicationConfigStrings(budget *publicationStringBudget, configuration config.Config) bool {
	if !budget.add(string(configuration.Defaults.Mode)) {
		return false
	}
	for _, target := range configuration.Targets {
		if !budget.add(target.ID) || !budget.add(string(target.Source)) || !budget.add(string(target.Mode)) {
			return false
		}
		if target.Root != nil {
			if !budget.add(string(target.Root.Base)) || !budget.add(target.Root.Path) ||
				!budget.add(string(target.Root.Kind)) {
				return false
			}
			for _, pattern := range target.Root.Exclude {
				if !budget.add(pattern) {
					return false
				}
			}
		}
		if target.GNOMEPolicy != nil {
			if !budget.add(string(target.GNOMEPolicy.Approval)) || !budget.add(target.GNOMEPolicy.KeyDigest) {
				return false
			}
			for _, category := range target.GNOMEPolicy.Categories {
				if !budget.add(category) {
					return false
				}
			}
		}
	}
	return true
}

func addPortableTargetStrings(budget *publicationStringBudget, target model.Target) bool {
	if !budget.add(target.ID) || !budget.add(string(target.Source)) {
		return false
	}
	if target.Root != nil {
		return budget.add(string(target.Root.Base)) && budget.add(target.Root.Path) &&
			budget.add(string(target.Root.Kind))
	}
	return true
}

func nilPublicationDependency(dependency any) bool {
	if dependency == nil {
		return true
	}
	value := reflect.ValueOf(dependency)
	switch value.Kind() {
	case reflect.Chan, reflect.Func, reflect.Interface, reflect.Map, reflect.Pointer, reflect.Slice:
		return value.IsNil()
	default:
		return false
	}
}

func validPublicationContextPaths(paths platform.Paths) bool {
	for _, value := range []string{paths.Home, paths.ConfigHome, paths.StateHome, paths.CacheHome, paths.DataHome} {
		if value == "" || len(value) > model.MaxRelativePathBytes || !filepath.IsAbs(value) ||
			!utf8.ValidString(value) ||
			strings.IndexByte(value, 0) >= 0 {
			return false
		}
	}
	return true
}

func resolvePublicationFileAnchor(
	target config.Target,
	paths platform.Paths,
	allowMissingRoot bool,
) (string, string, string, os.FileInfo, []string, error) {
	if target.Source != model.SourceFiles || target.Root == nil {
		return "", "", "", nil, nil, os.ErrInvalid
	}
	logicalPath, err := target.ResolvedPath(paths)
	if err != nil {
		return "", "", "", nil, nil, err
	}
	resolvedPath, err := platform.RealPath(logicalPath)
	if err != nil {
		return "", "", "", nil, nil, err
	}
	var declaredBase string
	switch target.Root.Base {
	case model.RootHome:
		declaredBase, err = platform.RealPath(paths.Home)
	case model.RootXDGConfig:
		declaredBase, err = platform.RealPath(paths.ConfigHome)
	default:
		return "", "", "", nil, nil, os.ErrInvalid
	}
	if err != nil || !publicationPathWithin(declaredBase, resolvedPath) {
		return "", "", "", nil, nil, os.ErrPermission
	}
	homeBase, homeErr := platform.RealPath(paths.Home)
	configBase, configErr := platform.RealPath(paths.ConfigHome)
	if homeErr != nil || configErr != nil || resolvedPath == homeBase || resolvedPath == configBase {
		return "", "", "", nil, nil, os.ErrPermission
	}
	info, statErr := os.Stat(resolvedPath)
	missingRoot := false
	if statErr != nil {
		if !allowMissingRoot || !errors.Is(statErr, os.ErrNotExist) {
			return "", "", "", nil, nil, statErr
		}
		missingRoot = true
	}
	anchorPath := resolvedPath
	anchorName := ""
	switch target.Root.Kind {
	case model.SelectionDirectory:
		if missingRoot {
			anchorPath, info, err = publicationExistingAncestor(logicalPath)
			if err != nil || !publicationProvisioningAnchor(homeBase, declaredBase, anchorPath) {
				return "", "", "", nil, nil, os.ErrPermission
			}
			break
		}
		if !info.IsDir() {
			return "", "", "", nil, nil, os.ErrInvalid
		}
		for _, basePath := range []string{homeBase, configBase} {
			baseInfo, statErr := os.Stat(basePath)
			if statErr == nil && os.SameFile(info, baseInfo) {
				return "", "", "", nil, nil, os.ErrPermission
			}
		}
	case model.SelectionFile:
		if !missingRoot {
			lexicalInfo, lstatErr := os.Lstat(logicalPath)
			if lstatErr != nil || lexicalInfo.Mode()&os.ModeSymlink != 0 || !info.Mode().IsRegular() {
				return "", "", "", nil, nil, os.ErrInvalid
			}
		}
		anchorName = filepath.Base(logicalPath)
		logicalParent, parentErr := platform.RealPath(filepath.Dir(logicalPath))
		if parentErr != nil || anchorName != filepath.Base(resolvedPath) ||
			logicalParent != filepath.Dir(resolvedPath) || anchorName == "." || anchorName == ".." {
			return "", "", "", nil, nil, os.ErrInvalid
		}
		anchorPath, info, err = publicationExistingAncestor(filepath.Dir(logicalPath))
		if err != nil || !publicationProvisioningAnchor(homeBase, declaredBase, anchorPath) {
			return "", "", "", nil, nil, os.ErrPermission
		}
	default:
		return "", "", "", nil, nil, os.ErrInvalid
	}
	derivedPaths := []string{logicalPath, resolvedPath, declaredBase, homeBase, configBase, anchorPath, anchorName}
	return resolvedPath, anchorPath, anchorName, info, derivedPaths, nil
}

func publicationProvisioningAnchor(homeBase, declaredBase, anchor string) bool {
	if publicationPathWithin(declaredBase, anchor) {
		return true
	}
	return anchor == homeBase && publicationPathWithin(homeBase, declaredBase)
}

func publicationExistingAncestor(path string) (string, os.FileInfo, error) {
	resolved, err := platform.RealPath(path)
	if err != nil {
		return "", nil, err
	}
	for {
		info, statErr := os.Stat(resolved)
		if statErr == nil {
			if !info.IsDir() || info.Mode()&os.ModeSymlink != 0 {
				return "", nil, os.ErrInvalid
			}
			return resolved, info, nil
		}
		if !errors.Is(statErr, os.ErrNotExist) {
			return "", nil, statErr
		}
		parent := filepath.Dir(resolved)
		if parent == resolved {
			return "", nil, os.ErrInvalid
		}
		resolved = parent
	}
}

func publicationPathWithin(root, candidate string) bool {
	relative, err := filepath.Rel(filepath.Clean(root), filepath.Clean(candidate))
	if err != nil || filepath.IsAbs(relative) {
		return false
	}
	if relative == "." {
		return true
	}
	return !slices.Contains(strings.Split(relative, string(filepath.Separator)), "..")
}

func cloneSelectionTarget(target config.Target) config.Target {
	out := target
	if target.Root != nil {
		root := *target.Root
		root.Exclude = append([]string(nil), target.Root.Exclude...)
		out.Root = &root
	}
	if target.GNOMEPolicy != nil {
		policy := *target.GNOMEPolicy
		policy.Categories = append([]string(nil), target.GNOMEPolicy.Categories...)
		out.GNOMEPolicy = &policy
	}
	return out
}

func cloneSelectionTargetModel(target model.Target) model.Target {
	out := target
	if target.Root != nil {
		root := *target.Root
		out.Root = &root
	}
	return out
}

func validatePublicationSettingRefs(targetID string, refs []SettingRef) ([]SettingRef, error) {
	if len(refs) > matrix.MaxKeys {
		return nil, errors.New("invalid selected settings")
	}
	seen := make(map[model.EntryKey]struct{}, len(refs))
	validated := make([]SettingRef, 0, len(refs))
	for _, ref := range refs {
		key := model.EntryKey{
			TargetID:     targetID,
			Source:       model.SourceGNOME,
			SchemaID:     ref.SchemaID,
			SettingsPath: ref.Path,
			SettingKey:   ref.Key,
		}
		locator := matrix.KeyRef{SchemaID: ref.SchemaID, Path: ref.Path, Key: ref.Key}
		if key.Validate() != nil || locator.Validate() != nil {
			return nil, errors.New("invalid selected settings")
		}
		if _, duplicate := seen[key]; duplicate {
			return nil, errors.New("invalid selected settings")
		}
		seen[key] = struct{}{}
		validated = append(validated, ref)
	}
	sortSettingRefs(validated)
	return validated, nil
}

func sortSettingRefs(refs []SettingRef) {
	for i := 1; i < len(refs); i++ {
		for j := i; j > 0 && settingRefLess(refs[j], refs[j-1]); j-- {
			refs[j], refs[j-1] = refs[j-1], refs[j]
		}
	}
}

func settingRefLess(left, right SettingRef) bool {
	if left.SchemaID != right.SchemaID {
		return left.SchemaID < right.SchemaID
	}
	if left.Path != right.Path {
		return left.Path < right.Path
	}
	return left.Key < right.Key
}

func publicationSelectionFailure(ctx context.Context, reason publicationSelectionReasonCode) error {
	if ctx != nil && ctx.Err() != nil {
		reason = publicationSelectionReasonCanceled
	}
	return publicationReconciliationFailure(
		ctx,
		publicationReconciliationStage(publicationSelectionStage),
		publicationReconciliationReason(reason),
		nil,
	)
}

var ErrPublicationReconciliation = errors.New("publication reconciliation refused")

type publicationReconciliationStage string
type publicationReconciliationReason string

type publicationReconciliationError struct {
	stage        publicationReconciliationStage
	reason       publicationReconciliationReason
	cancellation error
}

func (e *publicationReconciliationError) Error() string {
	return "publication reconciliation: " + string(e.stage) + "/" + string(e.reason)
}

func (e *publicationReconciliationError) Is(target error) bool {
	return target == ErrPublicationReconciliation || target != nil && target == e.cancellation
}

func (e *publicationReconciliationError) Stage() string  { return string(e.stage) }
func (e *publicationReconciliationError) Reason() string { return string(e.reason) }

const (
	publicationReasonRequestInvalid publicationReconciliationReason = "request_invalid"
	publicationReasonCanceled       publicationReconciliationReason = "canceled"
	publicationReasonNoFloor        publicationReconciliationReason = "no_floor"
	publicationReasonUnavailable    publicationReconciliationReason = "unavailable"
	publicationReasonBinding        publicationReconciliationReason = "binding_mismatch"
	publicationReasonFloor          publicationReconciliationReason = "floor_mismatch"
	publicationReasonEvidence       publicationReconciliationReason = "evidence_mismatch"
	publicationReasonRecord         publicationReconciliationReason = "record_invalid"
	publicationReasonPayload        publicationReconciliationReason = "payload_invalid"
	publicationReasonPosition       publicationReconciliationReason = "position_changed"
)

func publicationReconciliationFailure(
	ctx context.Context,
	stage publicationReconciliationStage,
	reason publicationReconciliationReason,
	cause error,
) error {
	cancellation := error(nil)
	if ctx != nil {
		if err := ctx.Err(); errors.Is(err, context.Canceled) || errors.Is(err, context.DeadlineExceeded) {
			cancellation = err
		}
	}
	if cancellation == nil {
		if errors.Is(cause, context.Canceled) {
			cancellation = context.Canceled
		} else if errors.Is(cause, context.DeadlineExceeded) {
			cancellation = context.DeadlineExceeded
		}
	}
	if cancellation != nil {
		reason = publicationReasonCanceled
	}
	return &publicationReconciliationError{stage: stage, reason: reason, cancellation: cancellation}
}
