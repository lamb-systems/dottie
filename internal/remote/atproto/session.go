package atproto

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"sort"
	"strings"

	"github.com/lamb-systems/dottie/internal/platform"
)

const sessionEnvelopeVersion = 1

const (
	SessionStateUsable         = "usable"
	SessionStateRefreshPending = "refresh-pending"
)

type Session struct {
	DID            string
	Handle         string
	Issuer         string
	TokenEndpoint  string
	Scopes         []string
	State          string
	AccessToken    Secret
	RefreshToken   Secret
	DPoPPrivateKey Secret
}

type SessionStatus struct {
	DID           string
	Handle        string
	Issuer        string
	TokenEndpoint string
	Scopes        []string
	State         string
	HasRefresh    bool
}

type sessionEnvelope struct {
	Version        int      `json:"version"`
	DID            string   `json:"did"`
	Handle         string   `json:"handle,omitempty"`
	Issuer         string   `json:"issuer"`
	TokenEndpoint  string   `json:"token_endpoint"`
	Scopes         []string `json:"scopes"`
	State          string   `json:"state,omitempty"`
	RefreshToken   string   `json:"refresh_token,omitempty"`
	DPoPPrivateKey string   `json:"dpop_private_key,omitempty"`
}

func (s *Session) Validate() error {
	if s == nil || !validDID(s.DID) || s.Issuer == "" || s.TokenEndpoint == "" || s.RefreshToken.Reveal() == "" ||
		s.DPoPPrivateKey.Reveal() == "" {
		return errors.New("incomplete OAuth session")
	}
	if s.State != "" && s.State != SessionStateUsable {
		return errors.New("OAuth session is not usable")
	}
	if s.Handle != "" {
		handle, err := normalizeHandle(s.Handle)
		if err != nil || handle != s.Handle {
			return errors.New("invalid OAuth session handle")
		}
	}
	if _, err := validateHTTPSURL(s.Issuer); err != nil {
		return errors.New("invalid OAuth session issuer")
	}
	if _, err := validateHTTPSURL(s.TokenEndpoint); err != nil {
		return errors.New("invalid OAuth session token endpoint")
	}
	if _, err := canonicalScopes(s.Scopes); err != nil {
		return errors.New("invalid OAuth session scopes")
	}
	if _, err := parsePrivateKey(s.DPoPPrivateKey); err != nil {
		return err
	}
	return nil
}

func (s *Session) RequirePublicationScopes() error {
	if s == nil {
		return ErrSessionUnavailable
	}
	return ValidatePublicationScopes(s.Scopes)
}

func (e sessionEnvelope) status() (SessionStatus, error) {
	if e.Version != sessionEnvelopeVersion || !validDID(e.DID) {
		return SessionStatus{}, ErrSessionUnavailable
	}
	if e.State == "" {
		e.State = SessionStateUsable
	}
	if e.State != SessionStateUsable && e.State != SessionStateRefreshPending {
		return SessionStatus{}, ErrSessionUnavailable
	}
	if e.Handle != "" {
		handle, err := normalizeHandle(e.Handle)
		if err != nil || handle != e.Handle {
			return SessionStatus{}, ErrSessionUnavailable
		}
	}
	if _, err := validateHTTPSURL(e.Issuer); err != nil {
		return SessionStatus{}, ErrSessionUnavailable
	}
	if _, err := validateHTTPSURL(e.TokenEndpoint); err != nil {
		return SessionStatus{}, ErrSessionUnavailable
	}
	scopes, err := canonicalScopes(e.Scopes)
	if err != nil {
		return SessionStatus{}, ErrSessionUnavailable
	}
	if e.State == SessionStateUsable && (e.RefreshToken == "" || e.DPoPPrivateKey == "") {
		return SessionStatus{}, ErrSessionUnavailable
	}
	if e.State == SessionStateUsable {
		if _, err := parsePrivateKey(NewSecret(e.DPoPPrivateKey)); err != nil {
			return SessionStatus{}, ErrSessionUnavailable
		}
	}
	if e.State == SessionStateRefreshPending && (e.RefreshToken != "" || e.DPoPPrivateKey != "") {
		return SessionStatus{}, ErrSessionUnavailable
	}
	return SessionStatus{
		DID:           e.DID,
		Handle:        e.Handle,
		Issuer:        e.Issuer,
		TokenEndpoint: e.TokenEndpoint,
		Scopes:        scopes,
		State:         e.State,
		HasRefresh:    e.State == SessionStateUsable,
	}, nil
}

const redactionMarker = "[REDACTED]"

type Secret struct {
	value []byte
}

func NewSecret(value string) Secret {
	return Secret{value: []byte(value)}
}

func (s Secret) Reveal() string {
	return string(s.value)
}

func (s Secret) Bytes() []byte {
	return append([]byte(nil), s.value...)
}

func (Secret) String() string {
	return redactionMarker
}

func (Secret) GoString() string {
	return redactionMarker
}

func (Secret) Format(state fmt.State, _ rune) {
	_, _ = state.Write([]byte(redactionMarker))
}

func (Secret) MarshalText() ([]byte, error) {
	return []byte(redactionMarker), nil
}

func (Secret) MarshalJSON() ([]byte, error) {
	return json.Marshal(redactionMarker)
}

const sessionItemPrefix = "session:"

var ErrSessionListingUnavailable = errors.New("stored account sessions cannot be listed")

type SessionItemLister interface {
	ListItems(context.Context, string) ([]string, error)
}

func (c *Client) ListSessionDIDs(ctx context.Context) ([]string, error) {
	if c.Store == nil {
		return nil, ErrSessionUnavailable
	}
	lister, ok := c.Store.(SessionItemLister)
	if !ok {
		return nil, ErrSessionListingUnavailable
	}
	names, err := lister.ListItems(ctx, sessionItemPrefix)
	if err != nil {
		if errors.Is(err, platform.ErrKeyringLocked) || errors.Is(err, platform.ErrKeyringUnavailable) {
			return nil, err
		}
		return nil, ErrSessionListingUnavailable
	}
	seen := make(map[string]struct{}, len(names))
	dids := make([]string, 0, len(names))
	for _, name := range names {
		if !strings.HasPrefix(name, sessionItemPrefix) || name == sessionItemPrefix {
			return nil, ErrSessionUnavailable
		}
		encoded, loadErr := c.Store.Load(ctx, name)
		if loadErr != nil {
			if errors.Is(loadErr, platform.ErrKeyringLocked) || errors.Is(loadErr, platform.ErrKeyringUnavailable) {
				return nil, loadErr
			}
			return nil, ErrSessionUnavailable
		}
		var header struct {
			Version int    `json:"version"`
			DID     string `json:"did"`
		}
		if json.Unmarshal(encoded, &header) != nil || header.Version != sessionEnvelopeVersion ||
			!validDID(header.DID) {
			return nil, ErrSessionUnavailable
		}
		if sessionItemName(c.ClientID, header.DID) != name {
			return nil, ErrSessionUnavailable
		}
		if _, duplicate := seen[header.DID]; duplicate {
			continue
		}
		seen[header.DID] = struct{}{}
		dids = append(dids, header.DID)
	}
	sort.Strings(dids)
	return dids, nil
}
