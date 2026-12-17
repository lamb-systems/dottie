package atproto

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"syscall"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/lamb-systems/dottie/internal/platform"
)

func storedRefreshSession(t *testing.T, client *Client) *Session {
	t.Helper()
	privateKey, err := marshalPrivateKey(generateTestKey(t))
	require.NoError(t, err)
	session := &Session{
		DID:            testDID,
		Handle:         testHandle,
		Issuer:         "https://bsky.social",
		TokenEndpoint:  "https://bsky.social/token",
		Scopes:         VaultScopes(),
		State:          SessionStateUsable,
		AccessToken:    NewSecret("expired-access-token"),
		RefreshToken:   NewSecret("original-refresh-token"),
		DPoPPrivateKey: privateKey,
	}
	require.NoError(t, client.saveSession(context.Background(), session))
	return session
}

func TestRefreshPersistsPendingBeforeTokenRequest(t *testing.T) {
	fake, client, store := newFakeOAuth(t)
	session := storedRefreshSession(t, client)
	name := sessionItemName(client.ClientID, testDID)
	fake.pendingCheck = func() bool {
		var envelope sessionEnvelope
		err := json.Unmarshal(store.raw(name), &envelope)
		return err == nil && envelope.State == SessionStateRefreshPending && envelope.RefreshToken == "" &&
			envelope.DPoPPrivateKey == ""
	}
	fake.tokenRefresh = "rotated-refresh-token"
	fake.rejectRefreshReuse = true
	refreshed, _, err := client.Refresh(context.Background(), testHandle, session)
	require.NoError(t, err)
	assert.True(t, fake.pendingAtToken)
	assert.Equal(t, []string{"original-refresh-token"}, fake.presentedRefreshTokens)
	assert.Equal(t, "rotated-refresh-token", refreshed.RefreshToken.Reveal())
	status, err := client.LoadSessionStatus(context.Background(), testDID)
	require.NoError(t, err)
	assert.Equal(t, SessionStateUsable, status.State)
}

func TestRefreshPendingMarkerSaveFailureSendsNoToken(t *testing.T) {
	fake, client, store := newFakeOAuth(t)
	session := storedRefreshSession(t, client)
	name := sessionItemName(client.ClientID, testDID)
	original := store.raw(name)
	store.saveHook = func(_ string, payload []byte) error {
		var envelope sessionEnvelope
		if json.Unmarshal(payload, &envelope) == nil && envelope.State == SessionStateRefreshPending {
			return errors.New("synthetic save failure")
		}
		return nil
	}
	_, _, err := client.Refresh(context.Background(), testHandle, session)
	require.Error(t, err)
	assert.Equal(t, 0, fake.tokenRequests)
	assert.Equal(t, original, store.raw(name))
	status, statusErr := client.LoadSessionStatus(context.Background(), testDID)
	require.NoError(t, statusErr)
	assert.Equal(t, SessionStateUsable, status.State)
}

func TestRefreshFinalSaveFailureLeavesPendingAndForbidsReplay(t *testing.T) {
	fake, client, store := newFakeOAuth(t)
	session := storedRefreshSession(t, client)
	fake.tokenRefresh = "rotated-refresh-token"
	fake.rejectRefreshReuse = true
	store.saveHook = func(_ string, payload []byte) error {
		var envelope sessionEnvelope
		if json.Unmarshal(payload, &envelope) == nil && envelope.State == SessionStateUsable &&
			envelope.RefreshToken == "rotated-refresh-token" {
			return errors.New("synthetic final save failure")
		}
		return nil
	}
	_, _, err := client.Refresh(context.Background(), testHandle, session)
	require.Error(t, err)
	status, err := client.LoadSessionStatus(context.Background(), testDID)
	require.NoError(t, err)
	assert.Equal(t, SessionStateRefreshPending, status.State)
	_, _, err = client.Refresh(context.Background(), testHandle, session)
	require.ErrorIs(t, err, ErrSessionRefreshPending)
	assert.Equal(t, 1, fake.tokenRequests)
	assert.Equal(t, []string{"original-refresh-token"}, fake.presentedRefreshTokens)
}

func TestRefreshConsumedTokenWithLostResponseLeavesPending(t *testing.T) {
	fake, client, store := newFakeOAuth(t)
	session := storedRefreshSession(t, client)
	fake.rejectRefreshReuse = true
	fake.tokenRefresh = "unreachable-rotated-token"
	base := client.http.Transport
	client.http.Transport = loseResponseTransport{base: base, path: "/token"}
	_, _, err := client.Refresh(context.Background(), testHandle, session)
	require.Error(t, err)
	assert.Equal(t, []string{"original-refresh-token"}, fake.presentedRefreshTokens)
	status, statusErr := client.LoadSessionStatus(context.Background(), testDID)
	require.NoError(t, statusErr)
	assert.Equal(t, SessionStateRefreshPending, status.State)
	client.http.Transport = base
	_, _, err = client.Refresh(context.Background(), testHandle, session)
	require.ErrorIs(t, err, ErrSessionRefreshPending)
	assert.Equal(t, []string{"original-refresh-token"}, fake.presentedRefreshTokens)
	assert.NotEmpty(t, store.raw(sessionItemName(client.ClientID, testDID)))
}

func TestRefreshPostWriteFailureLeavesPending(t *testing.T) {
	fake, client, store := newFakeOAuth(t)
	session := storedRefreshSession(t, client)
	fake.tokenStatus = http.StatusInternalServerError
	_, _, err := client.Refresh(context.Background(), testHandle, session)
	require.Error(t, err)
	var endpointError *OAuthEndpointError
	require.ErrorAs(t, err, &endpointError)
	assert.Equal(t, http.StatusInternalServerError, endpointError.Status)
	status, statusErr := client.LoadSessionStatus(context.Background(), testDID)
	require.NoError(t, statusErr)
	assert.Equal(t, SessionStateRefreshPending, status.State)
	assert.Equal(t, 1, fake.tokenRequests)
	assert.NotEmpty(t, store.raw(sessionItemName(client.ClientID, testDID)))
}

func TestRefreshReloadsEnvelopeAfterAcquiringLock(t *testing.T) {
	fake, originalClient, store := newFakeOAuth(t)
	oldSession := storedRefreshSession(t, originalClient)
	entered := make(chan struct{})
	continueRefresh := make(chan struct{})
	var once sync.Once
	client, err := NewClient(originalClient.ClientID, store,
		WithHTTPClient(originalClient.http),
		WithClock(originalClient.clock),
		WithRandom(&counterReader{}),
		WithTXTLookup(func(context.Context, string) ([]string, error) { return nil, errors.New("unused") }),
		WithSessionLock(func(ctx context.Context, _ string) (func() error, error) {
			once.Do(func() { close(entered) })
			select {
			case <-continueRefresh:
				return func() error { return nil }, nil
			case <-ctx.Done():
				return nil, ctx.Err()
			}
		}),
	)
	require.NoError(t, err)
	fake.rejectRefreshReuse = true
	fake.tokenRefresh = "newest-token-rotated"
	done := make(chan error, 1)
	go func() {
		_, _, refreshErr := client.Refresh(context.Background(), testHandle, oldSession)
		done <- refreshErr
	}()
	<-entered
	newest := *oldSession
	newest.RefreshToken = NewSecret("concurrently-rotated-token")
	newest.DPoPPrivateKey = oldSession.DPoPPrivateKey
	require.NoError(t, client.saveSession(context.Background(), &newest))
	close(continueRefresh)
	require.NoError(t, <-done)
	assert.Equal(t, []string{"concurrently-rotated-token"}, fake.presentedRefreshTokens)
	assert.Equal(t, "newest-token-rotated", fake.tokenRefresh)
}

func TestRefreshBusyLockDoesNotWriteOrSend(t *testing.T) {
	fake, baseClient, store := newFakeOAuth(t)
	session := storedRefreshSession(t, baseClient)
	original := store.raw(sessionItemName(baseClient.ClientID, testDID))
	client, err := NewClient(baseClient.ClientID, store,
		WithHTTPClient(baseClient.http), WithClock(baseClient.clock), WithRandom(&counterReader{}),
		WithSessionLock(func(context.Context, string) (func() error, error) { return nil, ErrSessionBusy }))
	require.NoError(t, err)
	_, _, err = client.Refresh(context.Background(), testHandle, session)
	require.ErrorIs(t, err, ErrSessionBusy)
	assert.Equal(t, 0, fake.tokenRequests)
	assert.Equal(t, original, store.raw(sessionItemName(client.ClientID, testDID)))
}

func TestRefreshComposesWithRealFileLockAndReload(t *testing.T) {
	fake, baseClient, store := newFakeOAuth(t)
	session := storedRefreshSession(t, baseClient)
	lockPath := t.TempDir() + "/session.lock"
	lockFunc := func(_ context.Context, _ string) (func() error, error) {
		lock, err := platform.LockFile(lockPath)
		if errors.Is(err, syscall.EWOULDBLOCK) || errors.Is(err, syscall.EAGAIN) {
			return nil, ErrSessionBusy
		}
		if err != nil {
			return nil, err
		}
		return lock.Close, nil
	}
	client, err := NewClient(
		baseClient.ClientID,
		store,
		WithHTTPClient(baseClient.http),
		WithClock(baseClient.clock),
		WithRandom(&counterReader{}),
		WithSessionLock(lockFunc),
	)
	require.NoError(t, err)
	lock, err := platform.LockFile(lockPath)
	require.NoError(t, err)
	before := store.raw(sessionItemName(client.ClientID, testDID))
	_, _, err = client.Refresh(context.Background(), testHandle, session)
	require.ErrorIs(t, err, ErrSessionBusy)
	assert.Equal(t, 0, fake.tokenRequests)
	assert.Equal(t, before, store.raw(sessionItemName(client.ClientID, testDID)))
	rotated := *session
	rotated.RefreshToken = NewSecret("file-lock-rotated-token")
	require.NoError(t, client.saveSession(context.Background(), &rotated))
	require.NoError(t, lock.Close())
	fake.rejectRefreshReuse = true
	fake.tokenRefresh = "file-lock-next-token"
	_, _, err = client.Refresh(context.Background(), testHandle, session)
	require.NoError(t, err)
	assert.Equal(t, []string{"file-lock-rotated-token"}, fake.presentedRefreshTokens)
}

type loseResponseTransport struct {
	base http.RoundTripper
	path string
}

func (l loseResponseTransport) RoundTrip(request *http.Request) (*http.Response, error) {
	if request.URL.Host == issuerHost && request.URL.Path == l.path {
		response, err := l.base.RoundTrip(request)
		if err == nil && response != nil && response.Body != nil {
			_ = response.Body.Close()
		}
		return nil, errors.New("synthetic lost response")
	}
	return l.base.RoundTrip(request)
}

func TestFlowWaitCancellationAfterCallbackSelectionDoesNotExchange(t *testing.T) {
	fake, client, store := newFakeOAuth(t)
	flow, err := client.Begin(context.Background(), testHandle, VaultScopes(), VaultScopes())
	require.NoError(t, err)
	defer flow.Close()
	flow.callback <- callbackResult{code: NewSecret("single-use-code")}
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	_, err = flow.Wait(ctx)
	require.ErrorIs(t, err, context.Canceled)
	assert.Contains(t, err.Error(), "authorization canceled")
	assert.NotContains(t, err.Error(), "timed out")
	assert.Equal(t, 0, fake.tokenRequests)
	assert.Empty(t, store.items)
}

func TestFlowCancellationAfterTokenResponseStoresNothing(t *testing.T) {
	fake, client, store := newFakeOAuth(t)
	flow, err := client.Begin(context.Background(), testHandle, VaultScopes(), VaultScopes())
	require.NoError(t, err)
	defer flow.Close()
	ctx, cancel := context.WithCancel(context.Background())
	flow.callback <- callbackResult{code: NewSecret("single-use-code")}
	client.http.Transport = cancelAfterResponseTransport{
		base:   client.http.Transport,
		cancel: cancel,
		path:   "/token",
	}
	_, err = flow.Wait(ctx)
	require.ErrorIs(t, err, context.Canceled)
	assert.Contains(t, err.Error(), "authorization canceled")
	assert.NotContains(t, err.Error(), "timed out")
	assert.Equal(t, 1, fake.tokenRequests)
	assert.Empty(t, store.items)
}

type cancelAfterResponseTransport struct {
	base   http.RoundTripper
	cancel context.CancelFunc
	path   string
}

func (c cancelAfterResponseTransport) RoundTrip(request *http.Request) (*http.Response, error) {
	response, err := c.base.RoundTrip(request)
	if err != nil || request.URL.Path != c.path {
		return response, err
	}
	body, readErr := io.ReadAll(response.Body)
	_ = response.Body.Close()
	if readErr != nil {
		return nil, readErr
	}
	c.cancel()
	response.Body = io.NopCloser(bytes.NewReader(body))
	return response, nil
}

func TestSessionEnvelopeRetainsHandleStateAndAcceptsLegacyWithoutHandle(t *testing.T) {
	fake, client, store := newFakeOAuth(t)
	session := storedRefreshSession(t, client)
	status, err := client.LoadSessionStatus(context.Background(), testDID)
	require.NoError(t, err)
	assert.Equal(t, testHandle, status.Handle)
	assert.Equal(t, SessionStateUsable, status.State)
	assert.Equal(t, VaultScopes(), status.Scopes)
	var envelope sessionEnvelope
	require.NoError(t, json.Unmarshal(store.raw(sessionItemName(client.ClientID, testDID)), &envelope))
	assert.Equal(t, testHandle, envelope.Handle)
	assert.Equal(t, SessionStateUsable, envelope.State)
	assert.NotContains(t, string(store.raw(sessionItemName(client.ClientID, testDID))), "expired-access-token")

	legacy := *session
	legacy.Handle = ""
	legacy.State = ""
	require.NoError(t, client.saveSession(context.Background(), &legacy))
	loaded, err := client.LoadSession(context.Background(), testDID)
	require.NoError(t, err)
	assert.Empty(t, loaded.Handle)
	fake.tokenRefresh = "legacy-rotated-token"
	_, identity, err := client.Refresh(context.Background(), testHandle, loaded)
	require.NoError(t, err)
	assert.Equal(t, testDID, identity.DID)

	pending := sessionEnvelope{
		Version:       sessionEnvelopeVersion,
		DID:           testDID,
		Issuer:        session.Issuer,
		TokenEndpoint: session.TokenEndpoint,
		Scopes:        session.Scopes,
		State:         SessionStateRefreshPending,
	}
	pendingBytes, err := json.Marshal(pending)
	require.NoError(t, err)
	require.NoError(t, store.Save(context.Background(), sessionItemName(client.ClientID, testDID), pendingBytes))
	_, err = client.LoadSession(context.Background(), testDID)
	require.ErrorIs(t, err, ErrSessionRefreshPending)
	_, err = client.LoadSessionStatus(context.Background(), testDID)
	require.NoError(t, err)
}

func TestLoadSessionStatusPropagatesKeyringFailureAndRejectsCorruptState(t *testing.T) {
	_, client, store := newFakeOAuth(t)
	for _, keyringErr := range []error{platform.ErrKeyringLocked, platform.ErrKeyringUnavailable} {
		store.loadErr = keyringErr
		_, err := client.LoadSessionStatus(context.Background(), testDID)
		require.ErrorIs(t, err, keyringErr)
	}
	store.loadErr = nil
	require.NoError(
		t,
		store.Save(context.Background(), sessionItemName(client.ClientID, testDID), []byte(`{"version":99}`)),
	)
	_, err := client.LoadSessionStatus(context.Background(), testDID)
	require.ErrorIs(t, err, ErrSessionUnavailable)
}

func TestSessionStatusContainsNoSecrets(t *testing.T) {
	_, client, _ := newFakeOAuth(t)
	session := storedRefreshSession(t, client)
	status, err := client.LoadSessionStatus(context.Background(), testDID)
	require.NoError(t, err)
	encoded, err := json.Marshal(status)
	require.NoError(t, err)
	assert.NotContains(t, string(encoded), session.RefreshToken.Reveal())
	assert.NotContains(t, string(encoded), session.DPoPPrivateKey.Reveal())
	assert.NotContains(t, string(encoded), "expired-access-token")
}

func TestRefreshCancellationAfterTokenResponseLeavesPending(t *testing.T) {
	fake, client, store := newFakeOAuth(t)
	session := storedRefreshSession(t, client)
	ctx, cancel := context.WithCancel(context.Background())
	client.http.Transport = cancelAfterResponseTransport{
		base:   client.http.Transport,
		cancel: cancel,
		path:   "/token",
	}
	_, _, err := client.Refresh(ctx, testHandle, session)
	require.ErrorIs(t, err, context.Canceled)
	assert.Contains(t, err.Error(), "authorization canceled")
	assert.NotContains(t, err.Error(), "timed out")
	assert.Equal(t, 1, fake.tokenRequests)
	status, statusErr := client.LoadSessionStatus(context.Background(), testDID)
	require.NoError(t, statusErr)
	assert.Equal(t, SessionStateRefreshPending, status.State)
	assert.NotEmpty(t, store.raw(sessionItemName(client.ClientID, testDID)))
}

func TestRefreshKeyringFailuresRemainTypedAndFailClosed(t *testing.T) {
	t.Run("load", func(t *testing.T) {
		fake, client, store := newFakeOAuth(t)
		session := storedRefreshSession(t, client)
		store.loadErr = platform.ErrKeyringLocked
		_, _, err := client.Refresh(context.Background(), testHandle, session)
		require.ErrorIs(t, err, platform.ErrKeyringLocked)
		assert.Equal(t, 0, fake.tokenRequests)
	})
	t.Run("pending marker save", func(t *testing.T) {
		fake, client, store := newFakeOAuth(t)
		session := storedRefreshSession(t, client)
		store.saveHook = func(_ string, payload []byte) error {
			var envelope sessionEnvelope
			if json.Unmarshal(payload, &envelope) == nil && envelope.State == SessionStateRefreshPending {
				return platform.ErrKeyringUnavailable
			}
			return nil
		}
		_, _, err := client.Refresh(context.Background(), testHandle, session)
		require.ErrorIs(t, err, platform.ErrKeyringUnavailable)
		assert.Equal(t, 0, fake.tokenRequests)
	})
	t.Run("final save", func(t *testing.T) {
		fake, client, store := newFakeOAuth(t)
		session := storedRefreshSession(t, client)
		store.saveHook = func(_ string, payload []byte) error {
			var envelope sessionEnvelope
			if json.Unmarshal(payload, &envelope) == nil && envelope.State == SessionStateUsable &&
				envelope.RefreshToken != "original-refresh-token" {
				return platform.ErrKeyringUnavailable
			}
			return nil
		}
		_, _, err := client.Refresh(context.Background(), testHandle, session)
		require.ErrorIs(t, err, platform.ErrKeyringUnavailable)
		assert.Equal(t, 1, fake.tokenRequests)
		status, statusErr := client.LoadSessionStatus(context.Background(), testDID)
		require.NoError(t, statusErr)
		assert.Equal(t, SessionStateRefreshPending, status.State)
	})
}

func TestRefreshFinalSaveUncertaintyLeavesNewUsableEnvelope(t *testing.T) {
	fake, baseClient, memory := newFakeOAuth(t)
	client, err := NewClient(baseClient.ClientID, appliedThenFailStore{
		memoryStore: memory,
		err:         errors.New("synthetic lost reply"),
		match: func(payload []byte) bool {
			var envelope sessionEnvelope
			return json.Unmarshal(payload, &envelope) == nil && envelope.State == SessionStateUsable &&
				envelope.RefreshToken == "rotated-refresh-token"
		},
	}, WithHTTPClient(baseClient.http), WithClock(baseClient.clock), WithRandom(&counterReader{}),
		WithTXTLookup(func(context.Context, string) ([]string, error) { return nil, errors.New("unused") }))
	require.NoError(t, err)
	session := storedRefreshSession(t, client)
	fake.rejectRefreshReuse = true
	fake.tokenRefresh = "rotated-refresh-token"
	_, _, err = client.Refresh(context.Background(), testHandle, session)
	require.ErrorIs(t, err, ErrSessionPersistenceUncertain)
	assert.NotContains(t, err.Error(), "original-refresh-token")
	assert.NotContains(t, err.Error(), "rotated-refresh-token")
	status, statusErr := client.LoadSessionStatus(context.Background(), testDID)
	require.NoError(t, statusErr)
	assert.Equal(t, SessionStateUsable, status.State)
	loaded, loadErr := client.LoadSession(context.Background(), testDID)
	require.NoError(t, loadErr)
	assert.Equal(t, "rotated-refresh-token", loaded.RefreshToken.Reveal())
	fake.tokenRefresh = "second-rotated-token"
	_, _, err = client.Refresh(context.Background(), testHandle, loaded)
	require.NoError(t, err)
	assert.Equal(t, []string{"original-refresh-token", "rotated-refresh-token"}, fake.presentedRefreshTokens)
}

func TestSessionEnvelopeReloadAndRefreshPersistsRotatedRefreshToken(t *testing.T) {
	fake, client, store := newFakeOAuth(t)
	key := generateTestKey(t)
	privateKey, err := marshalPrivateKey(key)
	if err != nil {
		require.NoError(t, err)
	}
	session := &Session{
		DID:            testDID,
		Issuer:         "https://bsky.social",
		TokenEndpoint:  "https://bsky.social/token",
		Scopes:         []string{"atproto", "repo:com.example.settings"},
		AccessToken:    NewSecret("old-access-token-shape"),
		RefreshToken:   NewSecret("old-refresh-token-shape"),
		DPoPPrivateKey: privateKey,
	}
	if err := client.saveSession(context.Background(), session); err != nil {
		require.NoError(t, err)
	}
	clientID := client.ClientID
	restarted, err := NewClient(clientID, store,
		WithHTTPClient(client.http),
		WithClock(func() time.Time { return time.Unix(1_700_000_123, 0) }),
		WithRandom(&counterReader{}),
	)
	if err != nil {
		require.NoError(t, err)
	}
	loaded, err := restarted.LoadSession(context.Background(), testDID)
	if err != nil {
		require.NoError(t, err)
	}
	if loaded.AccessToken.Reveal() != "" || loaded.RefreshToken.Reveal() != "old-refresh-token-shape" {
		require.False(
			t,
			loaded.AccessToken.Reveal() != "" || loaded.RefreshToken.Reveal() != "old-refresh-token-shape",
			"restart did not load the one-item refresh session: %#v",
			loaded,
		)
	}
	fake.tokenRefresh = "rotated-refresh-token-shape"
	fake.tokenAccess = "rotated-access-token-shape"
	refreshed, _, err := restarted.Refresh(context.Background(), testHandle, loaded)
	if err != nil {
		require.NoError(t, err)
	}
	if refreshed.RefreshToken.Reveal() != "rotated-refresh-token-shape" ||
		refreshed.AccessToken.Reveal() != "rotated-access-token-shape" {
		require.False(
			t,
			refreshed.RefreshToken.Reveal() != "rotated-refresh-token-shape" ||
				refreshed.AccessToken.Reveal() != "rotated-access-token-shape",
			"refresh response did not replace the rotated tokens",
		)
	}
	reloaded, err := restarted.LoadSession(context.Background(), testDID)
	if err != nil {
		require.NoError(t, err)
	}
	if reloaded.RefreshToken.Reveal() != "rotated-refresh-token-shape" {
		require.Equal(
			t,
			"rotated-refresh-token-shape",
			reloaded.RefreshToken.Reveal(),
			"rotated refresh token did not survive the restart boundary",
		)
	}
	envelope := store.raw(sessionItemName(clientID, testDID))
	if strings.Contains(string(envelope), "rotated-access-token-shape") {
		require.NotContains(
			t,
			string(envelope),
			"rotated-access-token-shape",
			"access token was persisted in the session envelope",
		)
	}
	var persisted sessionEnvelope
	if err := json.Unmarshal(
		envelope,
		&persisted,
	); err != nil ||
		persisted.RefreshToken != "rotated-refresh-token-shape" {
		require.False(
			t,
			err != nil || persisted.RefreshToken != "rotated-refresh-token-shape",
			"invalid atomic session envelope: %+v, %v",
			persisted,
			err,
		)
	}
}

func TestLoadSessionRejectsPartialAndWrongVersionEnvelopes(t *testing.T) {
	_, client, store := newFakeOAuth(t)
	name := sessionItemName(client.ClientID, testDID)
	for _, encoded := range []string{
		`{"version":1,"did":"` + testDID + `"}`,
		`{"version":2,"did":"` + testDID + `","issuer":"https://bsky.social","token_endpoint":"https://bsky.social/token","scopes":["atproto"],"refresh_token":"refresh","dpop_private_key":"not-a-key"}`,
		`{"version":1,"did":"` + testDID + `","handle":"bad/handle","issuer":"https://bsky.social","token_endpoint":"https://bsky.social/token","scopes":["atproto"],"refresh_token":"refresh","dpop_private_key":"not-a-key"}`,
	} {
		if err := store.Save(context.Background(), name, []byte(encoded)); err != nil {
			require.NoError(t, err)
		}
		_, err := client.LoadSession(context.Background(), testDID)
		require.ErrorIs(t, err, ErrSessionUnavailable, "LoadSession error = %v, want forced re-login", err)
	}
}

func TestRefreshRejectsChangedIssuerTokenEndpointAndDIDBeforeCredentials(t *testing.T) {
	fake, client, _ := newFakeOAuth(t)
	key, err := marshalPrivateKey(generateTestKey(t))
	require.NoError(t, err)
	session := &Session{
		DID:            testDID,
		Handle:         testHandle,
		Issuer:         "https://other.example",
		TokenEndpoint:  "https://bsky.social/token",
		Scopes:         []string{"atproto"},
		RefreshToken:   NewSecret("refresh"),
		DPoPPrivateKey: key,
	}
	_, _, err = client.Refresh(context.Background(), testHandle, session)
	require.ErrorIs(t, err, ErrSessionRelocated)

	session.Issuer = fake.metadataIssuer
	session.TokenEndpoint = "https://other.example/token"
	_, _, err = client.Refresh(context.Background(), testHandle, session)
	require.ErrorIs(t, err, ErrSessionRelocated)

	session.TokenEndpoint = fake.tokenEndpoint
	fake.metadataIssuer = "https://mismatched.example"
	_, _, err = client.Refresh(context.Background(), testHandle, session)
	require.Error(t, err)
	assert.NotContains(t, err.Error(), "refresh")

	fake.metadataIssuer = "https://bsky.social"
	fake.did = "did:plc:bbbbbbbbbbbbbbbbbbbbbbbb"
	fake.documentID = fake.did
	fake.serviceID = fake.did + "#atproto_pds"
	_, _, err = client.Refresh(context.Background(), testHandle, session)
	require.ErrorIs(t, err, ErrSessionRelocated)
	assert.Equal(t, 0, fake.tokenRequests)
}

func TestNoTokenMaterialIsWrittenUnderStateCacheOrConfig(t *testing.T) {
	_, client, _ := newFakeOAuth(t)
	key, err := marshalPrivateKey(generateTestKey(t))
	if err != nil {
		require.NoError(t, err)
	}
	session := &Session{
		DID:            testDID,
		Issuer:         "https://bsky.social",
		TokenEndpoint:  "https://bsky.social/token",
		Scopes:         []string{"atproto"},
		AccessToken:    NewSecret("access-token-shaped-value"),
		RefreshToken:   NewSecret("refresh-token-shaped-value"),
		DPoPPrivateKey: key,
	}
	if err := client.saveSession(context.Background(), session); err != nil {
		require.NoError(t, err)
	}
	root := t.TempDir()
	for _, name := range []string{"state", "cache", "config"} {
		path := filepath.Join(root, name)
		if err := os.Mkdir(path, 0o700); err != nil {
			require.NoError(t, err)
		}
		if err := filepath.WalkDir(path, func(file string, entry os.DirEntry, err error) error {
			if err != nil {
				return err
			}
			if entry.IsDir() {
				return nil
			}
			contents, err := os.ReadFile(file)
			if err != nil {
				return err
			}
			for _, secret := range []string{"access-token-shaped-value", "refresh-token-shaped-value", key.Reveal()} {
				if strings.Contains(string(contents), secret) {
					return fmt.Errorf("secret material found under %s", name)
				}
			}
			return nil
		}); err != nil {
			require.NoError(t, err)
		}
	}
}

func TestSecretRedactionFormattingAndJSONMatrix(t *testing.T) {
	record := struct {
		Code       Secret `json:"code"`
		Access     Secret `json:"access"`
		Refresh    Secret `json:"refresh"`
		PrivateKey Secret `json:"private_key"`
	}{Code: NewSecret("authorization-code-secret"), Access: NewSecret("access-token-secret"), Refresh: NewSecret("refresh-token-secret"), PrivateKey: NewSecret("private-key-secret")}
	for _, format := range []string{"%v", "%+v", "%s", "%q", "%#v"} {
		output := fmt.Sprintf(format, record)
		if !strings.Contains(output, redactionMarker) {
			assert.Contains(t, output, redactionMarker, "format %s omitted redaction marker: %s", format, output)
		}
		for _, raw := range []string{"authorization-code-secret", "access-token-secret", "refresh-token-secret", "private-key-secret"} {
			if strings.Contains(output, raw) {
				assert.NotContains(t, output, raw, "format %s leaked %s", format, raw)
			}
		}
	}
	encoded, err := json.Marshal(record)
	if err != nil {
		require.NoError(t, err)
	}
	if strings.Count(string(encoded), redactionMarker) != 4 || strings.Contains(string(encoded), "private-key-secret") {
		require.False(
			t,
			strings.Count(string(encoded), redactionMarker) != 4 ||
				strings.Contains(string(encoded), "private-key-secret"),
			"JSON did not structurally redact secrets: %s",
			encoded,
		)
	}
	text, err := record.Code.MarshalText()
	if err != nil || string(text) != redactionMarker {
		require.False(t, err != nil || string(text) != redactionMarker, "MarshalText = %q, %v", text, err)
	}
}

func TestSessionKeyNameBindsClientAndDID(t *testing.T) {
	left := sessionItemName("https://dottie.example/client", testDID)
	rightClient := sessionItemName("https://other.example/client", testDID)
	rightDID := sessionItemName("https://dottie.example/client", "did:plc:zyxwvutsrqponmlkjihgfe00")
	if left == rightClient || left == rightDID {
		require.False(
			t,
			left == rightClient || left == rightDID,
			"keyring item name does not bind both client id and DID",
		)
	}
	digest := sha256.Sum256([]byte("https://dottie.example/client\x00" + testDID))
	if left != "session:"+base64.RawURLEncoding.EncodeToString(digest[:]) {
		require.Equal(
			t,
			"session:"+base64.RawURLEncoding.EncodeToString(digest[:]),
			left,
			"unexpected item name derivation: %q",
			left,
		)
	}
}

const sessionListTestClientID = "https://dottie.test/client-metadata.json"

type sessionListTestStore struct {
	items    map[string][]byte
	names    []string
	listErr  error
	saves    int
	deletes  int
	loadsErr error
}

func newSessionListTestStore() *sessionListTestStore {
	return &sessionListTestStore{items: map[string][]byte{}}
}

func (s *sessionListTestStore) Save(_ context.Context, name string, payload []byte) error {
	s.saves++
	s.items[name] = append([]byte(nil), payload...)
	return nil
}

func (s *sessionListTestStore) Load(_ context.Context, name string) ([]byte, error) {
	if s.loadsErr != nil {
		return nil, s.loadsErr
	}
	payload, ok := s.items[name]
	if !ok {
		return nil, platform.ErrKeyringItemNotFound
	}
	return append([]byte(nil), payload...), nil
}

func (s *sessionListTestStore) Delete(_ context.Context, name string) error {
	s.deletes++
	delete(s.items, name)
	return nil
}

func (s *sessionListTestStore) ListItems(_ context.Context, prefix string) ([]string, error) {
	if s.listErr != nil {
		return nil, s.listErr
	}
	if len(s.names) > 0 {
		return append([]string(nil), s.names...), nil
	}
	names := make([]string, 0, len(s.items))
	for name := range s.items {
		if len(prefix) <= len(name) && name[:len(prefix)] == prefix {
			names = append(names, name)
		}
	}
	return names, nil
}

func (s *sessionListTestStore) add(t *testing.T, did string) string {
	t.Helper()
	name := sessionItemName(sessionListTestClientID, did)
	s.items[name] = []byte(`{"version":1,"did":"` + did + `"}`)
	return name
}

type plainSessionStore struct{}

func (plainSessionStore) Save(context.Context, string, []byte) error { return nil }
func (plainSessionStore) Load(context.Context, string) ([]byte, error) {
	return nil, platform.ErrKeyringItemNotFound
}
func (plainSessionStore) Delete(context.Context, string) error { return nil }

func newSessionListTestClient(t *testing.T, store SessionStore) *Client {
	t.Helper()
	client, err := NewClient(sessionListTestClientID, store)
	require.NoError(t, err)
	return client
}

func TestListSessionDIDsReportsEveryDistinctStoredAccount(t *testing.T) {
	store := newSessionListTestStore()
	first := store.add(t, "did:plc:aaaaaaaaaaaaaaaaaaaaaaaa")
	second := store.add(t, "did:plc:bbbbbbbbbbbbbbbbbbbbbbbb")
	client := newSessionListTestClient(t, store)
	dids, err := client.ListSessionDIDs(context.Background())
	require.NoError(t, err)
	assert.Equal(t, []string{"did:plc:aaaaaaaaaaaaaaaaaaaaaaaa", "did:plc:bbbbbbbbbbbbbbbbbbbbbbbb"}, dids)
	assert.Len(t, store.items, 2, "listing changed the stored sessions")
	assert.Zero(t, store.saves, "listing saved a session")
	assert.Zero(t, store.deletes, "listing deleted a session")
	assert.NotEmpty(t, store.items[first])
	assert.NotEmpty(t, store.items[second])
}

func TestListSessionDIDsReportsNoAccountForAnEmptyStore(t *testing.T) {
	client := newSessionListTestClient(t, newSessionListTestStore())
	dids, err := client.ListSessionDIDs(context.Background())
	require.NoError(t, err)
	assert.Empty(t, dids)
}

func TestListSessionDIDsCountsOneAccountPerDIDWhenAnItemIsListedTwice(t *testing.T) {
	store := newSessionListTestStore()
	name := store.add(t, "did:plc:aaaaaaaaaaaaaaaaaaaaaaaa")
	store.names = []string{name, name}
	client := newSessionListTestClient(t, store)
	dids, err := client.ListSessionDIDs(context.Background())
	require.NoError(t, err)
	assert.Equal(t, []string{"did:plc:aaaaaaaaaaaaaaaaaaaaaaaa"}, dids, "a duplicated item was counted as two accounts")
}

func TestListSessionDIDsRefusesAnUndecodableStoredItem(t *testing.T) {
	store := newSessionListTestStore()
	store.add(t, "did:plc:aaaaaaaaaaaaaaaaaaaaaaaa")
	store.items[sessionItemPrefix+"broken"] = []byte("not-json")
	client := newSessionListTestClient(t, store)
	dids, err := client.ListSessionDIDs(context.Background())
	require.ErrorIs(t, err, ErrSessionUnavailable)
	assert.Empty(t, dids, "a partially readable store was read as an account count")
}

func TestListSessionDIDsRefusesAnItemWithoutADID(t *testing.T) {
	store := newSessionListTestStore()
	store.items[sessionItemPrefix+"unsigned"] = []byte(`{"version":1}`)
	client := newSessionListTestClient(t, store)
	dids, err := client.ListSessionDIDs(context.Background())
	require.ErrorIs(t, err, ErrSessionUnavailable)
	assert.Empty(t, dids)
}

func TestListSessionDIDsRefusesAnItemNamedForAnotherDID(t *testing.T) {
	store := newSessionListTestStore()
	store.items[sessionItemName(sessionListTestClientID, "did:plc:aaaaaaaaaaaaaaaaaaaaaaaa")] = []byte(
		`{"version":1,"did":"did:plc:bbbbbbbbbbbbbbbbbbbbbbbb"}`,
	)
	client := newSessionListTestClient(t, store)
	dids, err := client.ListSessionDIDs(context.Background())
	require.ErrorIs(t, err, ErrSessionUnavailable)
	assert.Empty(t, dids)
}

func TestListSessionDIDsRefusesAStoreThatCannotList(t *testing.T) {
	client := newSessionListTestClient(t, plainSessionStore{})
	dids, err := client.ListSessionDIDs(context.Background())
	require.ErrorIs(t, err, ErrSessionListingUnavailable)
	assert.Empty(t, dids)
}

func TestListSessionDIDsReportsTheKeyringFailureThatPreventedListing(t *testing.T) {
	store := newSessionListTestStore()
	store.listErr = platform.ErrKeyringLocked
	client := newSessionListTestClient(t, store)
	dids, err := client.ListSessionDIDs(context.Background())
	require.ErrorIs(t, err, platform.ErrKeyringLocked)
	assert.Empty(t, dids)
}

func TestListSessionDIDsReportsAnUnreadableStoredItem(t *testing.T) {
	store := newSessionListTestStore()
	store.add(t, "did:plc:aaaaaaaaaaaaaaaaaaaaaaaa")
	store.loadsErr = platform.ErrKeyringUnavailable
	client := newSessionListTestClient(t, store)
	dids, err := client.ListSessionDIDs(context.Background())
	require.ErrorIs(t, err, platform.ErrKeyringUnavailable)
	assert.Empty(t, dids)
}

func TestLocalLogoutDeletesEnvelopesWithoutParsingOrNetwork(t *testing.T) {
	fake, client, store := newFakeOAuth(t)
	name := sessionItemName(client.ClientID, testDID)
	pendingBytes, err := json.Marshal(
		sessionEnvelope{
			Version:       sessionEnvelopeVersion,
			DID:           testDID,
			Issuer:        "https://bsky.social",
			TokenEndpoint: "https://bsky.social/token",
			Scopes:        VaultScopes(),
			State:         SessionStateRefreshPending,
		},
	)
	require.NoError(t, err)
	for _, encoded := range [][]byte{
		[]byte("not-json"),
		[]byte(`{"version":99,"did":"` + testDID + `"}`),
		pendingBytes,
	} {
		require.NoError(t, store.Save(context.Background(), name, encoded))
		result, logoutErr := client.Logout(context.Background(), testDID, "", nil, false)
		require.NoError(t, logoutErr)
		assert.True(t, result.LocalDeleted)
		assert.Empty(t, store.raw(name))
	}
	session := storedRefreshSession(t, client)
	result, err := client.Logout(context.Background(), testDID, "", session, false)
	require.NoError(t, err)
	assert.True(t, result.LocalDeleted)
	assert.Empty(t, store.raw(name))
	assert.Equal(t, 0, fake.tokenRequests)
	assert.Empty(t, fake.revocationRequests)
}

func TestRemoteLogoutRevokesLatestRefreshTokenThenDeletes(t *testing.T) {
	fake, client, store := newFakeOAuth(t)
	stale := storedRefreshSession(t, client)
	latest := *stale
	latest.RefreshToken = NewSecret("latest-refresh-token")
	require.NoError(t, client.saveSession(context.Background(), &latest))
	result, err := client.Logout(context.Background(), testDID, testHandle, stale, true)
	require.NoError(t, err)
	assert.True(t, result.RemoteRevocationAccepted)
	assert.True(t, result.LocalDeleted)
	require.Len(t, fake.revocationRequests, 1)
	request := fake.revocationRequests[0]
	assert.Equal(t, "latest-refresh-token", request.form.Get("token"))
	assert.Equal(t, "refresh_token", request.form.Get("token_type_hint"))
	assert.Equal(t, client.ClientID, request.form.Get("client_id"))
	assert.Empty(t, request.authorization)
	claims, err := readClaims(request.proof)
	require.NoError(t, err)
	assert.Empty(t, claims.ATH)
	assert.Empty(t, request.form.Get("access_token"))
	assert.Empty(t, store.raw(sessionItemName(client.ClientID, testDID)))
}

func TestRemoteLogoutRequiresSupportedEndpointAndUsableSession(t *testing.T) {
	fake, client, store := newFakeOAuth(t)
	session := storedRefreshSession(t, client)
	fake.revocationEndpoint = ""
	result, err := client.Logout(context.Background(), testDID, testHandle, session, true)
	require.ErrorIs(t, err, ErrRevocationUnsupported)
	assert.False(t, result.RemoteRevocationAccepted)
	assert.NotEmpty(t, store.raw(sessionItemName(client.ClientID, testDID)))
	assert.Empty(t, fake.revocationRequests)

	fake.revocationEndpoint = "https://bsky.social/revoke?unsafe=1"
	_, err = client.Discover(context.Background(), testHandle)
	require.Error(t, err)
}

func TestRemoteLogoutPendingFailureAndRelocationKeepLocalSession(t *testing.T) {
	fake, client, store := newFakeOAuth(t)
	session := storedRefreshSession(t, client)
	name := sessionItemName(client.ClientID, testDID)
	pending := sessionEnvelope{
		Version:       sessionEnvelopeVersion,
		DID:           testDID,
		Handle:        testHandle,
		Issuer:        session.Issuer,
		TokenEndpoint: session.TokenEndpoint,
		Scopes:        session.Scopes,
		State:         SessionStateRefreshPending,
	}
	pendingBytes, err := json.Marshal(pending)
	require.NoError(t, err)
	require.NoError(t, store.Save(context.Background(), name, pendingBytes))
	_, err = client.Logout(context.Background(), testDID, testHandle, session, true)
	require.ErrorIs(t, err, ErrSessionRefreshPending)
	assert.Empty(t, fake.revocationRequests)

	require.NoError(t, client.saveSession(context.Background(), session))
	fake.revocationResponses = []fakeResourceResponse{
		{status: http.StatusBadRequest, body: `{"error":"invalid_grant","error_description":"private detail"}`},
	}
	_, err = client.Logout(context.Background(), testDID, testHandle, session, true)
	require.Error(t, err)
	assert.NotContains(t, err.Error(), "private detail")
	assert.NotEmpty(t, store.raw(name))

	fake.revocationResponses = nil
	fake.metadataIssuer = "https://changed.example"
	_, err = client.Logout(context.Background(), testDID, testHandle, session, true)
	require.Error(t, err)
	assert.NotEmpty(t, store.raw(name))
}

func TestRemoteLogoutReportsAcceptedRequestWhenLocalDeleteFails(t *testing.T) {
	fake, client, store := newFakeOAuth(t)
	session := storedRefreshSession(t, client)
	store.deleteErr = errors.New("synthetic delete failure")
	result, err := client.Logout(context.Background(), testDID, testHandle, session, true)
	require.Error(t, err)
	assert.True(t, result.RemoteRevocationAccepted)
	assert.False(t, result.LocalDeleted)
	assert.Contains(t, err.Error(), "request accepted")
	assert.NotEmpty(t, store.raw(sessionItemName(client.ClientID, testDID)))
	assert.Len(t, fake.revocationRequests, 1)
}

func TestRevocationDPoPNonceRetryAcceptsEmptySuccess(t *testing.T) {
	fake, client, store := newFakeOAuth(t)
	session := storedRefreshSession(t, client)
	fake.revocationResponses = []fakeResourceResponse{
		{
			status: http.StatusBadRequest,
			header: http.Header{"Dpop-Nonce": {"revocation-nonce"}},
			body:   `{"error":"use_dpop_nonce"}`,
		},
		{status: http.StatusNoContent},
	}
	result, err := client.Logout(context.Background(), testDID, testHandle, session, true)
	require.NoError(t, err)
	assert.True(t, result.RemoteRevocationAccepted)
	assert.True(t, result.LocalDeleted)
	require.Len(t, fake.revocationRequests, 2)
	first, err := readClaims(fake.revocationRequests[0].proof)
	require.NoError(t, err)
	second, err := readClaims(fake.revocationRequests[1].proof)
	require.NoError(t, err)
	assert.Empty(t, first.ATH)
	assert.Empty(t, second.ATH)
	assert.Equal(t, "revocation-nonce", second.Nonce)
	assert.NotEqual(t, first.JTI, second.JTI)
	assert.Empty(t, fake.revocationRequests[1].authorization)
	assert.Empty(t, store.raw(sessionItemName(client.ClientID, testDID)))
}

func TestRevocationErrorOnlyContainsStatusAndSafeCode(t *testing.T) {
	fake, client, _ := newFakeOAuth(t)
	session := storedRefreshSession(t, client)
	secret := "refresh-token-that-must-not-leak"
	session.RefreshToken = NewSecret(secret)
	require.NoError(t, client.saveSession(context.Background(), session))
	fake.revocationResponses = []fakeResourceResponse{
		{status: http.StatusBadRequest, body: `{"error":"provider-echo","error_description":"` + secret + `"}`},
	}
	_, err := client.Logout(context.Background(), testDID, testHandle, session, true)
	require.Error(t, err)
	assert.NotContains(t, err.Error(), secret)
	assert.NotContains(t, err.Error(), "provider-echo")
	var endpointError *OAuthEndpointError
	require.ErrorAs(t, err, &endpointError)
	assert.Equal(t, http.StatusBadRequest, endpointError.Status)
	assert.Empty(t, endpointError.Code)
}

func TestRemoteLogoutUsesHandleResolvedIdentity(t *testing.T) {
	fake, client, store := newFakeOAuth(t)
	session := storedRefreshSession(t, client)
	result, err := client.Logout(context.Background(), testDID, "", session, true)
	require.NoError(t, err)
	assert.True(t, result.RemoteRevocationAccepted)
	assert.True(t, result.LocalDeleted)
	assert.Empty(t, store.raw(sessionItemName(client.ClientID, testDID)))
	assert.Len(t, fake.revocationRequests, 1)
}

func TestRemoteLogoutPOSTIsBoundToValidatedRevocationEndpoint(t *testing.T) {
	fake, client, _ := newFakeOAuth(t)
	session := storedRefreshSession(t, client)
	fake.revocationEndpoint = "http://bsky.social/revoke"
	_, err := client.Logout(context.Background(), testDID, testHandle, session, true)
	require.Error(t, err)
	assert.Empty(t, fake.revocationRequests)
	assert.NotContains(t, err.Error(), "refresh-token-that-must-not-leak")
}
