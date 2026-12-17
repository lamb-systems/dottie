package atproto

import (
	"context"
	"crypto/sha256"
	"encoding/base64"
	"errors"
	"io"
	"net/http"
	"net/url"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/bluesky-social/indigo/atproto/atclient"
	"github.com/bluesky-social/indigo/atproto/syntax"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestNewAuthMethodRejectsSessionBindingMismatch(t *testing.T) {
	_, client, _ := newFakeOAuth(t)
	identity, err := client.Discover(context.Background(), testHandle)
	require.NoError(t, err)
	for _, mutate := range []func(*Session){
		func(session *Session) { session.Issuer = "https://other.example" },
		func(session *Session) { session.TokenEndpoint = "https://other.example/token" },
		func(session *Session) { session.DID = "did:plc:zyxwvutsrqponmlkjihgfedc" },
	} {
		session := testAuthSession(t, identity, "access-token-shape")
		mutate(session)
		_, err := NewAuthMethod(client, identity, testHandle, session)
		require.ErrorIs(t, err, ErrAuthMethodConfiguration)
	}
	_, err = NewAuthMethod(client, identity, "bob.example", testAuthSession(t, identity, "access-token-shape"))
	assert.ErrorIs(t, err, ErrAuthMethodConfiguration)
}

func TestAuthMethodRejectsSessionBindingChangeAfterConstruction(t *testing.T) {
	fake, client, _ := newFakeOAuth(t)
	identity, err := client.Discover(context.Background(), testHandle)
	require.NoError(t, err)
	session := testAuthSession(t, identity, "access-token-shape")
	auth, err := NewAuthMethod(client, identity, testHandle, session)
	require.NoError(t, err)
	session.Issuer = "https://other.example"
	_, err = auth.DoWithAuth(
		client.http,
		mustAuthRequest(t, "https://shard.example/resource"),
		syntax.NSID("com.atproto.sync.getBlob"),
	)
	require.ErrorIs(t, err, ErrAuthMethodSession)
	require.Empty(t, fake.resourceRequests)
}

func TestAuthMethodRejectsHostBeforeRefreshingOrSending(t *testing.T) {
	fake, client, _ := newFakeOAuth(t)
	identity, err := client.Discover(context.Background(), testHandle)
	require.NoError(t, err)
	session := testAuthSession(t, identity, "access-token-shape")
	auth, err := NewAuthMethod(client, identity, testHandle, session)
	require.NoError(t, err)
	for _, endpoint := range []string{"https://other.example/resource", "http://shard.example/resource"} {
		request, err := http.NewRequest(http.MethodGet, endpoint, nil)
		require.NoError(t, err)
		_, err = auth.DoWithAuth(client.http, request, syntax.NSID("com.atproto.sync.getBlob"))
		require.ErrorIs(t, err, ErrAuthMethodHost)
	}
	assert.Empty(t, fake.resourceRequests)
	assert.Equal(t, 0, fake.tokenRequests)
}

func TestAuthMethodNonceChallengeRetriesWithoutRefresh(t *testing.T) {
	fake, client, _ := newFakeOAuth(t)
	fake.resourceResponses = []fakeResourceResponse{
		{
			status: http.StatusUnauthorized,
			header: http.Header{"Www-Authenticate": {`DPoP error="use_dpop_nonce"`}, "Dpop-Nonce": {"fresh-nonce"}},
		},
		{status: http.StatusNoContent},
	}
	identity, err := client.Discover(context.Background(), testHandle)
	require.NoError(t, err)
	session := testAuthSession(t, identity, "access-token-shape")
	auth, err := NewAuthMethod(client, identity, testHandle, session)
	require.NoError(t, err)
	response := doAuthMethodRequest(t, auth, client.http, "https://shard.example/resource?cid=abc")
	_ = response.Body.Close()
	assert.Equal(t, 0, fake.tokenRequests)
	require.Len(t, fake.resourceRequests, 2)
	first, err := readClaims(fake.resourceRequests[0].proof)
	require.NoError(t, err)
	second, err := readClaims(fake.resourceRequests[1].proof)
	require.NoError(t, err)
	assert.Equal(t, "fresh-nonce", second.Nonce)
	assert.NotEqual(t, first.JTI, second.JTI)
	assert.Equal(t, tokenHash("access-token-shape"), first.ATH)
	assert.Equal(t, tokenHash("access-token-shape"), second.ATH)
	assert.Equal(t, "DPoP access-token-shape", fake.resourceRequests[1].authorization)
}

func TestAuthMethodInvalidTokenRefreshesOnceAndRetries(t *testing.T) {
	fake, client, _ := newFakeOAuth(t)
	fake.tokenAccess = "rotated-access-token-shape"
	fake.tokenRefresh = "rotated-refresh-token-shape"
	fake.resourceResponses = []fakeResourceResponse{
		{status: http.StatusUnauthorized, header: http.Header{"Www-Authenticate": {`DPoP error="invalid_token"`}}},
		{status: http.StatusNoContent},
	}
	identity, err := client.Discover(context.Background(), testHandle)
	require.NoError(t, err)
	session := testAuthSession(t, identity, "expired-access-token-shape")
	require.NoError(t, client.saveSession(context.Background(), session))
	auth, err := NewAuthMethod(client, identity, testHandle, session)
	require.NoError(t, err)
	response := doAuthMethodRequest(t, auth, client.http, "https://shard.example/resource")
	_ = response.Body.Close()
	assert.Equal(t, 1, fake.tokenRequests)
	require.Len(t, fake.resourceRequests, 2)
	assert.Equal(t, "DPoP expired-access-token-shape", fake.resourceRequests[0].authorization)
	assert.Equal(t, "DPoP rotated-access-token-shape", fake.resourceRequests[1].authorization)
	assert.Equal(t, "rotated-access-token-shape", session.AccessToken.Reveal())
	claims, err := readClaims(fake.resourceRequests[1].proof)
	require.NoError(t, err)
	assert.Equal(t, tokenHash("rotated-access-token-shape"), claims.ATH)
}

func TestAuthMethodRefreshesBeforeRequestWhenAccessTokenIsAbsent(t *testing.T) {
	fake, client, _ := newFakeOAuth(t)
	fake.tokenAccess = "loaded-access-token-shape"
	identity, err := client.Discover(context.Background(), testHandle)
	require.NoError(t, err)
	session := testAuthSession(t, identity, "")
	require.NoError(t, client.saveSession(context.Background(), session))
	auth, err := NewAuthMethod(client, identity, testHandle, session)
	require.NoError(t, err)
	response := doAuthMethodRequest(t, auth, client.http, "https://shard.example/resource")
	_ = response.Body.Close()
	assert.Equal(t, 1, fake.tokenRequests)
	require.Len(t, fake.resourceRequests, 1)
	assert.Equal(t, "DPoP loaded-access-token-shape", fake.resourceRequests[0].authorization)
}

func TestAuthMethodDoesNotRetryNonReplayableBody(t *testing.T) {
	fake, client, _ := newFakeOAuth(t)
	fake.resourceResponses = []fakeResourceResponse{
		{
			status: http.StatusBadRequest,
			header: http.Header{"Dpop-Nonce": {"body-nonce"}},
			body:   `{"error":"use_dpop_nonce"}`,
		},
	}
	identity, err := client.Discover(context.Background(), testHandle)
	require.NoError(t, err)
	session := testAuthSession(t, identity, "access-token-shape")
	auth, err := NewAuthMethod(client, identity, testHandle, session)
	require.NoError(t, err)
	request, err := http.NewRequest(
		http.MethodPost,
		"https://shard.example/resource",
		io.NopCloser(strings.NewReader("payload")),
	)
	require.NoError(t, err)
	request.GetBody = nil
	_, err = auth.DoWithAuth(client.http, request, syntax.NSID("com.atproto.repo.createRecord"))
	require.ErrorIs(t, err, ErrAuthMethodNonReplayable)
	assert.Len(t, fake.resourceRequests, 1)
	assert.Equal(t, 0, fake.tokenRequests)
}

func TestAuthMethodNeverExceedsTwoAttempts(t *testing.T) {
	challenge := fakeResourceResponse{
		status: http.StatusBadRequest,
		header: http.Header{"Www-Authenticate": {`DPoP error="use_dpop_nonce"`}, "Dpop-Nonce": {"challenge-nonce"}},
	}
	fake, client, _ := newFakeOAuth(t)
	fake.resourceResponses = []fakeResourceResponse{challenge, challenge, {status: http.StatusNoContent}}
	identity, err := client.Discover(context.Background(), testHandle)
	require.NoError(t, err)
	auth, err := NewAuthMethod(client, identity, testHandle, testAuthSession(t, identity, "access-token-shape"))
	require.NoError(t, err)
	_, err = auth.DoWithAuth(
		client.http,
		mustAuthRequest(t, "https://shard.example/resource"),
		syntax.NSID("com.atproto.sync.getBlob"),
	)
	require.ErrorIs(t, err, ErrAuthMethodNonce)
	require.Len(t, fake.resourceRequests, 2)
	var typed *AuthMethodError
	require.ErrorAs(t, err, &typed)
}

func TestAuthMethodRefusesPDSRelocationBeforeRefreshRequest(t *testing.T) {
	fake, client, store := newFakeOAuth(t)
	identity, err := client.Discover(context.Background(), testHandle)
	require.NoError(t, err)
	session := testAuthSession(t, identity, "")
	require.NoError(t, client.saveSession(context.Background(), session))
	auth, err := NewAuthMethod(client, identity, testHandle, session)
	require.NoError(t, err)
	fake.pds = "https://new-shard.example"
	fake.resource = fake.pds
	fake.tokenAccess = "relocated-access-token"
	_, err = auth.DoWithAuth(
		client.http,
		mustAuthRequest(t, "https://shard.example/resource"),
		syntax.NSID("com.atproto.sync.getBlob"),
	)
	require.ErrorIs(t, err, ErrAuthMethodRelocated)
	assert.Empty(t, fake.resourceRequests)
	assert.Equal(t, 1, fake.tokenRequests)
	stored, err := client.LoadSession(context.Background(), testDID)
	require.NoError(t, err)
	assert.Equal(t, "refresh-secret-value", stored.RefreshToken.Reveal())
	assert.NotEmpty(t, store.raw(sessionItemName(client.ClientID, testDID)))
}

func TestAuthMethodRefusesPDSRelocationAfterInvalidTokenBeforeRetry(t *testing.T) {
	fake, client, _ := newFakeOAuth(t)
	fake.resourceResponses = []fakeResourceResponse{
		{status: http.StatusUnauthorized, header: http.Header{"Www-Authenticate": {`DPoP error="invalid_token"`}}},
	}
	identity, err := client.Discover(context.Background(), testHandle)
	require.NoError(t, err)
	session := testAuthSession(t, identity, "stale-access-token")
	require.NoError(t, client.saveSession(context.Background(), session))
	auth, err := NewAuthMethod(client, identity, testHandle, session)
	require.NoError(t, err)
	fake.afterResourceRequest = func(index int) {
		if index == 0 {
			fake.pds = "https://new-shard.example"
			fake.resource = fake.pds
		}
	}
	_, err = auth.DoWithAuth(
		client.http,
		mustAuthRequest(t, "https://shard.example/resource"),
		syntax.NSID("com.atproto.sync.getBlob"),
	)
	require.ErrorIs(t, err, ErrAuthMethodRelocated)
	require.Len(t, fake.resourceRequests, 1)
	assert.Equal(t, "shard.example", fake.resourceRequests[0].host)
	assert.Equal(t, 1, fake.tokenRequests)
}

func testAuthSession(t *testing.T, identity Identity, accessToken string) *Session {
	t.Helper()
	key, err := marshalPrivateKey(generateTestKey(t))
	require.NoError(t, err)
	return &Session{
		DID:            identity.DID,
		Handle:         identity.Handle,
		Issuer:         identity.Issuer,
		TokenEndpoint:  identity.TokenEndpoint,
		Scopes:         []string{"atproto"},
		AccessToken:    NewSecret(accessToken),
		RefreshToken:   NewSecret("refresh-token-shape"),
		DPoPPrivateKey: key,
	}
}

func doAuthMethodRequest(t *testing.T, auth interface {
	DoWithAuth(*http.Client, *http.Request, syntax.NSID) (*http.Response, error)
}, client *http.Client, endpoint string) *http.Response {
	t.Helper()
	response, err := auth.DoWithAuth(client, mustAuthRequest(t, endpoint), syntax.NSID("com.atproto.sync.getBlob"))
	require.NoError(t, err)
	return response
}

func mustAuthRequest(t *testing.T, endpoint string) *http.Request {
	t.Helper()
	request, err := http.NewRequest(http.MethodGet, endpoint, nil)
	require.NoError(t, err)
	return request
}

func tokenHash(token string) string {
	digest := sha256.Sum256([]byte(token))
	return base64.RawURLEncoding.EncodeToString(digest[:])
}

type blockingAuthTransport struct {
	entered chan struct{}
	release chan struct{}
	once    sync.Once
	calls   atomic.Int32
}

func (t *blockingAuthTransport) RoundTrip(request *http.Request) (*http.Response, error) {
	t.calls.Add(1)
	t.once.Do(func() {
		close(t.entered)
		<-t.release
	})
	return &http.Response{
		StatusCode: http.StatusNoContent,
		Header:     make(http.Header),
		Body:       http.NoBody,
		Request:    request,
	}, nil
}

func TestAuthMethodLockHonorsContextCancellation(t *testing.T) {
	_, client, _ := newFakeOAuth(t)
	identity, err := client.Discover(context.Background(), testHandle)
	require.NoError(t, err)
	auth, err := NewAuthMethod(client, identity, testHandle, testAuthSession(t, identity, "access-token-shape"))
	require.NoError(t, err)
	transport := &blockingAuthTransport{entered: make(chan struct{}), release: make(chan struct{})}
	httpClient := &http.Client{Transport: transport}
	shardRequest := mustAuthRequest(t, "https://shard.example/resource")
	done := make(chan error, 1)
	go func() {
		_, authErr := auth.DoWithAuth(
			httpClient,
			shardRequest,
			syntax.NSID("com.atproto.sync.getBlob"),
		)
		done <- authErr
	}()
	<-transport.entered
	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Millisecond)
	defer cancel()
	request, err := http.NewRequestWithContext(ctx, http.MethodGet, "https://shard.example/resource", nil)
	require.NoError(t, err)
	_, err = auth.DoWithAuth(httpClient, request, syntax.NSID("com.atproto.sync.getBlob"))
	require.ErrorIs(t, err, ErrAuthMethodTransport)
	require.ErrorIs(t, err, context.DeadlineExceeded)
	assert.Equal(t, int32(1), transport.calls.Load())
	close(transport.release)
	assert.NoError(t, <-done)
}

type failingAuthBody struct{}

func (failingAuthBody) Read([]byte) (int, error) {
	return 0, errors.New("provider leaked super-secret-token")
}

func (failingAuthBody) Close() error { return nil }

type statusBodyTransport struct {
	status int
}

func (t statusBodyTransport) RoundTrip(request *http.Request) (*http.Response, error) {
	return &http.Response{
		StatusCode: t.status,
		Header:     make(http.Header),
		Body:       failingAuthBody{},
		Request:    request,
	}, nil
}

func TestAuthMethodPreservesStatusOnChallengeBodyReadError(t *testing.T) {
	_, client, _ := newFakeOAuth(t)
	identity, err := client.Discover(context.Background(), testHandle)
	require.NoError(t, err)
	auth, err := NewAuthMethod(client, identity, testHandle, testAuthSession(t, identity, "access-token-shape"))
	require.NoError(t, err)
	httpClient := &http.Client{Transport: statusBodyTransport{status: http.StatusBadRequest}}
	_, err = auth.DoWithAuth(
		httpClient,
		mustAuthRequest(t, "https://shard.example/resource"),
		syntax.NSID("com.atproto.sync.getBlob"),
	)
	require.ErrorIs(t, err, ErrAuthMethodTransport)
	assert.Equal(t, http.StatusBadRequest, authStatusFromError(err))
	assert.NotContains(t, err.Error(), "super-secret-token")
}

func TestAuthMethodRequiresTheRegistryGrantBeforeDispatch(t *testing.T) {
	fake, client, _ := newFakeOAuth(t)
	identity, err := client.Discover(context.Background(), testHandle)
	require.NoError(t, err)
	session := testAuthSession(t, identity, "access-token-shape")
	fake.resourceResponses = []fakeResourceResponse{{status: http.StatusNoContent}}
	auth, err := NewAuthMethod(client, identity, testHandle, session)
	require.NoError(t, err)
	request, err := http.NewRequestWithContext(
		RequireRegistryGrant(context.Background()),
		http.MethodGet,
		"https://shard.example/resource",
		nil,
	)
	require.NoError(t, err)
	_, err = auth.DoWithAuth(client.http, request, syntax.NSID("com.atproto.repo.createRecord"))
	require.ErrorIs(t, err, ErrAuthMethodSession)
	require.ErrorIs(t, err, ErrDottieRegistryGrantRequired)
	assert.Empty(t, fake.resourceRequests)
}

func TestATClientTransportPropagatesTheRegistryGrantRequirement(t *testing.T) {
	fake, client, _ := newFakeOAuth(t)
	identity, err := client.Discover(context.Background(), testHandle)
	require.NoError(t, err)
	session := testAuthSession(t, identity, "access-token-shape")
	api, err := NewSessionAPIClient(client, identity, testHandle, session)
	require.NoError(t, err)
	transport := NewATClientTransport(api)
	_, _, err = transport.Do(
		RequireRegistryGrant(context.Background()),
		http.MethodPost,
		"com.atproto.repo.applyWrites",
		nil,
		[]byte(`{}`),
		"application/json",
	)
	require.ErrorIs(t, err, ErrDottieRegistryGrantRequired)
	assert.Empty(t, fake.resourceRequests)
}

func TestNewSessionAPIClientPinsOriginAndUsesSessionAuth(t *testing.T) {
	fake, client, identity, session, roundTripper := sessionClientFixture(t, "access-token-shape")
	api, err := newSessionAPIClient(client, identity, testHandle, session, roundTripper)
	require.NoError(t, err)
	assert.Equal(t, "https://shard.example", api.Host)
	assert.NotNil(t, api.Auth)

	request, err := http.NewRequest(http.MethodGet, "https://other.example/resource", nil)
	require.NoError(t, err)
	_, err = api.Client.Do(request)
	require.ErrorIs(t, err, ErrAuthMethodHost)
	assert.Empty(t, fake.resourceRequests)

	request, err = http.NewRequest(http.MethodGet, "https://shard.example/resource", nil)
	require.NoError(t, err)
	_, err = api.Auth.DoWithAuth(api.Client, request, syntax.NSID("com.atproto.sync.getBlob"))
	require.NoError(t, err)
	assert.Len(t, fake.resourceRequests, 1)
}

func TestNewSessionAPIClientRefreshesStoredSessionBeforeRequest(t *testing.T) {
	fake, client, identity, session, roundTripper := sessionClientFixture(t, "")
	require.NoError(t, client.saveSession(context.Background(), session))
	stored, err := client.LoadSession(context.Background(), identity.DID)
	require.NoError(t, err)
	assert.Empty(t, stored.AccessToken.Reveal())

	api, err := newSessionAPIClient(client, identity, testHandle, stored, roundTripper)
	require.NoError(t, err)
	response := doSessionAPIRequest(t, api, "https://shard.example/resource")
	require.NoError(t, response.Body.Close())
	assert.Equal(t, 1, fake.tokenRequests)
	require.Len(t, fake.resourceRequests, 1)
	assert.Equal(t, "DPoP access-secret-value", fake.resourceRequests[0].authorization)
}

func TestNewSessionAPIClientUsesOneBoundedInvalidTokenRetry(t *testing.T) {
	fake, client, identity, session, roundTripper := sessionClientFixture(t, "expired-access-token-shape")
	fake.tokenAccess = "rotated-access-token-shape"
	fake.resourceResponses = []fakeResourceResponse{
		{status: http.StatusUnauthorized, header: http.Header{"Www-Authenticate": {`DPoP error="invalid_token"`}}},
		{status: http.StatusNoContent},
		{status: http.StatusNoContent},
	}
	require.NoError(t, client.saveSession(context.Background(), session))
	api, err := newSessionAPIClient(client, identity, testHandle, session, roundTripper)
	require.NoError(t, err)
	response := doSessionAPIRequest(t, api, "https://shard.example/resource")
	require.NoError(t, response.Body.Close())
	assert.Equal(t, 1, fake.tokenRequests)
	require.Len(t, fake.resourceRequests, 2)
	assert.Equal(t, "DPoP expired-access-token-shape", fake.resourceRequests[0].authorization)
	assert.Equal(t, "DPoP rotated-access-token-shape", fake.resourceRequests[1].authorization)
}

func TestNewSessionAPIClientRefusesNonReplayableChallengeBody(t *testing.T) {
	fake, client, identity, session, roundTripper := sessionClientFixture(t, "access-token-shape")
	fake.resourceResponses = []fakeResourceResponse{
		{
			status: http.StatusBadRequest,
			header: http.Header{"Dpop-Nonce": {"fresh-nonce"}},
			body:   `{"error":"use_dpop_nonce"}`,
		},
	}
	api, err := newSessionAPIClient(client, identity, testHandle, session, roundTripper)
	require.NoError(t, err)
	request, err := http.NewRequest(
		http.MethodPost,
		"https://shard.example/resource",
		io.NopCloser(strings.NewReader("synthetic body")),
	)
	require.NoError(t, err)
	request.GetBody = nil
	_, err = api.Auth.DoWithAuth(api.Client, request, syntax.NSID("com.atproto.repo.applyWrites"))
	require.ErrorIs(t, err, ErrAuthMethodNonReplayable)
	assert.Len(t, fake.resourceRequests, 1)
	assert.Equal(t, 0, fake.tokenRequests)
}

func TestNewSessionAPIClientRedactsTransportErrors(t *testing.T) {
	_, client, identity, session, _ := sessionClientFixture(t, "access-secret-never-returned")
	api, err := newSessionAPIClient(client, identity, testHandle, session, errorSessionRoundTripper{})
	require.NoError(t, err)
	request, err := http.NewRequest(http.MethodGet, "https://shard.example/resource", nil)
	require.NoError(t, err)
	_, err = api.Auth.DoWithAuth(api.Client, request, syntax.NSID("com.atproto.sync.getBlob"))
	require.Error(t, err)
	assert.NotContains(t, err.Error(), "access-secret-never-returned")
	assert.NotContains(t, err.Error(), "refresh-secret-value")
	assert.NotContains(t, err.Error(), "dpop-private")
}

func sessionClientFixture(
	t *testing.T,
	accessToken string,
) (*fakeOAuth, *Client, Identity, *Session, http.RoundTripper) {
	t.Helper()
	fake, client, _ := newFakeOAuth(t)
	identity, err := client.Discover(context.Background(), testHandle)
	require.NoError(t, err)
	session := testAuthSession(t, identity, accessToken)
	serverURL, err := url.Parse(fake.server.URL)
	require.NoError(t, err)
	roundTripper := &rewriteTransport{server: serverURL, transport: fake.server.Client().Transport.(*http.Transport)}
	return fake, client, identity, session, roundTripper
}

func doSessionAPIRequest(t *testing.T, api *atclient.APIClient, endpoint string) *http.Response {
	t.Helper()
	request, err := http.NewRequest(http.MethodGet, endpoint, nil)
	require.NoError(t, err)
	response, err := api.Auth.DoWithAuth(api.Client, request, syntax.NSID("com.atproto.sync.getBlob"))
	require.NoError(t, err)
	return response
}

type errorSessionRoundTripper struct{}

func (errorSessionRoundTripper) RoundTrip(*http.Request) (*http.Response, error) {
	return nil, errors.New("transport failed with access-secret-never-returned refresh-secret-value dpop-private")
}
