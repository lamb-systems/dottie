package atproto

import (
	"context"
	"crypto/sha256"
	"encoding/base64"
	"errors"
	"net/http"
	"net/http/httptest"
	"net/url"
	"sort"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/lamb-systems/dottie/internal/publication"
)

func TestBeginDerivesPKCEAndPinsActualLoopbackRedirect(t *testing.T) {
	fake, client, _ := newFakeOAuth(t)
	fake.checkVerifier = true
	flow, err := client.Begin(
		context.Background(),
		testHandle,
		[]string{"atproto", "repo:com.example.settings"},
		[]string{"atproto"},
	)
	if err != nil {
		require.NoError(t, err)
	}
	defer flow.Close()
	verifier := flow.CodeVerifier().Reveal()
	digest := sha256.Sum256([]byte(verifier))
	wantChallenge := base64.RawURLEncoding.EncodeToString(digest[:])
	if fake.parValues.Get("code_challenge") != wantChallenge || fake.parValues.Get("code_challenge_method") != "S256" {
		require.False(
			t,
			fake.parValues.Get("code_challenge") != wantChallenge ||
				fake.parValues.Get("code_challenge_method") != "S256",
			"PAR challenge does not derive from the retained verifier: %#v",
			fake.parValues,
		)
	}
	if fake.parValues.Get("redirect_uri") != flow.RedirectURI() {
		require.Equal(
			t,
			flow.RedirectURI(),
			fake.parValues.Get("redirect_uri"),
			"PAR redirect URI %q differs from bound URI %q",
			fake.parValues.Get("redirect_uri"),
			flow.RedirectURI(),
		)
	}
	parsed, err := url.Parse(flow.RedirectURI())
	if err != nil || parsed.Scheme != "http" || parsed.Hostname() != "127.0.0.1" || parsed.Port() == "" ||
		parsed.Path != "/callback" {
		require.False(
			t,
			err != nil || parsed.Scheme != "http" || parsed.Hostname() != "127.0.0.1" || parsed.Port() == "" ||
				parsed.Path != "/callback",
			"redirect URI is not the concrete loopback listener: %q, %v",
			flow.RedirectURI(),
			err,
		)
	}
	authorization, err := url.Parse(flow.AuthorizationURL())
	if err != nil || authorization.Query().Get("request_uri") != "urn:example:request:123" {
		require.False(
			t,
			err != nil || authorization.Query().Get("request_uri") != "urn:example:request:123",
			"invalid PAR authorization URL: %q",
			flow.AuthorizationURL(),
		)
	}
	callbackFlow(
		t,
		flow,
		url.Values{"state": {flow.state}, "iss": {flow.identity.Issuer}, "code": {"authorization-code-secret"}},
	)
	session, err := flow.Wait(context.Background())
	if err != nil {
		require.NoError(t, err)
	}
	if session.DID != testDID || fake.tokenValues.Get("redirect_uri") != flow.RedirectURI() {
		require.False(
			t,
			session.DID != testDID || fake.tokenValues.Get("redirect_uri") != flow.RedirectURI(),
			"token exchange changed the redirect or identity: session=%+v token=%#v",
			session,
			fake.tokenValues,
		)
	}
	if fake.tokenValues.Get("code_verifier") != verifier {
		require.Equal(
			t,
			verifier,
			fake.tokenValues.Get("code_verifier"),
			"token exchange did not use the retained verifier",
		)
	}
}

func TestWrongPKCEVerifierFailsAtTokenExchange(t *testing.T) {
	fake, client, store := newFakeOAuth(t)
	fake.checkVerifier = true
	flow, err := client.Begin(context.Background(), testHandle, []string{"atproto"}, []string{"atproto"})
	if err != nil {
		require.NoError(t, err)
	}
	flow.verifier = NewSecret("deliberately-wrong-verifier")
	callbackFlow(
		t,
		flow,
		url.Values{"state": {flow.state}, "iss": {flow.identity.Issuer}, "code": {"authorization-code-secret"}},
	)
	if _, err := flow.Wait(context.Background()); err == nil {
		require.Error(t, err, "wrong verifier was accepted")
	}
	if len(store.items) != 0 {
		require.Empty(t, store.items, "wrong verifier created a stored session")
	}
	if fake.tokenRequests != 1 {
		require.Equal(t, 1, fake.tokenRequests, "token requests = %d, want one", fake.tokenRequests)
	}
}

func TestCallbackFailuresAreRejectedBeforeExchange(t *testing.T) {
	tests := []struct {
		name   string
		path   string
		query  func(*Flow) url.Values
		cancel bool
	}{
		{name: "wrong state", path: "/callback", query: func(flow *Flow) url.Values {
			return url.Values{"state": {"wrong"}, "iss": {flow.identity.Issuer}, "code": {"code"}}
		}, cancel: true},
		{
			name:  "missing code",
			path:  "/callback",
			query: func(flow *Flow) url.Values { return url.Values{"state": {flow.state}, "iss": {flow.identity.Issuer}} },
		},
		{name: "access denied", path: "/callback", query: func(flow *Flow) url.Values {
			return url.Values{"state": {flow.state}, "iss": {flow.identity.Issuer}, "error": {"access_denied"}}
		}},
		{name: "wrong callback issuer", path: "/callback", query: func(flow *Flow) url.Values {
			return url.Values{"state": {flow.state}, "iss": {"https://wrong.example"}, "code": {"code"}}
		}},
		{name: "wrong path", path: "/wrong", query: func(flow *Flow) url.Values {
			return url.Values{"state": {flow.state}, "iss": {flow.identity.Issuer}, "code": {"code"}}
		}, cancel: true},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			fake, client, _ := newFakeOAuth(t)
			flow, err := client.Begin(context.Background(), testHandle, []string{"atproto"}, []string{"atproto"})
			if err != nil {
				require.NoError(t, err)
			}
			defer flow.Close()
			callbackRequest(t, flow, test.path, test.query(flow))
			ctx := context.Background()
			cancel := func() {}
			if test.cancel {
				var cancelContext context.CancelFunc
				ctx, cancelContext = context.WithCancel(ctx)
				cancelContext()
				cancel = cancelContext
			}
			defer cancel()
			_, err = flow.Wait(ctx)
			if err == nil {
				require.Error(t, err, "invalid callback was accepted")
			}
			if fake.tokenRequests != 0 {
				require.Equal(
					t,
					0,
					fake.tokenRequests,
					"callback failure reached the token endpoint %d times",
					fake.tokenRequests,
				)
			}
		})
	}
}

func TestCallbackTimeoutDoesNotExchangeCode(t *testing.T) {
	fake, client, _ := newFakeOAuth(t)
	flow, err := client.Begin(context.Background(), testHandle, []string{"atproto"}, []string{"atproto"})
	if err != nil {
		require.NoError(t, err)
	}
	defer flow.Close()
	ctx, cancel := context.WithTimeout(context.Background(), time.Nanosecond)
	defer cancel()
	<-ctx.Done()
	_, err = flow.Wait(ctx)
	require.ErrorIs(t, err, context.DeadlineExceeded)
	require.ErrorContains(t, err, "timed out")
	if fake.tokenRequests != 0 {
		require.Equal(t, 0, fake.tokenRequests, "callback timeout exchanged a code %d times", fake.tokenRequests)
	}
}

func TestTokenSubjectMismatchRejectedBeforeStorage(t *testing.T) {
	fake, client, store := newFakeOAuth(t)
	fake.tokenSub = "did:plc:zyxwvutsrqponmlkjihgfe00"
	flow, err := client.Begin(context.Background(), testHandle, []string{"atproto"}, []string{"atproto"})
	if err != nil {
		require.NoError(t, err)
	}
	defer flow.Close()
	callbackFlow(
		t,
		flow,
		url.Values{"state": {flow.state}, "iss": {flow.identity.Issuer}, "code": {"authorization-code-secret"}},
	)
	if _, err := flow.Wait(context.Background()); err == nil || !strings.Contains(err.Error(), "subject") {
		require.ErrorContains(t, err, "subject", "subject mismatch error = %v", err)
	}
	if len(store.items) != 0 {
		require.Empty(t, store.items, "subject mismatch stored a session")
	}
}

func TestCallbackStateComparisonAndSingleUse(t *testing.T) {
	if constantStateEqual("a", "b") || !constantStateEqual("same-state", "same-state") {
		require.False(
			t,
			constantStateEqual("a", "b") || !constantStateEqual("same-state", "same-state"),
			"state comparison returned an incorrect result",
		)
	}
	_, client, _ := newFakeOAuth(t)
	flow, err := client.Begin(context.Background(), testHandle, []string{"atproto"}, []string{"atproto"})
	if err != nil {
		require.NoError(t, err)
	}
	callbackFlow(t, flow, url.Values{"state": {flow.state}, "iss": {flow.identity.Issuer}, "code": {"code"}})
	if _, err := flow.Wait(context.Background()); err != nil {
		require.NoError(t, err)
	}
	if _, err := flow.Wait(context.Background()); err == nil {
		require.Error(t, err, "OAuth flow was reusable")
	}
}

func callbackFlow(t *testing.T, flow *Flow, query url.Values) {
	t.Helper()
	callbackRequest(t, flow, "/callback", query)
}

func callbackRequest(t *testing.T, flow *Flow, path string, query url.Values) {
	t.Helper()
	target := strings.TrimSuffix(flow.RedirectURI(), "/callback") + path + "?" + query.Encode()
	response, err := http.Get(target)
	if err != nil {
		require.NoError(t, err, "callback request: %v", err)
	}
	_ = response.Body.Close()
}

func TestFlowWaitConsumesOnceEvenOnError(t *testing.T) {
	_, client, _ := newFakeOAuth(t)
	flow, err := client.Begin(context.Background(), testHandle, []string{"atproto"}, []string{"atproto"})
	if err != nil {
		require.NoError(t, err)
	}
	callbackFlow(t, flow, url.Values{"state": {flow.state}, "iss": {"bad-issuer"}, "code": {"code"}})
	if _, err := flow.Wait(context.Background()); err == nil {
		require.Error(t, err, "invalid issuer was accepted")
	}
	if _, err := flow.Wait(context.Background()); err == nil || errors.Is(err, context.Canceled) {
		require.False(t, err == nil || errors.Is(err, context.Canceled), "second Wait result = %v", err)
	}
}

func TestPARFailureStoresNothing(t *testing.T) {
	fake, client, store := newFakeOAuth(t)
	fake.parStatus = http.StatusBadRequest
	_, err := client.Begin(context.Background(), testHandle, VaultScopes(), VaultScopes())
	require.Error(t, err)
	var endpointError *OAuthEndpointError
	require.ErrorAs(t, err, &endpointError)
	assert.Equal(t, http.StatusBadRequest, endpointError.Status)
	assert.Equal(t, "invalid_request", endpointError.Code)
	assert.Empty(t, store.items)
	assert.Equal(t, 0, fake.tokenRequests)
}

func TestTokenInvalidGrantErrorIsSanitized(t *testing.T) {
	fake, client, store := newFakeOAuth(t)
	secret := "submitted-authorization-code-secret"
	fake.tokenStatus = http.StatusBadRequest
	fake.tokenErrorBody = `{"error":"invalid_grant","error_description":"` + secret + `"}`
	flow, err := client.Begin(context.Background(), testHandle, VaultScopes(), VaultScopes())
	require.NoError(t, err)
	defer flow.Close()
	callbackFlow(t, flow, url.Values{"state": {flow.state}, "iss": {flow.identity.Issuer}, "code": {secret}})
	_, err = flow.Wait(context.Background())
	require.Error(t, err)
	var endpointError *OAuthEndpointError
	require.ErrorAs(t, err, &endpointError)
	assert.Equal(t, http.StatusBadRequest, endpointError.Status)
	assert.Equal(t, "invalid_grant", endpointError.Code)
	assert.NotContains(t, err.Error(), secret)
	assert.NotContains(t, err.Error(), "error_description")
	assert.Empty(t, store.items)
	assert.Equal(t, 1, fake.tokenRequests)
}

func TestTokenInvalidJSONStoresNothing(t *testing.T) {
	fake, client, store := newFakeOAuth(t)
	fake.tokenStatus = http.StatusOK
	fake.tokenErrorBody = "not-json"
	flow, err := client.Begin(context.Background(), testHandle, VaultScopes(), VaultScopes())
	require.NoError(t, err)
	defer flow.Close()
	flow.callback <- callbackResult{code: NewSecret("code")}
	_, err = flow.Wait(context.Background())
	require.Error(t, err)
	assert.Contains(t, err.Error(), "invalid JSON")
	assert.Empty(t, store.items)
	assert.Equal(t, 1, fake.tokenRequests)
}

func TestCallbackAttemptLimitStoresNothing(t *testing.T) {
	fake, client, store := newFakeOAuth(t)
	client.callbackAttempts = 1
	flow, err := client.Begin(context.Background(), testHandle, VaultScopes(), VaultScopes())
	require.NoError(t, err)
	defer flow.Close()
	for range 2 {
		request := httptest.NewRequest(
			http.MethodGet,
			"/callback?state=wrong&iss=https%3A%2F%2Fbsky.social&code=code",
			nil,
		)
		flow.serveCallback(httptest.NewRecorder(), request)
	}
	_, err = flow.Wait(context.Background())
	require.Error(t, err)
	assert.Contains(t, err.Error(), "attempt limit")
	assert.Empty(t, store.items)
	assert.Equal(t, 0, fake.tokenRequests)
}

func TestOAuthEndpointErrorCodeAllowList(t *testing.T) {
	for _, test := range []struct {
		body string
		want string
	}{
		{body: `{"error":"invalid_grant","error_description":"secret"}`, want: "invalid_grant"},
		{body: `{"error":"use_dpop_nonce"}`, want: "use_dpop_nonce"},
		{body: `{"error":"secret-value"}`, want: ""},
		{body: `{"error":"invalid_grant\u001b[31m"}`, want: ""},
		{body: strings.Repeat("x", 100), want: ""},
	} {
		assert.Equal(t, test.want, sanitizedOAuthCode([]byte(test.body)))
	}
}

type appliedThenFailStore struct {
	*memoryStore

	err   error
	match func([]byte) bool
}

func (s appliedThenFailStore) Save(ctx context.Context, name string, payload []byte) error {
	if err := s.memoryStore.Save(ctx, name, payload); err != nil {
		return err
	}
	if s.match == nil || s.match(payload) {
		return s.err
	}
	return nil
}

func TestLoginPersistenceErrorIsUncertainAndLeavesItem(t *testing.T) {
	fake, baseClient, store := newFakeOAuth(t)
	client, err := NewClient(
		baseClient.ClientID,
		appliedThenFailStore{memoryStore: store, err: errors.New("synthetic lost reply")},
		WithHTTPClient(baseClient.http),
		WithClock(baseClient.clock),
		WithRandom(&counterReader{}),
		WithTXTLookup(func(context.Context, string) ([]string, error) { return nil, errors.New("unused") }),
	)
	require.NoError(t, err)
	flow, err := client.Begin(context.Background(), testHandle, VaultScopes(), VaultScopes())
	require.NoError(t, err)
	defer flow.Close()
	callbackFlow(t, flow, url.Values{"state": {flow.state}, "iss": {flow.identity.Issuer}, "code": {"single-use-code"}})
	_, err = flow.Wait(context.Background())
	require.ErrorIs(t, err, ErrSessionPersistenceUncertain)
	assert.NotContains(t, err.Error(), "single-use-code")
	assert.Equal(t, 1, fake.tokenRequests)
	assert.NotEmpty(t, store.raw(sessionItemName(client.ClientID, testDID)))
}

func TestCallbackAttemptsAreBounded(t *testing.T) {
	_, client, _ := newFakeOAuth(t)
	client.callbackAttempts = 2
	flow, err := client.Begin(context.Background(), testHandle, []string{"atproto"}, []string{"atproto"})
	if err != nil {
		require.NoError(t, err)
	}
	defer flow.Close()
	for range 2 {
		callbackRequest(
			t,
			flow,
			"/callback",
			url.Values{"state": {"incorrect"}, "iss": {flow.identity.Issuer}, "code": {"code"}},
		)
	}
	target := strings.TrimSuffix(
		flow.RedirectURI(),
		"/callback",
	) + "/callback?state=incorrect&iss=" + url.QueryEscape(
		flow.identity.Issuer,
	) + "&code=code"
	if response, err := http.Get(target); err == nil {
		_ = response.Body.Close()
	}
	if _, err := flow.Wait(context.Background()); err == nil || !strings.Contains(err.Error(), "attempt limit") {
		require.ErrorContains(t, err, "attempt limit", "callback attempt exhaustion error = %v", err)
	}
}

func TestScopeGrantFailuresPreventSessionStorage(t *testing.T) {
	tests := []struct {
		name      string
		requested []string
		required  []string
		granted   string
	}{
		{
			name:      "missing required",
			requested: []string{"atproto", "repo:com.example.settings"},
			required:  []string{"atproto", "repo:com.example.settings"},
			granted:   "atproto",
		},
		{
			name:      "extra granted",
			requested: []string{"atproto"},
			required:  []string{"atproto"},
			granted:   "atproto repo:com.example.unrequested",
		},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			fake, client, store := newFakeOAuth(t)
			fake.tokenScope = test.granted
			flow, err := client.Begin(context.Background(), testHandle, test.requested, test.required)
			if err != nil {
				require.NoError(t, err)
			}
			defer flow.Close()
			callbackFlow(
				t,
				flow,
				url.Values{"state": {flow.state}, "iss": {flow.identity.Issuer}, "code": {"scope-test-code"}},
			)
			if _, err := flow.Wait(context.Background()); err == nil {
				require.Error(t, err, "invalid scope grant was accepted")
			}
			if len(store.items) != 0 {
				require.Empty(t, store.items, "invalid scope grant was stored")
			}
		})
	}
}

func TestVaultScopesContainEveryRecordCollectionAndBlob(t *testing.T) {
	expected := []string{
		"atproto",
		"repo:" + publication.HeadNSID, "repo:" + publication.SnapshotNSID,
		"blob:application/octet-stream",
	}
	sort.Strings(expected)
	assert.Equal(t, expected, VaultScopes())
	assert.NoError(t, ValidateScopes(VaultScopes(), VaultScopes(), VaultScopes()))
	assert.NoError(t, ValidatePublicationScopes(VaultScopes()))
}

func TestRequestedLoginScopesAddTheRegistryWithoutRequiringIt(t *testing.T) {
	requested := RequestedLoginScopes()
	assert.Contains(t, requested, "repo:"+publication.RegistryNSID)
	for _, scope := range VaultScopes() {
		assert.Contains(t, requested, scope)
	}
	assert.NotContains(t, PublicationScopes(), "repo:"+publication.RegistryNSID)
	assert.NotContains(t, VaultScopes(), "repo:"+publication.RegistryNSID)
	sorted := append([]string(nil), requested...)
	sort.Strings(sorted)
	assert.Equal(t, sorted, requested)
	assert.Len(t, requested, len(VaultScopes())+1)
	assert.NoError(t, ValidateScopes(requested, VaultScopes(), VaultScopes()))
	require.NoError(t, ValidatePublicationScopes(VaultScopes()))
}

func TestHasRegistryScopeSeparatesAGrantFromThePublicationProfile(t *testing.T) {
	cases := []struct {
		name    string
		granted []string
		want    bool
	}{
		{name: "publication profile only", granted: VaultScopes()},
		{name: "identity only", granted: []string{"atproto"}},
		{name: "sibling collection", granted: []string{"repo:" + publication.HeadNSID}},
		{name: "absent", granted: nil, want: false},
		{name: "explicit registry", granted: append(VaultScopes(), RegistryScopes()...), want: true},
		{name: "requested login set", granted: RequestedLoginScopes(), want: true},
		{name: "transition grant", granted: []string{"atproto", "transition:generic"}, want: true},
		{name: "transition grant for another service", granted: []string{"atproto", "transition:chat.bsky"}},
	}
	for _, testCase := range cases {
		t.Run(testCase.name, func(t *testing.T) {
			assert.Equal(t, testCase.want, HasRegistryScope(testCase.granted))
		})
	}
}

func TestValidatePublicationScopesRequiresTheV2Collections(t *testing.T) {
	legacy := make([]string, 0, len(VaultScopes()))
	for _, scope := range VaultScopes() {
		if scope == "repo:"+publication.HeadNSID || scope == "repo:"+publication.SnapshotNSID {
			continue
		}
		legacy = append(legacy, scope)
	}
	require.Len(t, legacy, len(VaultScopes())-2)

	err := ValidatePublicationScopes(legacy)
	require.ErrorIs(t, err, ErrInsufficientPublicationScope)
	var refusal *PublicationScopeError
	require.ErrorAs(t, err, &refusal)
	assert.Equal(t, PublicationScopes(), refusal.Missing)
	assert.Contains(t, err.Error(), "sign in again")

	snapshotMissing := append(append([]string(nil), legacy...), "repo:"+publication.HeadNSID)
	err = ValidatePublicationScopes(snapshotMissing)
	require.ErrorIs(t, err, ErrInsufficientPublicationScope)
	require.ErrorAs(t, err, &refusal)
	assert.Equal(t, []string{"repo:" + publication.SnapshotNSID}, refusal.Missing)
	assert.Contains(t, err.Error(), "repo:"+publication.SnapshotNSID)

	err = ValidatePublicationScopes([]string{"atproto"})
	require.ErrorIs(t, err, ErrInsufficientPublicationScope)
	require.ErrorAs(t, err, &refusal)
	assert.Equal(t, PublicationScopes(), refusal.Missing)

	err = ValidatePublicationScopes([]string{"atproto", "not-a-scope"})
	require.Error(t, err)
	require.NotErrorIs(t, err, ErrInsufficientPublicationScope)

	require.NoError(
		t,
		ValidatePublicationScopes(
			[]string{"atproto", "repo:" + publication.HeadNSID, "repo:" + publication.SnapshotNSID},
		),
	)
	session := &Session{Scopes: VaultScopes()}
	require.NoError(t, session.RequirePublicationScopes())
	var absent *Session
	require.ErrorIs(t, absent.RequirePublicationScopes(), ErrSessionUnavailable)
	session.Scopes = legacy
	require.ErrorIs(t, session.RequirePublicationScopes(), ErrInsufficientPublicationScope)
}

func TestLegacyScopeSessionRefusesPublicationUseWithoutChangingStorage(t *testing.T) {
	t.Run("refusal-before-outbound-work", func(t *testing.T) {
		store := newMemoryStore()
		outbound := &countingRoundTripper{}
		client, err := NewClient("https://dottie.example/client-metadata.json", store,
			WithHTTPClient(&http.Client{Transport: outbound}),
			WithTXTLookup(func(context.Context, string) ([]string, error) { return nil, notFoundError{} }),
		)
		require.NoError(t, err)
		session := legacyScopeSession(t)
		require.NoError(t, client.saveSession(context.Background(), session))
		item := sessionItemName(client.ClientID, testDID)
		stored := store.raw(item)
		require.NotEmpty(t, stored)

		status, err := client.LoadSessionStatus(context.Background(), testDID)
		require.NoError(t, err)
		assert.Equal(t, SessionStateUsable, status.State)
		assert.Equal(t, session.Scopes, status.Scopes)
		loaded, err := client.LoadSession(context.Background(), testDID)
		require.NoError(t, err)
		assert.Equal(t, session.Scopes, loaded.Scopes)

		require.ErrorIs(t, loaded.RequirePublicationScopes(), ErrInsufficientPublicationScope)
		var refusal *PublicationScopeError
		require.ErrorAs(t, loaded.RequirePublicationScopes(), &refusal)
		assert.Equal(t, PublicationScopes(), refusal.Missing)
		assert.Equal(t, int32(0), outbound.calls.Load())
		assert.Equal(t, stored, store.raw(item))
	})

	t.Run("refresh-keeps-the-granted-scope-set", func(t *testing.T) {
		_, client, store := newFakeOAuth(t)
		identity, err := client.Discover(context.Background(), testHandle)
		require.NoError(t, err)
		session := legacyScopeSession(t)
		session.DID = identity.DID
		session.Handle = identity.Handle
		session.Issuer = identity.Issuer
		session.TokenEndpoint = identity.TokenEndpoint
		require.NoError(t, client.saveSession(context.Background(), session))

		refreshed, refreshedIdentity, err := client.Refresh(context.Background(), testHandle, session)
		require.NoError(t, err)
		assert.Equal(t, identity.DID, refreshedIdentity.DID)
		assert.Equal(t, session.Scopes, refreshed.Scopes)
		require.ErrorIs(t, refreshed.RequirePublicationScopes(), ErrInsufficientPublicationScope)
		stored, err := client.LoadSession(context.Background(), identity.DID)
		require.NoError(t, err)
		assert.Equal(t, session.Scopes, stored.Scopes)
		assert.NotEmpty(t, store.raw(sessionItemName(client.ClientID, identity.DID)))
	})
}

func legacyScopeSession(t *testing.T) *Session {
	t.Helper()
	key, err := marshalPrivateKey(generateTestKey(t))
	require.NoError(t, err)
	legacy := make([]string, 0, len(VaultScopes()))
	for _, scope := range VaultScopes() {
		if scope == "repo:"+publication.HeadNSID || scope == "repo:"+publication.SnapshotNSID {
			continue
		}
		legacy = append(legacy, scope)
	}
	return &Session{
		DID:           testDID,
		Handle:        testHandle,
		Issuer:        "https://bsky.social",
		TokenEndpoint: "https://bsky.social/token",
		Scopes:        legacy,
		State:         SessionStateUsable,
		AccessToken: NewSecret(
			"legacy-access-token-shape",
		),
		RefreshToken:   NewSecret("refresh-token-shape"),
		DPoPPrivateKey: key,
	}
}

type countingRoundTripper struct {
	calls atomic.Int32
}

func (c *countingRoundTripper) RoundTrip(*http.Request) (*http.Response, error) {
	c.calls.Add(1)
	return nil, errors.New("synthetic outbound transport is unreachable")
}

func TestAtprotoScopeGrantExactRequiredAndRequestedRules(t *testing.T) {
	requested := []string{"atproto", "repo:systems.lamb.dottie.vaultHead", "blob:application/octet-stream"}
	if err := ValidateScopes(
		requested,
		[]string{"atproto", "repo:systems.lamb.dottie.vaultHead"},
		requested,
	); err != nil {
		require.NoError(t, err, "exact grant rejected: %v", err)
	}
	if err := ValidateScopes(
		requested,
		[]string{"atproto", "repo:systems.lamb.dottie.vaultHead"},
		[]string{"repo:systems.lamb.dottie.vaultHead"},
	); err == nil {
		require.Error(t, err, "missing required scope was accepted")
	} else {
		if scopeError, ok := errors.AsType[*ScopeError](err); !ok {
			require.ErrorAs(t, err, &scopeError, "missing scope error type = %T", err)
		}
	}
	if err := ValidateScopes(
		requested,
		[]string{"atproto"},
		append(requested, "repo:com.example.unrequested"),
	); err == nil {
		require.Error(t, err, "unrequested scope was accepted")
	}
}

func TestAtprotoScopeGrammarRejectsOpaqueOrMalformedScopes(t *testing.T) {
	for _, value := range []string{"", "repo:one.two", "repo:9one.two.three", "blob:not-a-media-type", "openid", "atproto atproto"} {
		if _, err := ParseScopes(value); err == nil {
			assert.Error(t, err, "invalid scope list %q was accepted", value)
		}
	}
	parsed, err := ParseScopes("blob:application/octet-stream repo:com.example.settings atproto")
	if err != nil || len(parsed) != 3 || parsed[0] != "atproto" {
		require.False(t, err != nil || len(parsed) != 3 || parsed[0] != "atproto", "ParseScopes = %#v, %v", parsed, err)
	}
}
