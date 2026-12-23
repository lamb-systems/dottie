package cli

import (
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	urfave "github.com/urfave/cli/v3"

	"github.com/lamb-systems/dottie/internal/config"
	"github.com/lamb-systems/dottie/internal/model"
	"github.com/lamb-systems/dottie/internal/platform"
	"github.com/lamb-systems/dottie/internal/publication"
	"github.com/lamb-systems/dottie/internal/publication/packed"
	"github.com/lamb-systems/dottie/internal/publicationstate"
	"github.com/lamb-systems/dottie/internal/remote/atproto"
	"github.com/lamb-systems/dottie/internal/remote/atproto/atprototest"
	"github.com/lamb-systems/dottie/internal/service"
	"github.com/lamb-systems/dottie/internal/source/gnome/matrix"
	"github.com/lamb-systems/dottie/internal/state"
	"github.com/lamb-systems/dottie/internal/syncengine"
)

const (
	accountTestDID    = "did:plc:abcdefghijklmnopqrstuvwx"
	accountTestHandle = "alice.example"
)

type memoryOAuthKeyring struct {
	*memoryAccountKeyring

	mu                sync.Mutex
	items             map[string][]byte
	loadErr           error
	saveErr           error
	saveApplyThenFail error
	deleteErr         error
}

func newMemoryOAuthKeyring() *memoryOAuthKeyring {
	return &memoryOAuthKeyring{
		memoryAccountKeyring: &memoryAccountKeyring{},
		items:                make(map[string][]byte),
	}
}

func (k *memoryOAuthKeyring) Save(_ context.Context, name string, payload []byte) error {
	k.mu.Lock()
	defer k.mu.Unlock()
	if k.saveErr != nil {
		return k.saveErr
	}
	k.items[name] = bytes.Clone(payload)
	if k.saveApplyThenFail != nil {
		return k.saveApplyThenFail
	}
	return nil
}

func (k *memoryOAuthKeyring) Load(_ context.Context, name string) ([]byte, error) {
	k.mu.Lock()
	defer k.mu.Unlock()
	if k.loadErr != nil {
		return nil, k.loadErr
	}
	payload, ok := k.items[name]
	if !ok {
		return nil, platform.ErrKeyringItemNotFound
	}
	return bytes.Clone(payload), nil
}

func (k *memoryOAuthKeyring) ListItems(_ context.Context, prefix string) ([]string, error) {
	k.mu.Lock()
	defer k.mu.Unlock()
	if k.loadErr != nil {
		return nil, k.loadErr
	}
	names := make([]string, 0, len(k.items))
	for name := range k.items {
		if strings.HasPrefix(name, prefix) {
			names = append(names, name)
		}
	}
	return names, nil
}

func (k *memoryOAuthKeyring) Delete(_ context.Context, name string) error {
	k.mu.Lock()
	defer k.mu.Unlock()
	if k.deleteErr != nil {
		return k.deleteErr
	}
	delete(k.items, name)
	return nil
}

type cliOAuthFake struct {
	server             *httptest.Server
	mu                 sync.Mutex
	parForm            url.Values
	parReady           chan struct{}
	parReadyOnce       sync.Once
	requests           []string
	did                string
	documentID         string
	pds                string
	issuer             string
	tokenEndpoint      string
	revocationEndpoint string
	tokenStatus        int
	tokenBody          string
	tokenRefresh       string
	tokenAccess        string
	tokenScope         string
	tokenRequests      int
	refreshTokens      []string
	revokeStatus       int
	revokeRequests     int
}

type cliRewriteTransport struct {
	server    *url.URL
	transport *http.Transport
}

func (r cliRewriteTransport) RoundTrip(request *http.Request) (*http.Response, error) {
	cloned := request.Clone(request.Context())
	cloned.Header = request.Header.Clone()
	cloned.Header.Set("X-Original-Host", request.URL.Host)
	cloned.URL.Scheme = r.server.Scheme
	cloned.URL.Host = r.server.Host
	cloned.Host = request.URL.Host
	return r.transport.RoundTrip(cloned)
}

func newCLIOAuthFake(t *testing.T) *cliOAuthFake {
	t.Helper()
	fake := &cliOAuthFake{
		parReady:           make(chan struct{}),
		did:                accountTestDID,
		documentID:         accountTestDID,
		pds:                "https://pds.example",
		issuer:             "https://issuer.example",
		tokenEndpoint:      "https://issuer.example/token",
		revocationEndpoint: "https://issuer.example/revoke",
		tokenRefresh:       "rotated-refresh-secret",
		tokenAccess:        "access-token-secret",
	}
	fake.server = httptest.NewTLSServer(http.HandlerFunc(fake.serveHTTP))
	t.Cleanup(fake.server.Close)
	return fake
}

func (f *cliOAuthFake) httpClient() *http.Client {
	serverURL, _ := url.Parse(f.server.URL)
	return &http.Client{
		Transport: cliRewriteTransport{
			server:    serverURL,
			transport: &http.Transport{TLSClientConfig: &tls.Config{InsecureSkipVerify: true}},
		},
	}
}

func (f *cliOAuthFake) serveHTTP(writer http.ResponseWriter, request *http.Request) {
	host := request.Header.Get("X-Original-Host")
	f.mu.Lock()
	defer f.mu.Unlock()
	f.requests = append(f.requests, host+request.URL.Path)
	switch {
	case host == accountTestHandle && request.URL.Path == "/.well-known/atproto-did":
		_, _ = io.WriteString(writer, f.did)
	case host == "plc.directory" && strings.HasPrefix(request.URL.Path, "/did:"):
		writeCLIJSON(
			writer,
			map[string]any{
				"id":          f.documentID,
				"alsoKnownAs": []string{"at://" + accountTestHandle},
				"service": []map[string]string{
					{
						"id":              f.documentID + "#atproto_pds",
						"type":            "AtprotoPersonalDataServer",
						"serviceEndpoint": f.pds,
					},
				},
			},
		)
	case host == "pds.example" && request.URL.Path == "/.well-known/oauth-protected-resource":
		writeCLIJSON(writer, map[string]any{"resource": f.pds, "authorization_servers": []string{f.issuer}})
	case host == "issuer.example" && request.URL.Path == "/.well-known/oauth-authorization-server":
		writeCLIJSON(
			writer,
			map[string]any{
				"issuer":                                f.issuer,
				"authorization_endpoint":                f.issuer + "/authorize",
				"token_endpoint":                        f.tokenEndpoint,
				"pushed_authorization_request_endpoint": f.issuer + "/par",
				"revocation_endpoint":                   f.revocationEndpoint,
			},
		)
	case host == "issuer.example" && request.URL.Path == "/par":
		_ = request.ParseForm()
		f.parForm = request.Form
		f.parReadyOnce.Do(func() { close(f.parReady) })
		writeCLIJSON(writer, map[string]string{"request_uri": "urn:cli:request:1"})
	case host == "issuer.example" && request.URL.Path == "/token":
		f.tokenRequests++
		_ = request.ParseForm()
		if request.Form.Get("grant_type") == "refresh_token" {
			f.refreshTokens = append(f.refreshTokens, request.Form.Get("refresh_token"))
		}
		if f.tokenStatus != 0 {
			writer.Header().Set("Content-Type", "application/json")
			writer.WriteHeader(f.tokenStatus)
			_, _ = io.WriteString(writer, f.tokenBody)
			return
		}
		writeCLIJSON(
			writer,
			map[string]any{
				"access_token":  f.tokenAccess,
				"refresh_token": f.tokenRefresh,
				"token_type":    "DPoP",
				"scope":         f.tokenScope,
				"sub":           accountTestDID,
			},
		)
	case host == "issuer.example" && request.URL.Path == "/revoke":
		f.revokeRequests++
		if f.revokeRequests == 1 && f.revokeStatus != 0 {
			writer.WriteHeader(f.revokeStatus)
			return
		}
		writer.WriteHeader(http.StatusNoContent)
	default:
		writer.WriteHeader(http.StatusNotFound)
	}
}

func (f *cliOAuthFake) sendCallback() error {
	f.mu.Lock()
	form := f.parForm
	f.mu.Unlock()
	if form == nil {
		return errors.New("PAR form was not recorded")
	}
	callback, err := url.Parse(form.Get("redirect_uri"))
	if err != nil {
		return err
	}
	query := callback.Query()
	query.Set("state", form.Get("state"))
	query.Set("iss", f.issuer)
	query.Set("code", "authorization-code-secret")
	callback.RawQuery = query.Encode()
	response, err := http.Get(callback.String())
	if err != nil {
		return err
	}
	_ = response.Body.Close()
	if response.StatusCode != http.StatusOK {
		return fmt.Errorf("callback returned HTTP %d", response.StatusCode)
	}
	return nil
}

func writeCLIJSON(writer http.ResponseWriter, value any) {
	writer.Header().Set("Content-Type", "application/json")
	_ = json.NewEncoder(writer).Encode(value)
}

func cliSessionOptions(fake *cliOAuthFake) accountSessionOptions {
	return accountSessionOptions{
		oauthOptions: []atproto.ClientOption{
			atproto.WithHTTPClient(fake.httpClient()),
			atproto.WithTXTLookup(
				func(context.Context, string) ([]string, error) { return nil, errors.New("not found") },
			),
		},
		browser:     func(context.Context, string) error { return fake.sendCallback() },
		env:         os.Getenv,
		sessionLock: func(context.Context, string) (func() error, error) { return func() error { return nil }, nil },
	}
}

func runAccountWithSession(
	args []string,
	open accountKeyringFactory,
	options accountSessionOptions,
	stdout, stderr *bytes.Buffer,
) int {
	exitCode := 0
	command := newAccountCommandWithSession(stdout, stderr, open, &exitCode, options)
	ctx := context.Background()
	arguments := append([]string{"account"}, args...)
	if err := command.Run(ctx, arguments); err != nil && exitCode == 0 {
		command.ExitErrHandler(ctx, command, err)
	}
	return exitCode
}

func TestAccountLoginPersistsFullScopesAndPrintsSafeFollowups(t *testing.T) {
	fake := newCLIOAuthFake(t)
	keyring := newMemoryOAuthKeyring()
	options := cliSessionOptions(fake)
	var stdout, stderr bytes.Buffer
	code := runAccountWithSession(
		[]string{"login", "--handle", accountTestHandle},
		func() (accountKeyring, error) { return keyring, nil },
		options,
		&stdout,
		&stderr,
	)
	require.Equal(t, 0, code)
	assert.Empty(t, stderr.String())
	assert.Contains(t, stdout.String(), "authorization URL:")
	assert.Contains(t, stdout.String(), "status: dottie account status --did "+accountTestDID)
	assert.Contains(t, stdout.String(), "logout: dottie account logout --did "+accountTestDID)
	assert.Contains(t, stdout.String(), strings.Join(atproto.RequestedLoginScopes(), " "))
	for _, secret := range []string{"authorization-code-secret", "access-token-secret", "rotated-refresh-secret", "dpop_private_key"} {
		assert.NotContains(t, stdout.String(), secret)
		assert.NotContains(t, stderr.String(), secret)
	}
	require.Equal(t, strings.Join(atproto.RequestedLoginScopes(), " "), fake.parForm.Get("scope"))
	require.Equal(t, 1, fake.tokenRequests)
	require.Len(t, keyring.items, 1)
}

func TestAccountLoginNoBrowserAndBrowserFailureStillComplete(t *testing.T) {
	for _, test := range []struct {
		name          string
		args          []string
		browserResult error
		wantBrowser   bool
	}{
		{name: "no browser", args: []string{"login", "--handle", accountTestHandle, "--no-browser"}},
		{name: "browser failure", args: []string{"login", "--handle", accountTestHandle}, browserResult: errors.New("browser failed"), wantBrowser: true},
	} {
		t.Run(test.name, func(t *testing.T) {
			fake := newCLIOAuthFake(t)
			keyring := newMemoryOAuthKeyring()
			options := cliSessionOptions(fake)
			browserCalls := 0
			options.browser = func(context.Context, string) error {
				browserCalls++
				if test.browserResult != nil {
					if err := fake.sendCallback(); err != nil {
						return err
					}
					return test.browserResult
				}
				return fake.sendCallback()
			}
			if !test.wantBrowser {
				options.browser = func(context.Context, string) error { browserCalls++; return nil }
				callbackDone := make(chan error, 1)
				go func() {
					<-fake.parReady
					callbackDone <- fake.sendCallback()
				}()
				var stdout, stderr bytes.Buffer
				code := runAccountWithSession(
					test.args,
					func() (accountKeyring, error) { return keyring, nil },
					options,
					&stdout,
					&stderr,
				)
				require.Equal(t, 0, code)
				require.NoError(t, <-callbackDone)
				assert.Equal(t, 0, browserCalls)
				assert.Empty(t, stderr.String())
				return
			}
			var stdout, stderr bytes.Buffer
			code := runAccountWithSession(
				test.args,
				func() (accountKeyring, error) { return keyring, nil },
				options,
				&stdout,
				&stderr,
			)
			require.Equal(t, 0, code)
			assert.Equal(t, 1, browserCalls)
			assert.Contains(t, stderr.String(), "could not open a browser")
			assert.Len(t, keyring.items, 1)
		})
	}
}

func TestAccountLoginTimeoutBoundsAreValidatedBeforeKeyringAccess(t *testing.T) {
	for _, timeout := range []string{"0s", "16m", "not-a-duration"} {
		var stdout, stderr bytes.Buffer
		code := runAccountWithSession(
			[]string{"login", "--handle", accountTestHandle, "--timeout", timeout},
			func() (accountKeyring, error) {
				return nil, errors.New("keyring must not be opened")
			},
			accountSessionOptions{},
			&stdout,
			&stderr,
		)
		assert.Equal(t, 2, code)
		assert.Contains(t, stderr.String(), "--timeout must be between 1s and 15m")
	}
	assert.Equal(t, 5*time.Minute, func() time.Duration { duration, _ := accountLoginTimeout(""); return duration }())
}

func TestAccountLoginTimeoutExitsWithoutSession(t *testing.T) {
	fake := newCLIOAuthFake(t)
	keyring := newMemoryOAuthKeyring()
	options := cliSessionOptions(fake)
	options.browser = func(context.Context, string) error { return nil }
	var stdout, stderr bytes.Buffer
	code := runAccountWithSession(
		[]string{"login", "--handle", accountTestHandle, "--no-browser", "--timeout", "1s"},
		func() (accountKeyring, error) { return keyring, nil },
		options,
		&stdout,
		&stderr,
	)
	require.Equal(t, 1, code)
	assert.Contains(t, stderr.String(), "authorization timed out")
	assert.Contains(t, stderr.String(), "no session was stored")
	assert.Empty(t, keyring.items)
	assert.Equal(t, 0, fake.tokenRequests)
}

func TestAccountLoginOAuthFailureIsActionableAndDoesNotLeakBody(t *testing.T) {
	fake := newCLIOAuthFake(t)
	fake.tokenStatus = http.StatusBadRequest
	fake.tokenBody = `{"error":"invalid_grant","error_description":"authorization-code-secret"}`
	keyring := newMemoryOAuthKeyring()
	callbackDone := make(chan error, 1)
	go func() {
		<-fake.parReady
		callbackDone <- fake.sendCallback()
	}()
	var stdout, stderr bytes.Buffer
	code := runAccountWithSession(
		[]string{"login", "--handle", accountTestHandle, "--no-browser"},
		func() (accountKeyring, error) { return keyring, nil },
		cliSessionOptions(fake),
		&stdout,
		&stderr,
	)
	require.NoError(t, <-callbackDone)
	require.Equal(t, 1, code)
	assert.Contains(t, stderr.String(), "HTTP 400 (invalid_grant)")
	assert.Contains(t, stderr.String(), "no session was stored")
	assert.NotContains(t, stderr.String(), "authorization-code-secret")
	assert.NotContains(t, stdout.String(), "authorization-code-secret")
	assert.Empty(t, keyring.items)
}

func TestAccountLoginPersistenceUncertaintyDoesNotClaimNothingStored(t *testing.T) {
	fake := newCLIOAuthFake(t)
	keyring := newMemoryOAuthKeyring()
	keyring.saveApplyThenFail = errors.New("synthetic lost keyring reply")
	callbackDone := make(chan error, 1)
	go func() {
		<-fake.parReady
		callbackDone <- fake.sendCallback()
	}()
	var stdout, stderr bytes.Buffer
	code := runAccountWithSession(
		[]string{"login", "--handle", accountTestHandle, "--no-browser"},
		func() (accountKeyring, error) { return keyring, nil },
		cliSessionOptions(fake),
		&stdout,
		&stderr,
	)
	require.NoError(t, <-callbackDone)
	require.Equal(t, 1, code)
	assert.Contains(t, stderr.String(), "keyring persistence is uncertain")
	assert.NotContains(t, stderr.String(), "no session was stored")
	assert.Contains(t, stderr.String(), accountTestDID)
	assert.NotEmpty(t, keyring.items[cliSessionItemName(accountTestDID)])
	stdout.Reset()
	stderr.Reset()
	code = runAccountWithSession(
		[]string{"status", "--did", accountTestDID},
		func() (accountKeyring, error) { return keyring, nil },
		cliSessionOptions(fake),
		&stdout,
		&stderr,
	)
	require.Equal(t, 0, code)
	assert.Contains(t, stdout.String(), "authorization: usable")
}

func TestAccountLoginBusyLockIsNotPersistenceUncertain(t *testing.T) {
	fake := newCLIOAuthFake(t)
	keyring := newMemoryOAuthKeyring()
	options := cliSessionOptions(fake)
	options.sessionLock = func(context.Context, string) (func() error, error) { return nil, atproto.ErrSessionBusy }
	callbackDone := make(chan error, 1)
	go func() {
		<-fake.parReady
		callbackDone <- fake.sendCallback()
	}()
	var stdout, stderr bytes.Buffer
	code := runAccountWithSession(
		[]string{"login", "--handle", accountTestHandle, "--no-browser"},
		func() (accountKeyring, error) { return keyring, nil },
		options,
		&stdout,
		&stderr,
	)
	require.NoError(t, <-callbackDone)
	require.Equal(t, 1, code)
	assert.Contains(t, stderr.String(), "another dottie command")
	assert.NotContains(t, stderr.String(), "persistence is uncertain")
	assert.Empty(t, keyring.items)
}

func TestAccountRefreshFailurePersistenceUncertaintyGuidance(t *testing.T) {
	failure := accountRefreshFailure(
		fmt.Errorf("%w: lost reply", atproto.ErrSessionPersistenceUncertain),
		"",
		accountTestDID,
	)
	assert.Contains(t, failure.Error(), "keyring persistence is uncertain")
	assert.Contains(t, failure.Error(), accountTestDID)
	assert.NotContains(t, failure.Error(), "sign in again")
}

func TestAccountStatusOfflineUsablePendingMissingCorruptAndKeyringErrors(t *testing.T) {
	for _, test := range []struct {
		name      string
		seed      func(*testing.T, *memoryOAuthKeyring)
		loadErr   error
		wantCode  int
		wantText  string
		wantState string
	}{
		{name: "usable", seed: func(t *testing.T, keyring *memoryOAuthKeyring) {
			seedCLISession(t, keyring, atproto.SessionStateUsable)
		}, wantText: "authorization: usable"},
		{name: "pending", seed: func(t *testing.T, keyring *memoryOAuthKeyring) {
			seedCLISession(t, keyring, atproto.SessionStateRefreshPending)
		}, wantText: "authorization: refresh interrupted; sign in again"},
		{name: "missing", wantCode: 1, wantText: "not signed in; run dottie account login --handle HANDLE"},
		{name: "corrupt", seed: func(_ *testing.T, keyring *memoryOAuthKeyring) {
			keyring.items[cliSessionItemName(accountTestDID)] = []byte("not-json")
		}, wantCode: 1, wantText: "corrupt or unusable"},
		{name: "locked", loadErr: platform.ErrKeyringLocked, wantCode: 1, wantText: "keyring is locked"},
		{name: "unavailable", loadErr: platform.ErrKeyringUnavailable, wantCode: 1, wantText: "keyring is unavailable"},
	} {
		t.Run(test.name, func(t *testing.T) {
			fake := newCLIOAuthFake(t)
			keyring := newMemoryOAuthKeyring()
			if test.seed != nil {
				test.seed(t, keyring)
			}
			keyring.loadErr = test.loadErr
			var stdout, stderr bytes.Buffer
			code := runAccountWithSession(
				[]string{"status", "--did", accountTestDID},
				func() (accountKeyring, error) { return keyring, nil },
				cliSessionOptions(fake),
				&stdout,
				&stderr,
			)
			require.Equal(t, test.wantCode, code)
			if test.wantCode == 0 {
				assert.Contains(t, stdout.String(), test.wantText)
				assert.Empty(t, stderr.String())
			} else {
				assert.Contains(t, stderr.String(), test.wantText)
			}
			assert.Empty(t, fake.requests, "--did status must not perform discovery")
		})
	}
}

func TestAccountStatusHandleResolutionAndRefreshOutcomes(t *testing.T) {
	t.Run("handle resolution", func(t *testing.T) {
		fake := newCLIOAuthFake(t)
		keyring := newMemoryOAuthKeyring()
		seedCLISession(t, keyring, atproto.SessionStateUsable)
		var stdout, stderr bytes.Buffer
		code := runAccountWithSession(
			[]string{"status", "--handle", accountTestHandle},
			func() (accountKeyring, error) { return keyring, nil },
			cliSessionOptions(fake),
			&stdout,
			&stderr,
		)
		require.Equal(t, 0, code)
		assert.Contains(t, stdout.String(), "authorization: usable")
		assert.NotEmpty(t, fake.requests)
	})
	t.Run("refresh success", func(t *testing.T) {
		fake := newCLIOAuthFake(t)
		fake.tokenScope = strings.Join(atproto.VaultScopes(), " ")
		keyring := newMemoryOAuthKeyring()
		seedCLISession(t, keyring, atproto.SessionStateUsable)
		var stdout, stderr bytes.Buffer
		code := runAccountWithSession(
			[]string{"status", "--did", accountTestDID, "--refresh"},
			func() (accountKeyring, error) { return keyring, nil },
			cliSessionOptions(fake),
			&stdout,
			&stderr,
		)
		require.Equal(t, 0, code)
		assert.Contains(t, stdout.String(), "pds: https://pds.example")
		assert.Contains(t, stdout.String(), "refresh token: present")
		assert.Equal(t, []string{"stored-refresh-token"}, fake.refreshTokens)
		assert.NotContains(t, stdout.String(), "rotated-refresh-secret")
	})
	for _, test := range []struct {
		name      string
		setup     func(*cliOAuthFake, *memoryOAuthKeyring, *accountSessionOptions)
		wantText  string
		wantState string
	}{
		{name: "busy", setup: func(_ *cliOAuthFake, _ *memoryOAuthKeyring, options *accountSessionOptions) {
			options.sessionLock = func(context.Context, string) (func() error, error) { return nil, atproto.ErrSessionBusy }
		}, wantText: "another dottie command", wantState: atproto.SessionStateUsable},
		{name: "pending", setup: func(_ *cliOAuthFake, keyring *memoryOAuthKeyring, _ *accountSessionOptions) {
			seedCLISession(t, keyring, atproto.SessionStateRefreshPending)
		}, wantText: "refresh was interrupted", wantState: atproto.SessionStateRefreshPending},
		{name: "locked", setup: func(_ *cliOAuthFake, keyring *memoryOAuthKeyring, _ *accountSessionOptions) {
			keyring.loadErr = platform.ErrKeyringLocked
		}, wantText: "keyring is locked"},
		{name: "relocated", setup: func(fake *cliOAuthFake, _ *memoryOAuthKeyring, _ *accountSessionOptions) {
			fake.tokenEndpoint = "https://issuer.example/changed"
		}, wantText: "authorization server or token endpoint changed", wantState: atproto.SessionStateUsable},
		{name: "rejected", setup: func(fake *cliOAuthFake, _ *memoryOAuthKeyring, _ *accountSessionOptions) {
			fake.tokenStatus = http.StatusBadRequest
			fake.tokenBody = `{"error":"invalid_grant"}`
		}, wantText: "HTTP 400 (invalid_grant)", wantState: atproto.SessionStateRefreshPending},
	} {
		t.Run(test.name, func(t *testing.T) {
			fake := newCLIOAuthFake(t)
			keyring := newMemoryOAuthKeyring()
			options := cliSessionOptions(fake)
			seedCLISession(t, keyring, atproto.SessionStateUsable)
			test.setup(fake, keyring, &options)
			var stdout, stderr bytes.Buffer
			code := runAccountWithSession(
				[]string{"status", "--did", accountTestDID, "--refresh"},
				func() (accountKeyring, error) { return keyring, nil },
				options,
				&stdout,
				&stderr,
			)
			require.Equal(t, 1, code)
			assert.Contains(t, stderr.String(), test.wantText)
			assert.Contains(t, stderr.String(), "pending local changes are preserved")
			payload := keyring.items[cliSessionItemName(accountTestDID)]
			assert.NotEmpty(t, payload)
			if test.wantState != "" {
				var envelope cliSessionEnvelope
				require.NoError(t, json.Unmarshal(payload, &envelope))
				assert.Equal(t, test.wantState, envelope.State)
			}
		})
	}
}

func TestAccountLogoutLocalCorruptPendingUsableAndRemoteOutcomes(t *testing.T) {
	for _, stateName := range []string{"corrupt", atproto.SessionStateRefreshPending, atproto.SessionStateUsable} {
		t.Run("local "+stateName, func(t *testing.T) {
			fake := newCLIOAuthFake(t)
			keyring := newMemoryOAuthKeyring()
			switch stateName {
			case "corrupt":
				keyring.items[cliSessionItemName(accountTestDID)] = []byte("bad envelope")
			case atproto.SessionStateRefreshPending:
				seedCLISession(t, keyring, atproto.SessionStateRefreshPending)
			default:
				seedCLISession(t, keyring, atproto.SessionStateUsable)
			}
			var stdout, stderr bytes.Buffer
			code := runAccountWithSession(
				[]string{"logout", "--did", accountTestDID},
				func() (accountKeyring, error) { return keyring, nil },
				cliSessionOptions(fake),
				&stdout,
				&stderr,
			)
			require.Equal(t, 0, code)
			assert.Contains(t, stdout.String(), "local authorization deleted")
			assert.Empty(t, stderr.String())
			assert.Empty(t, keyring.items)
			assert.Empty(t, fake.requests)
		})
	}
	t.Run("local locked keyring", func(t *testing.T) {
		fake := newCLIOAuthFake(t)
		keyring := newMemoryOAuthKeyring()
		seedCLISession(t, keyring, atproto.SessionStateUsable)
		keyring.deleteErr = platform.ErrKeyringLocked
		var stdout, stderr bytes.Buffer
		code := runAccountWithSession(
			[]string{"logout", "--did", accountTestDID},
			func() (accountKeyring, error) { return keyring, nil },
			cliSessionOptions(fake),
			&stdout,
			&stderr,
		)
		require.Equal(t, 1, code)
		assert.Contains(t, stderr.String(), "keyring is locked")
		assert.NotEmpty(t, keyring.items[cliSessionItemName(accountTestDID)])
		assert.Empty(t, fake.requests)
	})

	t.Run("remote accepted", func(t *testing.T) {
		fake := newCLIOAuthFake(t)
		keyring := newMemoryOAuthKeyring()
		seedCLISession(t, keyring, atproto.SessionStateUsable)
		var stdout, stderr bytes.Buffer
		code := runAccountWithSession(
			[]string{"logout", "--did", accountTestDID, "--remote"},
			func() (accountKeyring, error) { return keyring, nil },
			cliSessionOptions(fake),
			&stdout,
			&stderr,
		)
		require.Equal(t, 0, code)
		assert.Contains(t, stdout.String(), "revocation request accepted")
		assert.Contains(t, stdout.String(), "previously issued access tokens may remain valid")
		assert.NotContains(t, stdout.String(), "all sessions revoked")
		assert.Empty(t, keyring.items)
		assert.Equal(t, 1, fake.revokeRequests)
	})
	t.Run("remote rejection preserves item", func(t *testing.T) {
		fake := newCLIOAuthFake(t)
		fake.revokeStatus = http.StatusBadRequest
		keyring := newMemoryOAuthKeyring()
		seedCLISession(t, keyring, atproto.SessionStateUsable)
		var stdout, stderr bytes.Buffer
		code := runAccountWithSession(
			[]string{"logout", "--did", accountTestDID, "--remote"},
			func() (accountKeyring, error) { return keyring, nil },
			cliSessionOptions(fake),
			&stdout,
			&stderr,
		)
		require.Equal(t, 1, code)
		assert.Contains(t, stderr.String(), "HTTP 400")
		assert.NotEmpty(t, keyring.items[cliSessionItemName(accountTestDID)])
		assert.Equal(t, 1, fake.revokeRequests)
	})
	t.Run("handle local logout", func(t *testing.T) {
		fake := newCLIOAuthFake(t)
		keyring := newMemoryOAuthKeyring()
		seedCLISession(t, keyring, atproto.SessionStateUsable)
		var stdout, stderr bytes.Buffer
		code := runAccountWithSession(
			[]string{"logout", "--handle", accountTestHandle},
			func() (accountKeyring, error) { return keyring, nil },
			cliSessionOptions(fake),
			&stdout,
			&stderr,
		)
		require.Equal(t, 0, code)
		assert.Contains(t, stdout.String(), "local authorization deleted")
		assert.NotEmpty(t, fake.requests)
		assert.Empty(t, fake.revokeRequests)
	})
	t.Run("remote unsupported preserves item", func(t *testing.T) {
		fake := newCLIOAuthFake(t)
		fake.revocationEndpoint = ""
		keyring := newMemoryOAuthKeyring()
		seedCLISession(t, keyring, atproto.SessionStateUsable)
		var stdout, stderr bytes.Buffer
		code := runAccountWithSession(
			[]string{"logout", "--did", accountTestDID, "--remote"},
			func() (accountKeyring, error) { return keyring, nil },
			cliSessionOptions(fake),
			&stdout,
			&stderr,
		)
		require.Equal(t, 1, code)
		assert.Contains(t, stderr.String(), "does not advertise a revocation endpoint")
		assert.NotEmpty(t, keyring.items[cliSessionItemName(accountTestDID)])
		assert.Equal(t, 0, fake.revokeRequests)
	})
	t.Run("remote accepted but local delete fails", func(t *testing.T) {
		fake := newCLIOAuthFake(t)
		keyring := newMemoryOAuthKeyring()
		seedCLISession(t, keyring, atproto.SessionStateUsable)
		keyring.deleteErr = errors.New("synthetic delete failure")
		var stdout, stderr bytes.Buffer
		code := runAccountWithSession(
			[]string{"logout", "--did", accountTestDID, "--remote"},
			func() (accountKeyring, error) { return keyring, nil },
			cliSessionOptions(fake),
			&stdout,
			&stderr,
		)
		require.Equal(t, 1, code)
		assert.Contains(t, stderr.String(), "revocation request accepted")
		assert.Contains(t, stderr.String(), "local authorization could not be deleted")
		assert.NotEmpty(t, keyring.items[cliSessionItemName(accountTestDID)])
		assert.Equal(t, 1, fake.revokeRequests)
	})
}

func TestAccountFileSessionLockMapsHeldFileToBusy(t *testing.T) {
	runtimeDir := t.TempDir()
	path := platform.SessionLockPath(func(name string) string {
		if name == "XDG_RUNTIME_DIR" {
			return runtimeDir
		}
		return ""
	})
	lock, err := platform.LockFile(path)
	require.NoError(t, err)
	defer lock.Close()
	options := accountFileSessionLock(func(name string) string {
		if name == "XDG_RUNTIME_DIR" {
			return runtimeDir
		}
		return ""
	})
	_, err = options(context.Background(), "item")
	require.ErrorIs(t, err, atproto.ErrSessionBusy)
}

func TestAccountStatusCommandsPreservePendingStateDirectoryBytes(t *testing.T) {
	home := t.TempDir()
	stateHome := filepath.Join(t.TempDir(), "state-home")
	t.Setenv("HOME", home)
	t.Setenv("XDG_STATE_HOME", stateHome)
	paths, err := platform.Resolve(os.Getenv)
	require.NoError(t, err)
	store, err := state.Open(paths)
	require.NoError(t, err)
	require.NoError(t, store.PutVaultSelection(context.Background(), state.VaultSelection{
		Vault: [32]byte{0x01}, DeviceID: "status-device", RecordedAt: 1,
	}))
	require.NoError(t, store.Close())
	before := snapshotStateTree(t, paths.AppStateDir())

	fake := newCLIOAuthFake(t)
	fake.tokenStatus = http.StatusInternalServerError
	keyring := newMemoryOAuthKeyring()
	seedCLISession(t, keyring, atproto.SessionStateUsable)
	var stdout, stderr bytes.Buffer
	code := runAccountWithSession(
		[]string{"status", "--did", accountTestDID, "--refresh"},
		func() (accountKeyring, error) { return keyring, nil },
		cliSessionOptions(fake),
		&stdout,
		&stderr,
	)
	require.Equal(t, 1, code)
	assert.Contains(t, stderr.String(), "pending local changes are preserved")
	after := snapshotStateTree(t, paths.AppStateDir())
	assert.Equal(t, before, after)
	var pendingEnvelope cliSessionEnvelope
	require.NoError(t, json.Unmarshal(keyring.items[cliSessionItemName(accountTestDID)], &pendingEnvelope))
	assert.Equal(t, atproto.SessionStateRefreshPending, pendingEnvelope.State)
	second, err := state.Open(paths)
	require.NoError(t, err)
	selections, err := second.VaultSelections(context.Background())
	require.NoError(t, err)
	require.Len(t, selections, 1)
	assert.Equal(t, "status-device", selections[0].DeviceID)
	require.NoError(t, second.Close())
}

func TestAccountRootHelpListsLoginLogoutStatusDefaultButTopLevelLoginStaysUnsupported(t *testing.T) {
	var stdout, stderr bytes.Buffer
	root := newAccountCommand(
		&stdout,
		&stderr,
		func() (accountKeyring, error) { return newMemoryOAuthKeyring(), nil },
		new(int),
	)
	err := root.Run(context.Background(), []string{"account", "--help"})
	require.NoError(t, err)
	assert.Contains(t, stdout.String(), "login")
	assert.Contains(t, stdout.String(), "logout")
	assert.Contains(t, stdout.String(), "status")
	assert.Contains(t, stdout.String(), "default")
	stdout.Reset()
	stderr.Reset()
	assert.Equal(t, 2, Run([]string{"login"}, &stdout, &stderr))
	assert.Contains(t, stderr.String(), "unsupported command")
}

type cliSessionEnvelope struct {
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

func seedCLISession(t *testing.T, keyring *memoryOAuthKeyring, sessionState string) {
	t.Helper()
	seedCLISessionDID(t, keyring, accountTestDID, sessionState)
}

func seedCLISessionDID(t *testing.T, keyring *memoryOAuthKeyring, did, sessionState string) {
	t.Helper()
	if sessionState == atproto.SessionStateRefreshPending {
		envelope := cliSessionEnvelope{
			Version:       1,
			DID:           did,
			Handle:        accountTestHandle,
			Issuer:        "https://issuer.example",
			TokenEndpoint: "https://issuer.example/token",
			Scopes:        atproto.VaultScopes(),
			State:         sessionState,
		}
		encoded, err := json.Marshal(envelope)
		require.NoError(t, err)
		keyring.items[cliSessionItemName(did)] = encoded
		return
	}
	privateKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	require.NoError(t, err)
	der, err := x509.MarshalPKCS8PrivateKey(privateKey)
	require.NoError(t, err)
	envelope := cliSessionEnvelope{
		Version:        1,
		DID:            did,
		Handle:         accountTestHandle,
		Issuer:         "https://issuer.example",
		TokenEndpoint:  "https://issuer.example/token",
		Scopes:         atproto.VaultScopes(),
		State:          atproto.SessionStateUsable,
		RefreshToken:   "stored-refresh-token",
		DPoPPrivateKey: base64.RawURLEncoding.EncodeToString(der),
	}
	encoded, err := json.Marshal(envelope)
	require.NoError(t, err)
	keyring.items[cliSessionItemName(did)] = encoded
}

func cliSessionItemName(did string) string {
	digest := sha256.Sum256([]byte(accountClientID + "\x00" + did))
	return "session:" + base64.RawURLEncoding.EncodeToString(digest[:])
}

func snapshotStateTree(t *testing.T, root string) map[string]string {
	t.Helper()
	snapshot := make(map[string]string)
	err := filepath.WalkDir(root, func(path string, entry os.DirEntry, walkErr error) error {
		if walkErr != nil {
			return walkErr
		}
		info, err := entry.Info()
		if err != nil {
			return err
		}
		relative, err := filepath.Rel(root, path)
		if err != nil {
			return err
		}
		value := fmt.Sprintf("%s|%o|%d|%d", relative, info.Mode().Perm(), info.Size(), info.ModTime().UnixNano())
		if info.Mode().IsRegular() {
			contents, err := os.ReadFile(path)
			if err != nil {
				return err
			}
			digest := sha256.Sum256(contents)
			value += "|" + base64.RawURLEncoding.EncodeToString(digest[:])
		}
		snapshot[relative] = value
		return nil
	})
	require.NoError(t, err)
	return snapshot
}

const (
	joinGateDID      = "did:plc:joinjoinjoinjoinjoinjoin"
	joinGateDeviceID = "join-device"
	joinGateContent  = "synthetic join gate payload\n"
	joinGateTargetID = "dotfiles"
)

type joinGateKeyring struct{}

func (keyring *joinGateKeyring) Close() error { return nil }

type joinGatePreflight struct {
	identity  atproto.Identity
	transport atproto.Transport
}

func (port joinGatePreflight) Preflight(
	ctx context.Context,
	vault [32]byte,
) (publication.KeyLayout, error) {
	return atproto.PreflightPublicationLayout(ctx, atproto.RevisionReader{
		Transport: port.transport, DIDDocumentID: port.identity.DIDDocumentID,
		VerificationMethods: append([]atproto.VerificationMethod(nil), port.identity.VerificationMethods...),
	}, port.transport, port.identity.DID, vault)
}

type joinGateMachine struct {
	paths    platform.Paths
	selected string
}

type joinGate struct {
	pds      *atprototest.MemoryPDS
	identity atproto.Identity
	keyring  *joinGateKeyring
	a        *joinGateMachine
	b        *joinGateMachine

	vaultReads int
}

func newJoinGate(t *testing.T) *joinGate {
	t.Helper()
	key, err := atprototest.NewSigningKey()
	require.NoError(t, err)
	pds, err := atprototest.NewMemoryPDS(joinGateDID, key)
	require.NoError(t, err)
	method := pds.VerificationMethod()
	identity := atproto.Identity{
		DID: joinGateDID, DIDDocumentID: joinGateDID, Handle: "join.example.test",
		VerificationMethods: []atproto.VerificationMethod{
			{
				ID:                 method.ID,
				Type:               method.Type,
				Controller:         method.Controller,
				PublicKeyMultibase: method.PublicKeyMultibase,
			},
		},
	}
	root := t.TempDir()
	return &joinGate{
		pds: pds, identity: identity, keyring: &joinGateKeyring{},
		a: newJoinGateMachine(t, root, "machine-a"), b: newJoinGateMachine(t, root, "machine-b"),
	}
}

func newJoinGateMachine(t *testing.T, root, name string) *joinGateMachine {
	t.Helper()
	machineRoot := filepath.Join(root, name)
	paths := platform.Paths{
		Home: filepath.Join(machineRoot, "home"), ConfigHome: filepath.Join(machineRoot, "config"),
		StateHome: filepath.Join(machineRoot, "state"), CacheHome: filepath.Join(machineRoot, "cache"),
		DataHome: filepath.Join(machineRoot, "data"),
	}
	for _, directory := range []string{paths.Home, paths.ConfigHome, paths.StateHome, paths.CacheHome, paths.DataHome} {
		require.NoError(t, os.MkdirAll(directory, 0o700))
		require.NoError(t, os.Chmod(directory, 0o700))
	}
	selected := filepath.Join(paths.Home, joinGateTargetID)
	require.NoError(t, os.MkdirAll(selected, 0o700))
	configurationDir := paths.AppConfigDir()
	require.NoError(t, os.MkdirAll(configurationDir, 0o700))
	require.NoError(t, os.Chmod(configurationDir, 0o700))
	document := "config_version = 2\nselection_revision = 1\napproval_revision = 1\n\n[[targets]]\nid = \"" + joinGateTargetID + "\"\nsource = \"files\"\n\n[targets.root]\nbase = \"home\"\npath = \"" + joinGateTargetID + "\"\nkind = \"directory\"\n"
	require.NoError(t, os.WriteFile(filepath.Join(configurationDir, config.FileName), []byte(document), 0o600))
	return &joinGateMachine{paths: paths, selected: selected}
}

func (machine *joinGateMachine) setEnvironment(t *testing.T) {
	t.Helper()
	t.Setenv("HOME", machine.paths.Home)
	t.Setenv("XDG_CONFIG_HOME", machine.paths.ConfigHome)
	t.Setenv("XDG_STATE_HOME", machine.paths.StateHome)
	t.Setenv("XDG_CACHE_HOME", machine.paths.CacheHome)
	t.Setenv("XDG_DATA_HOME", machine.paths.DataHome)
}

func (machine *joinGateMachine) trackedPath() string {
	return filepath.Join(machine.selected, "init.lua")
}

func (gate *joinGate) session() *atproto.Session {
	return &atproto.Session{DID: joinGateDID, Handle: gate.identity.Handle, Scopes: atproto.VaultScopes()}
}

func (gate *joinGate) revisionReader() atproto.RevisionReader {
	return atproto.RevisionReader{
		Transport: gate.pds, Budgets: atproto.DefaultBudgets(), DIDDocumentID: gate.identity.DIDDocumentID,
		VerificationMethods: append([]atproto.VerificationMethod(nil), gate.identity.VerificationMethods...),
	}
}

func joinGateVault(t *testing.T, output string) string {
	t.Helper()
	match := regexp.MustCompile(`(?m)^vault fingerprint: ([0-9a-f]{64})$`).FindStringSubmatch(output)
	require.Len(t, match, 2)
	return match[1]
}

func joinGateBinding(t *testing.T, vaultHex string) publicationstate.Binding {
	t.Helper()
	vault, err := parseVaultFingerprint(vaultHex)
	require.NoError(t, err)
	return publicationstate.Binding{
		AccountDID: joinGateDID, Backend: publicationstate.BackendPublicRepo,
		Repository: "at://" + joinGateDID, Vault: vault,
	}
}

func (gate *joinGate) bootstrap(t *testing.T, machine *joinGateMachine) string {
	t.Helper()
	machine.setEnvironment(t)
	var stdout, stderr bytes.Buffer
	code := 0
	factory := func(_ context.Context, _ *urfave.Command) (bootstrapCoordinator, func(), error) {
		paths, err := platform.Resolve(os.Getenv)
		if err != nil {
			return nil, func() {}, err
		}
		store, err := state.Open(paths)
		if err != nil {
			return nil, func() {}, err
		}
		coordinator, err := service.NewCoordinator(service.Dependencies{
			State: store, Clock: func() time.Time { return time.Unix(1_800_000_000, 0) },
			GenesisPreflight: joinGatePreflight{identity: gate.identity, transport: gate.pds},
		})
		if err != nil {
			_ = store.Close()
			return nil, func() {}, err
		}
		return coordinator, func() { _ = store.Close() }, nil
	}
	command := newAccountCommandWithFactories(&stdout, &stderr, func() (accountKeyring, error) {
		return gate.keyring, nil
	}, &code, accountSessionOptions{browser: func(context.Context, string) error { return nil }, env: os.Getenv}, factory)
	ctx := context.Background()
	if err := command.Run(
		ctx,
		[]string{"account", "bootstrap", "--vault-name", "join", "--device-id", joinGateDeviceID, "--did", joinGateDID},
	); err != nil &&
		code == 0 {
		command.ExitErrHandler(ctx, command, err)
	}
	require.Equal(t, 0, code, stderr.String())
	require.Contains(t, stdout.String(), "bootstrap: local-identity-recorded")
	return joinGateVault(t, stdout.String())
}

func (gate *joinGate) pushSources(ctx context.Context) (publicationPushSources, error) {
	paths, err := platform.Resolve(os.Getenv)
	if err != nil {
		return publicationPushSources{}, err
	}
	store, err := state.Open(paths)
	if err != nil {
		return publicationPushSources{}, err
	}
	closeStore := func() { _ = store.Close() }
	configuration := service.FileConfigPort{Paths: paths}
	coordinator, err := service.NewCoordinator(service.Dependencies{
		Config: configuration, State: store, Settings: manualGNOMESettings(), Paths: paths,
		Clock: func() time.Time { return time.Unix(1_800_000_000, 0) },
	})
	if err != nil {
		closeStore()
		return publicationPushSources{}, err
	}
	selected, err := coordinator.ResolveSelection(ctx, service.VaultSelection{DeviceID: joinGateDeviceID})
	if err != nil {
		closeStore()
		return publicationPushSources{}, err
	}
	loaded, err := configuration.Load(ctx)
	if err != nil {
		closeStore()
		return publicationPushSources{}, err
	}
	if err := loaded.Validate(); err != nil {
		closeStore()
		return publicationPushSources{}, err
	}
	binding := publicationstate.Binding{
		AccountDID: joinGateDID, Backend: publicationstate.BackendPublicRepo,
		Repository: "at://" + joinGateDID, Vault: selected.Vault,
	}
	adapter, err := service.NewATProtoMaterialTransport(service.ATProtoMaterialConfig{
		Binding: binding, DID: joinGateDID, Reader: gate.revisionReader(), Transport: gate.pds,
		BlobUploadLimit: int64(publication.MaxBlobBytes), RegistryGranted: true,
	})
	if err != nil {
		closeStore()
		return publicationPushSources{}, err
	}
	reader, err := service.NewPublicationReader(service.PublicationReaderConfig{
		Binding: binding,
		DID:     joinGateDID,
		Session: gate.session(),
		Adapter: adapter,
		Blobs: atproto.BlobReader{
			Transport: gate.pds,
			Budgets:   atproto.DefaultBudgets(),
		},
	})
	if err != nil {
		closeStore()
		return publicationPushSources{}, err
	}
	return publicationPushSources{
		Paths: paths, Binding: binding, Coordinator: coordinator, Reader: reader,
		Transport: adapter, Reviews: configuration, Records: newPublicationProposalStore(paths.PublicationStateDir()),
		Configuration: loaded, Close: closeStore,
	}, nil
}

func (gate *joinGate) pullRemotes(
	_ context.Context,
	_ *urfave.Command,
	_ pushSession,
	binding publicationstate.Binding,
) (pullRemote, error) {
	adapter, err := service.NewATProtoMaterialTransport(service.ATProtoMaterialConfig{
		Binding: binding, DID: joinGateDID, Reader: gate.revisionReader(), Transport: gate.pds,
		BlobUploadLimit: int64(publication.MaxBlobBytes), RegistryGranted: true,
	})
	if err != nil {
		return pullRemote{}, err
	}
	blobs := atproto.BlobReader{Transport: gate.pds, Budgets: atproto.DefaultBudgets()}
	reader, err := service.NewPublicationReader(service.PublicationReaderConfig{
		Binding: binding, DID: joinGateDID, Session: gate.session(), Adapter: adapter, Blobs: blobs,
	})
	if err != nil {
		return pullRemote{}, err
	}
	return pullRemote{
		Reader: reader,
		Entry: func(ctx context.Context, reference publication.BlobReference) ([]byte, error) {
			return blobs.FetchBlob(ctx, joinGateDID, reference.CID, int64(reference.Size))
		},
		Close: func() {},
	}, nil
}

func (gate *joinGate) push(t *testing.T, machine *joinGateMachine, args ...string) (int, string, string) {
	t.Helper()
	machine.setEnvironment(t)
	var stdout, stderr bytes.Buffer
	code := 0
	sessions := func(context.Context, *urfave.Command) (pushSession, error) {
		return pushSession{Session: gate.session()}, nil
	}
	sources := func(ctx context.Context, _ *urfave.Command, _ pushSession) (publicationPushSources, error) {
		return gate.pushSources(ctx)
	}
	command := newPushCommand(&stdout, &stderr, &code, sessions, sources, pushTestDIDs(gate.session().DID))
	ctx := context.Background()
	if err := command.Run(ctx, append([]string{"dottie", "push"}, args...)); err != nil && code == 0 {
		command.ExitErrHandler(ctx, command, err)
	}
	return code, stdout.String(), stderr.String()
}

func (gate *joinGate) pullVaults(
	ctx context.Context,
	_ *urfave.Command,
	session pushSession,
) (service.PublishedVault, error) {
	gate.vaultReads++
	head, err := service.ReadPublishedHead(ctx, service.PublicationHeadConfig{
		DID: joinGateDID, Session: session.Session, Reader: gate.revisionReader(),
	})
	if err != nil {
		return service.PublishedVault{}, err
	}
	return service.PublishedVault{Vault: head.Vault}, nil
}

func (gate *joinGate) pull(t *testing.T, machine *joinGateMachine, args ...string) (int, string, string) {
	t.Helper()
	machine.setEnvironment(t)
	var stdout, stderr bytes.Buffer
	code := 0
	sessions := func(context.Context, *urfave.Command) (pushSession, error) {
		return pushSession{Session: gate.session()}, nil
	}
	command := newPullCommand(
		&stdout,
		&stderr,
		&code,
		sessions,
		gate.pullRemotes,
		gate.pullVaults,
		productionPullApplySourcesFactory(os.Getenv, manualGNOMESettings()),
		pushTestDIDs(gate.session().DID),
		os.Getenv,
	)
	ctx := context.Background()
	if err := command.Run(ctx, append([]string{"dottie", "pull"}, args...)); err != nil && code == 0 {
		command.ExitErrHandler(ctx, command, err)
	}
	return code, stdout.String(), stderr.String()
}

func TestJoinGateBootstrapPushAndNewcomerPull(t *testing.T) {
	gate := newJoinGate(t)
	vaultHex := gate.bootstrap(t, gate.a)
	require.NoError(t, os.WriteFile(gate.a.trackedPath(), []byte(joinGateContent), 0o600))

	code, stdout, stderr := gate.push(t, gate.a, "--did", joinGateDID)
	require.Equal(t, 3, code, stderr+"\n"+stdout)
	assert.Contains(t, stdout, "push: review required\n")
	assert.Contains(t, stdout, "accepted floor: none (first publication)\n")
	confirmation := confirmationFromOutput(t, stdout)
	info, err := os.Stat(gate.a.paths.PublicationStateDir())
	require.NoError(t, err, "the reviewed push did not provision the position store")
	assert.Equal(t, os.FileMode(0o700), info.Mode().Perm())

	code, stdout, stderr = gate.push(t, gate.a, "--did", joinGateDID, "--confirm", confirmation)
	require.Equal(t, 0, code, stderr)
	assert.Contains(t, stdout, "push: committed")
	assert.Contains(t, stdout, "floor: revision=1 generation=1 sequence=0\n")

	_, statErr := os.Lstat(gate.b.paths.PublicationStateDir())
	require.ErrorIs(t, statErr, os.ErrNotExist, "the newcomer started with a publication position store")

	code, stdout, stderr = gate.pull(t, gate.b, "--did", joinGateDID, "--vault", vaultHex)
	require.Equal(t, 0, code, stderr)
	assert.Contains(t, stdout, "pull: first-use\n")
	assert.Contains(t, stdout, fmt.Sprintf("apply: write init.lua size=%d\n", len(joinGateContent)))
	assert.Contains(t, stdout, "pull: plan only; nothing was applied; repeat with --confirm ")
	binding := joinGateBinding(t, vaultHex)
	pending, err := publicationstate.ProvisionalDirectory(gate.b.paths.PublicationPendingDir(), binding)
	require.NoError(t, err)
	inspection, err := publicationstate.Inspect(context.Background(), pending, binding)
	require.NoError(t, err)
	assert.False(t, inspection.Present, "the unconfirmed newcomer pull accepted a floor")
	_, statErr = os.Lstat(gate.b.trackedPath())
	require.ErrorIs(t, statErr, os.ErrNotExist, "the unconfirmed newcomer pull applied a target file")
	token := pullTestConfirmation(t, stdout)

	code, stdout, stderr = gate.pull(t, gate.b, "--did", joinGateDID, "--vault", vaultHex, "--confirm", token)
	require.Equal(t, 0, code, stderr)
	assert.Contains(t, stdout, "pull: first-use\n")
	assert.Contains(t, stdout, fmt.Sprintf("pull: applied changes=1 unchanged=0 bytes=%d\n", len(joinGateContent)))
	assert.Contains(t, stdout, "floor: revision=1 generation=1 sequence=0\n")
	applied, err := os.ReadFile(gate.b.trackedPath())
	require.NoError(t, err)
	assert.Equal(t, joinGateContent, string(applied))
	adopted, err := publicationstate.Inspect(
		context.Background(),
		gate.b.paths.PublicationStateDir(),
		joinGateBinding(t, vaultHex),
	)
	require.NoError(t, err)
	require.True(t, adopted.Present)
	assert.Equal(t, uint64(1), adopted.Floor.Revision)
	assert.Equal(t, publicationstate.ProvenanceFirst, adopted.Floor.Provenance)

	code, stdout, stderr = gate.pull(t, gate.b, "--did", joinGateDID, "--vault", vaultHex)
	require.Equal(t, 0, code, stderr)
	assert.Equal(t, "pull: matches\n", stdout)
	unchanged, err := publicationstate.Inspect(
		context.Background(),
		gate.b.paths.PublicationStateDir(),
		joinGateBinding(t, vaultHex),
	)
	require.NoError(t, err)
	assert.Equal(t, adopted.Floor, unchanged.Floor, "the second pull moved the adopted floor")
}

func (gate *joinGate) publish(t *testing.T) {
	t.Helper()
	require.NoError(t, os.WriteFile(gate.a.trackedPath(), []byte(joinGateContent), 0o600))
	code, stdout, stderr := gate.push(t, gate.a, "--did", joinGateDID)
	require.Equal(t, 3, code, stderr+"\n"+stdout)
	code, stdout, stderr = gate.push(t, gate.a, "--did", joinGateDID, "--confirm", confirmationFromOutput(t, stdout))
	require.Equal(t, 0, code, stderr+"\n"+stdout)
	require.Contains(t, stdout, "push: committed")
}

func (gate *joinGate) provisionStore(t *testing.T, machine *joinGateMachine, binding publicationstate.Binding) {
	t.Helper()
	machine.setEnvironment(t)
	require.NoError(t, os.MkdirAll(machine.paths.PublicationStateDir(), 0o700))
	require.NoError(t, os.Chmod(machine.paths.PublicationStateDir(), 0o700))
	store, err := publicationstate.Open(machine.paths.PublicationStateDir(), binding)
	require.NoError(t, err)
	require.NoError(t, store.Close())
}

func joinGateForeignVault() [32]byte {
	return [32]byte{0x91, 0x92, 0x93}
}

func joinGateForeignVaultHex() string {
	vault := joinGateForeignVault()
	return hex.EncodeToString(vault[:])
}

func TestJoinGateNewcomerPullsWithoutBeingToldTheVault(t *testing.T) {
	gate := newJoinGate(t)
	vaultHex := gate.bootstrap(t, gate.a)
	gate.publish(t)
	_, statErr := os.Lstat(gate.b.paths.PublicationStateDir())
	require.ErrorIs(t, statErr, os.ErrNotExist, "the newcomer started with a publication position store")

	code, stdout, stderr := gate.pull(t, gate.b, "--did", joinGateDID)
	require.Equal(t, 0, code, stderr)
	assert.Contains(t, stdout, "vault: "+vaultHex+" (adopted from the published position at self)\n")
	assert.Contains(t, stdout, "pull: first-use\n")
	assert.Contains(t, stdout, fmt.Sprintf("apply: write init.lua size=%d\n", len(joinGateContent)))
	assert.Contains(t, stdout, "pull: plan only; nothing was applied; repeat with --confirm ")
	assert.Equal(t, 1, gate.vaultReads, "the pull did not resolve the published vault")

	binding := joinGateBinding(t, vaultHex)
	pending, err := publicationstate.ProvisionalDirectory(gate.b.paths.PublicationPendingDir(), binding)
	require.NoError(t, err)
	info, err := os.Stat(pending)
	require.NoError(t, err, "the unconfirmed newcomer pull did not provision the provisional store")
	assert.Equal(t, os.FileMode(0o700), info.Mode().Perm())
	stored, err := publicationstate.ReadBinding(pending)
	require.NoError(t, err)
	assert.Equal(t, binding, stored, "the provisional binding was not recorded")
	inspection, err := publicationstate.Inspect(context.Background(), pending, stored)
	require.NoError(t, err)
	assert.False(t, inspection.Present, "the unconfirmed newcomer pull accepted a floor")
	_, payloadErr := os.Lstat(filepath.Join(pending, "payloads"))
	require.ErrorIs(t, payloadErr, os.ErrNotExist, "the unconfirmed newcomer pull retained accepted material")
	assert.NoDirExists(t, gate.b.paths.PublicationStateDir())
	_, statErr = os.Lstat(gate.b.trackedPath())
	assert.ErrorIs(t, statErr, os.ErrNotExist, "the unconfirmed newcomer pull applied a target file")
}

func TestJoinGateNewcomerConfirmsTheFirstUseJoin(t *testing.T) {
	gate := newJoinGate(t)
	vaultHex := gate.bootstrap(t, gate.a)
	gate.publish(t)

	code, stdout, stderr := gate.pull(t, gate.b, "--did", joinGateDID)
	require.Equal(t, 0, code, stderr)
	assert.Contains(t, stdout, "vault: "+vaultHex+" (adopted from the published position at self)\n")
	token := pullTestConfirmation(t, stdout)

	code, stdout, stderr = gate.pull(t, gate.b, "--did", joinGateDID, "--confirm", token)
	require.Equal(t, 0, code, stderr)
	assert.Contains(t, stdout, "vault: "+vaultHex+" (adopted from the published position at self)\n")
	assert.Contains(t, stdout, "pull: first-use\n")
	assert.Contains(t, stdout, fmt.Sprintf("pull: applied changes=1 unchanged=0 bytes=%d\n", len(joinGateContent)))
	assert.Contains(t, stdout, "floor: revision=1 generation=1 sequence=0\n")
	applied, err := os.ReadFile(gate.b.trackedPath())
	require.NoError(t, err)
	assert.Equal(t, joinGateContent, string(applied))
	joined, err := publicationstate.Inspect(
		context.Background(),
		gate.b.paths.PublicationStateDir(),
		joinGateBinding(t, vaultHex),
	)
	require.NoError(t, err)
	require.True(t, joined.Present)
	assert.Equal(t, uint64(1), joined.Floor.Revision)
	assert.Equal(t, publicationstate.ProvenanceFirst, joined.Floor.Provenance)

	code, stdout, stderr = gate.pull(t, gate.b, "--did", joinGateDID)
	require.Equal(t, 0, code, stderr)
	assert.Contains(t, stdout, "pull: matches\n")
	unchanged, err := publicationstate.Inspect(
		context.Background(),
		gate.b.paths.PublicationStateDir(),
		joinGateBinding(t, vaultHex),
	)
	require.NoError(t, err)
	assert.Equal(t, joined.Floor, unchanged.Floor, "the second pull moved the joined floor")
}

func TestJoinGateExplicitVaultOverridesThePublishedHead(t *testing.T) {
	gate := newJoinGate(t)
	gate.bootstrap(t, gate.a)
	gate.publish(t)

	code, stdout, stderr := gate.pull(t, gate.b, "--did", joinGateDID, "--vault", joinGateForeignVaultHex())
	require.Equal(t, 3, code)
	assert.Equal(t, "pull: unreadable (vault)\n", stdout)
	assert.Contains(t, stderr, "the provider position cannot be read or validated")
	assert.Equal(t, 1, gate.vaultReads, "an explicit --vault read the published registry for its layout")
	_, statErr := os.Lstat(gate.b.trackedPath())
	require.ErrorIs(t, statErr, os.ErrNotExist, "the refused pull applied a target file")
	_, bindingErr := publicationstate.ReadBinding(gate.b.paths.PublicationStateDir())
	assert.Error(t, bindingErr, "the refused explicit pull left a durable binding")
}

func TestJoinGateNewcomerRefusesAnAccountWithNoPublication(t *testing.T) {
	gate := newJoinGate(t)
	gate.bootstrap(t, gate.a)

	code, stdout, stderr := gate.pull(t, gate.b, "--did", joinGateDID)
	require.Equal(t, 3, code)
	assert.Equal(t, "pull: no-publication\n", stdout)
	assert.Contains(t, stderr, "the account publishes no v2 position record at self")
	assert.Contains(t, stderr, "pass --vault to name the vault this command acts on")
	_, statErr := os.Lstat(gate.b.paths.PublicationStateDir())
	require.ErrorIs(t, statErr, os.ErrNotExist, "the refusal created the position store")
	_, statErr = os.Lstat(gate.b.trackedPath())
	assert.ErrorIs(t, statErr, os.ErrNotExist, "the refusal applied a target file")
}

func TestJoinGateStoredBindingThatDiffersFromThePublishedHeadRefuses(t *testing.T) {
	gate := newJoinGate(t)
	vaultHex := gate.bootstrap(t, gate.a)
	gate.publish(t)
	wrong := joinGateBinding(t, vaultHex)
	wrong.Vault = joinGateForeignVault()
	gate.provisionStore(t, gate.b, wrong)

	code, stdout, stderr := gate.pull(t, gate.b, "--did", joinGateDID)
	require.Equal(t, 3, code)
	assert.Contains(t, stdout, "vault: "+joinGateForeignVaultHex()+" (resolved from the recorded binding)\n")
	assert.Contains(t, stdout, "pull: unreadable (vault)\n")
	assert.Contains(t, stderr, "the provider position cannot be read or validated")
	assert.Zero(t, gate.vaultReads, "a recorded binding still read the published vault")
	inspection, err := publicationstate.Inspect(context.Background(), gate.b.paths.PublicationStateDir(), wrong)
	require.NoError(t, err)
	assert.False(t, inspection.Present, "the refused pull adopted the published floor")
	assert.NotEqual(
		t,
		wrong,
		joinGateBinding(t, vaultHex),
		"the fixture wrote the published vault instead of the differing one",
	)
	_, statErr := os.Lstat(gate.b.trackedPath())
	require.ErrorIs(t, statErr, os.ErrNotExist, "the refused pull applied a target file")
}

type pullTestSettingsBackend struct {
	values map[string]syncengine.SettingValue
	sets   []string
}

func newPullTestSettingsBackend() *pullTestSettingsBackend {
	return &pullTestSettingsBackend{values: make(map[string]syncengine.SettingValue)}
}

func (backend *pullTestSettingsBackend) identity(key model.EntryKey) string {
	return key.SchemaID + "\x00" + key.SettingsPath + "\x00" + key.SettingKey
}

func (backend *pullTestSettingsBackend) Observe(
	_ context.Context,
	key model.EntryKey,
) (syncengine.SettingValue, error) {
	value := backend.values[backend.identity(key)]
	value.Writable = true
	return value, nil
}

func (backend *pullTestSettingsBackend) Canonicalize(
	_ context.Context,
	_ model.EntryKey,
	valueType, text string,
) (syncengine.SettingValue, error) {
	return syncengine.SettingValue{Present: true, Type: valueType, Text: text, Writable: true}, nil
}

func (backend *pullTestSettingsBackend) Set(
	_ context.Context,
	key model.EntryKey,
	valueType, text string,
) error {
	backend.sets = append(backend.sets, backend.identity(key))
	backend.values[backend.identity(key)] = syncengine.SettingValue{
		Present: true, Type: valueType, Text: text, Writable: true,
	}
	return nil
}

func (backend *pullTestSettingsBackend) Reset(_ context.Context, key model.EntryKey) error {
	delete(backend.values, backend.identity(key))
	return nil
}

type pullTestSettingsPort struct {
	backend *pullTestSettingsBackend
}

func (port pullTestSettingsPort) Resolve(context.Context, string, string, string) (string, error) {
	return "", nil
}

func (port pullTestSettingsPort) Capture(
	context.Context,
	string,
	[]service.SettingRef,
) (service.SettingsCapture, error) {
	return service.SettingsCapture{}, nil
}

func (port pullTestSettingsPort) Backend() syncengine.SettingsBackend { return port.backend }

func pullTestPublishedSetting(t *testing.T, key string, value *model.VariantValue) publication.SnapshotSetting {
	t.Helper()
	keys, err := matrix.SelectCategories([]string{"appearance"})
	require.NoError(t, err)
	for _, candidate := range keys {
		if candidate.Key != key {
			continue
		}
		state := model.SettingPresent
		if value == nil {
			state = model.SettingReset
		}
		return publication.SnapshotSetting{
			SchemaID: candidate.SchemaID, Path: "/org/gnome/desktop/interface/",
			Key: candidate.Key, State: state, Value: value,
		}
	}
	require.FailNow(t, "matrix key not found: "+key)
	return publication.SnapshotSetting{}
}

func pullTestMixedView(
	t *testing.T,
	fixture *pullTestFixture,
	settings []publication.SnapshotSetting,
) (publicationstate.SuppliedRepositoryView, *pullTestReader) {
	t.Helper()
	portable, err := fixtureSettingsTarget(t).Model()
	require.NoError(t, err)
	packed, err := packed.PackTarget(fixture.snapshot, fixture.snapshot.Targets[0].ID)
	require.NoError(t, err)
	block, record := pullTestRecordFromSegments(t, fixture.binding, []publication.SnapshotSegment{
		{Target: portable, Form: publication.SegmentFormSettings, Settings: settings},
		pullTestPackedSegment(t, fixture.snapshot.Targets[0], packed.Payload),
	}, 0, nil)
	view := publicationstate.SuppliedRepositoryView{
		Origin: fixture.binding, Scope: publicationstate.ViewScopeWholeRepository,
		SuppliedContext: fixture.context,
		Head:            pullTestHead(t, fixture.binding, block, record),
		Snapshots:       []publicationstate.SnapshotBlock{block},
	}
	blobCID, err := publication.RawPayloadCID(packed.Payload)
	require.NoError(t, err)
	reader := &pullTestReader{view: view, entries: map[string][]byte{
		string(blobCID): packed.Payload,
	}}
	return view, reader
}

func fixtureSettingsTarget(t *testing.T) config.Target {
	t.Helper()
	policy, err := config.ApprovedGNOMEPolicy([]string{"appearance"})
	require.NoError(t, err)
	return config.Target{
		ID: "desktop", Source: model.SourceGNOME, Mode: config.Review, GNOMEPolicy: &policy,
	}
}

func newPullTestCommandWithSettings(
	t *testing.T,
	fixture *pullTestFixture,
	stdout, stderr io.Writer,
	exitCode *int,
	reader *pullTestReader,
	settings service.SettingsPort,
) *urfave.Command {
	t.Helper()
	t.Setenv("HOME", fixture.paths.Home)
	t.Setenv("XDG_CONFIG_HOME", fixture.paths.ConfigHome)
	t.Setenv("XDG_STATE_HOME", fixture.paths.StateHome)
	t.Setenv("XDG_CACHE_HOME", fixture.paths.CacheHome)
	t.Setenv("XDG_DATA_HOME", fixture.paths.DataHome)
	sessions := func(context.Context, *urfave.Command) (pushSession, error) {
		return pushSession{Session: pullTestSession()}, nil
	}
	remotes := func(context.Context, *urfave.Command, pushSession, publicationstate.Binding) (pullRemote, error) {
		return pullRemote{Reader: reader, Entry: reader.ReadEntry, Close: func() {}}, nil
	}
	return newPullCommand(
		stdout,
		stderr,
		exitCode,
		sessions,
		remotes,
		func(context.Context, *urfave.Command, pushSession) (service.PublishedVault, error) {
			return service.PublishedVault{Vault: fixture.binding.Vault}, nil
		},
		productionPullApplySourcesFactory(os.Getenv, settings),
		pushTestDIDs(pullTestDID),
		os.Getenv,
	)
}

func TestPullAppliesPublishedSettingsBesideFiles(t *testing.T) {
	fixture := newPullTestFixture(t)
	fixture.configure(t, config.Review)
	target := fixtureSettingsTarget(t)
	snapshot, err := service.FileConfigPort{Paths: fixture.paths}.Snapshot(t.Context())
	require.NoError(t, err)
	_, err = service.FileConfigPort{Paths: fixture.paths}.Update(
		t.Context(), snapshot.Token,
		func(current config.Config) (config.Config, error) {
			current.Targets = append(current.Targets, target)
			return current, nil
		},
	)
	require.NoError(t, err)

	view, reader := pullTestMixedView(t, fixture, []publication.SnapshotSetting{
		pullTestPublishedSetting(t, "accent-color", &model.VariantValue{Type: "s", Text: "'blue'"}),
	})
	reader.mu.Lock()
	reader.view = view
	reader.mu.Unlock()
	backend := newPullTestSettingsBackend()

	var stdout, stderr bytes.Buffer
	code := 0
	command := newPullTestCommandWithSettings(
		t, fixture, &stdout, &stderr, &code, reader, pullTestSettingsPort{backend: backend},
	)
	code = runPullForTest(command, &code, "--did", pullTestDID, "--vault", pullTestVaultHex())
	require.Equal(t, 0, code, stderr.String())
	assert.Contains(t, stdout.String(), "pull: first-use")
	assert.Contains(t, stdout.String(), "apply: setting set desktop")
	token := pullTestConfirmation(t, stdout.String())

	stdout.Reset()
	stderr.Reset()
	code = 0
	command = newPullTestCommandWithSettings(
		t, fixture, &stdout, &stderr, &code, reader, pullTestSettingsPort{backend: backend},
	)
	code = runPullForTest(
		command, &code, "--did", pullTestDID, "--vault", pullTestVaultHex(), "--confirm", token,
	)
	require.Equal(t, 0, code, stderr.String())
	require.Len(t, backend.sets, 1, "the published setting was not written")
	assert.Contains(t, backend.sets[0], "accent-color")
	assert.Equal(t, []byte(pullTestBaseContent), fixtureReadFile(t, fixture.targetPath("init.lua")))

	inspection, err := publicationstate.Inspect(
		context.Background(), fixture.paths.PublicationStateDir(), fixture.binding,
	)
	require.NoError(t, err)
	assert.True(t, inspection.Present)
}

func fixtureReadFile(t *testing.T, path string) []byte {
	t.Helper()
	content, err := os.ReadFile(path)
	require.NoError(t, err)
	return content
}

func TestPullRefusesAPublishedSettingsTargetWithoutASettingsBackend(t *testing.T) {
	fixture := newPullTestFixture(t)
	fixture.configure(t, config.Review)
	target := fixtureSettingsTarget(t)
	snapshot, err := service.FileConfigPort{Paths: fixture.paths}.Snapshot(t.Context())
	require.NoError(t, err)
	_, err = service.FileConfigPort{Paths: fixture.paths}.Update(
		t.Context(), snapshot.Token,
		func(current config.Config) (config.Config, error) {
			current.Targets = append(current.Targets, target)
			return current, nil
		},
	)
	require.NoError(t, err)

	view, reader := pullTestMixedView(t, fixture, []publication.SnapshotSetting{
		pullTestPublishedSetting(t, "accent-color", &model.VariantValue{Type: "s", Text: "'blue'"}),
	})
	reader.mu.Lock()
	reader.view = view
	reader.mu.Unlock()

	var stdout, stderr bytes.Buffer
	code := 0
	command := newPullTestCommandWithSettings(t, fixture, &stdout, &stderr, &code, reader, nil)
	code = runPullForTest(command, &code, "--did", pullTestDID, "--vault", pullTestVaultHex())
	assert.Equal(t, 3, code, stderr.String())
	assert.Contains(t, stderr.String(), "cannot apply settings")
	assert.NotContains(t, stdout.String(), "confirmation:", "a token was printed for a refused settings apply")
	_, statErr := os.Lstat(fixture.targetPath("init.lua"))
	require.ErrorIs(t, statErr, os.ErrNotExist, "a refused settings apply wrote local files")

	bindings, err := publicationstate.ReadBindingDirectories(fixture.paths.PublicationStateDir())
	require.NoError(t, err)
	assert.Empty(t, bindings)
}

func TestPullRefusesASettingsPlanWithoutCommittingTheAdoption(t *testing.T) {
	fixture := newPullTestFixture(t)
	fixture.configure(t, config.Review)
	view, reader := pullTestMixedView(t, fixture, []publication.SnapshotSetting{{
		SchemaID: "org.gnome.desktop.interface",
		Path:     "/org/gnome/desktop/interface/",
		Key:      "clock-format",
		State:    model.SettingPresent,
		Value:    &model.VariantValue{Type: "s", Text: "'24h'"},
	}})
	reader.mu.Lock()
	reader.view = view
	reader.mu.Unlock()
	backend := newPullTestSettingsBackend()

	var stdout, stderr bytes.Buffer
	code := 0
	command := newPullTestCommandWithSettings(
		t, fixture, &stdout, &stderr, &code, reader, pullTestSettingsPort{backend: backend},
	)
	code = runPullForTest(
		command, &code,
		"--did", pullTestDID, "--vault", pullTestVaultHex(), "--settings", "desktop=appearance",
	)
	require.Equal(t, 0, code, stderr.String())
	token := pullTestConfirmation(t, stdout.String())
	stored, err := config.Load(fixture.paths)
	require.NoError(t, err)
	_, found := stored.Target("desktop")
	assert.False(t, found, "the unconfirmed adoption wrote the target")

	stdout.Reset()
	stderr.Reset()
	code = 0
	command = newPullTestCommandWithSettings(
		t, fixture, &stdout, &stderr, &code, reader, pullTestSettingsPort{backend: backend},
	)
	code = runPullForTest(
		command, &code,
		"--did", pullTestDID, "--vault", pullTestVaultHex(), "--settings", "desktop=appearance",
		"--confirm", token,
	)
	require.Equal(t, 3, code, stdout.String())
	assert.Contains(t, stderr.String(), "the published settings cannot be applied")
	stored, err = config.Load(fixture.paths)
	require.NoError(t, err)
	_, found = stored.Target("desktop")
	assert.False(t, found, "a refused settings plan committed the adopted target anyway")
	assert.Empty(t, backend.sets, "a refused plan wrote settings")

	bindings, err := publicationstate.ReadBindingDirectories(fixture.paths.PublicationStateDir())
	require.NoError(t, err)
	assert.Empty(t, bindings, "a refused settings plan recorded a binding")
}

func TestPullRefusesASettingsAdoptionWithoutABackendBeforeAToken(t *testing.T) {
	fixture := newPullTestFixture(t)
	fixture.configure(t, config.Review)
	view, reader := pullTestMixedView(t, fixture, []publication.SnapshotSetting{
		pullTestPublishedSetting(t, "accent-color", &model.VariantValue{Type: "s", Text: "'blue'"}),
	})
	reader.mu.Lock()
	reader.view = view
	reader.mu.Unlock()

	var stdout, stderr bytes.Buffer
	code := 0
	command := newPullTestCommand(
		t, fixture, &stdout, &stderr, &code, pullTestSession(), nil, reader, nil,
	)
	code = runPullForTest(
		command, &code,
		"--did", pullTestDID, "--vault", pullTestVaultHex(), "--settings", "desktop=appearance",
	)
	require.Equal(t, 3, code, stdout.String())
	assert.Equal(
		t,
		"dottie: pull refused: target desktop is a settings target and this build cannot apply settings; nothing was changed\n",
		stderr.String(),
	)
	assert.NotContains(t, stdout.String(), "confirmation:")

	stored, err := config.Load(fixture.paths)
	require.NoError(t, err)
	_, found := stored.Target("desktop")
	assert.False(t, found, "a refused settings adoption saved the target")
}

func TestPullRefusesAPublishedSettingOnABackupOnlyTarget(t *testing.T) {
	fixture := newPullTestFixture(t)
	fixture.configure(t, config.Review)
	policy, err := config.ApprovedGNOMEPolicy([]string{"appearance"})
	require.NoError(t, err)
	snapshot, err := service.FileConfigPort{Paths: fixture.paths}.Snapshot(t.Context())
	require.NoError(t, err)
	_, err = service.FileConfigPort{Paths: fixture.paths}.Update(
		t.Context(), snapshot.Token,
		func(current config.Config) (config.Config, error) {
			current.Targets = append(current.Targets, config.Target{
				ID: "desktop", Source: model.SourceGNOME, Mode: config.BackupOnly, GNOMEPolicy: &policy,
			})
			return current, nil
		},
	)
	require.NoError(t, err)

	view, reader := pullTestMixedView(t, fixture, []publication.SnapshotSetting{
		pullTestPublishedSetting(t, "accent-color", &model.VariantValue{Type: "s", Text: "'blue'"}),
	})
	reader.mu.Lock()
	reader.view = view
	reader.mu.Unlock()
	backend := newPullTestSettingsBackend()

	var stdout, stderr bytes.Buffer
	code := 0
	command := newPullTestCommandWithSettings(
		t, fixture, &stdout, &stderr, &code, reader, pullTestSettingsPort{backend: backend},
	)
	code = runPullForTest(command, &code, "--did", pullTestDID, "--vault", pullTestVaultHex())
	require.Equal(t, 3, code, stdout.String())
	assert.Contains(t, stderr.String(), "the published settings cannot be applied; nothing was changed")
	assert.Empty(t, backend.sets, "a backup-only target wrote a setting")
	assert.NotContains(t, stdout.String(), "confirmation:")
}

func TestPullReportsASkippedSettingsTarget(t *testing.T) {
	fixture := newPullTestFixture(t)
	fixture.configure(t, config.Review)
	view, reader := pullTestMixedView(t, fixture, []publication.SnapshotSetting{
		pullTestPublishedSetting(t, "accent-color", &model.VariantValue{Type: "s", Text: "'blue'"}),
	})
	reader.mu.Lock()
	reader.view = view
	reader.mu.Unlock()

	var stdout, stderr bytes.Buffer
	code := 0
	command := newPullTestCommand(
		t, fixture, &stdout, &stderr, &code, pullTestSession(), nil, reader, nil,
	)
	code = runPullForTest(command, &code, "--did", pullTestDID, "--vault", pullTestVaultHex())
	require.Equal(t, 0, code, stderr.String())
	assert.Contains(t, stdout.String(), "skip: ")
	assert.Contains(t, stdout.String(), "settings target desktop is not configured")
}
