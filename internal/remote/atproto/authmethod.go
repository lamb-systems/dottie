package atproto

import (
	"bytes"
	"context"
	"crypto/tls"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"strings"
	"time"

	"github.com/bluesky-social/indigo/atproto/atclient"
	"github.com/bluesky-social/indigo/atproto/syntax"
)

var (
	ErrAuthMethodConfiguration = errors.New("invalid DPoP auth method configuration")
	ErrAuthMethodHost          = errors.New("request is outside the bound PDS origin")
	ErrAuthMethodSession       = errors.New("DPoP session is unavailable")
	ErrAuthMethodTransport     = errors.New("DPoP resource request failed")
	ErrAuthMethodNonce         = errors.New("DPoP nonce challenge could not be retried")
	ErrAuthMethodToken         = errors.New("invalid-token challenge could not be retried")
	ErrAuthMethodRelocated     = errors.New("discovered PDS origin changed; reconstruct the auth method")
	ErrAuthMethodNonReplayable = errors.New("request body is not replayable")
)

type AuthStatusError struct {
	StatusCode int
	Err        error
}

func (e *AuthStatusError) Error() string {
	return fmt.Sprintf("authentication request returned HTTP %d", e.StatusCode)
}

func (e *AuthStatusError) Unwrap() error {
	return e.Err
}

func authStatusFromError(err error) int {
	if status, ok := errors.AsType[*AuthStatusError](err); ok {
		return status.StatusCode
	}
	return 0
}

type AuthMethodError struct {
	Kind error
	Err  error
}

func (e *AuthMethodError) Error() string {
	if e.Err == nil {
		return e.Kind.Error()
	}
	return e.Kind.Error() + ": " + e.Err.Error()
}

func (e *AuthMethodError) Unwrap() error {
	return errors.Join(e.Kind, e.Err)
}

type resourceAuthMethod struct {
	client   *Client
	handle   string
	identity Identity
	origin   string
	session  *Session
	mu       chan struct{}
}

func NewAuthMethod(client *Client, identity Identity, handle string, session *Session) (atclient.AuthMethod, error) {
	if client == nil || session == nil {
		return nil, authMethodError(ErrAuthMethodConfiguration, errors.New("client and session are required"))
	}
	normalizedHandle, err := normalizeHandle(handle)
	if err != nil {
		return nil, authMethodError(ErrAuthMethodConfiguration, err)
	}
	identityHandle, err := normalizeHandle(identity.Handle)
	if err != nil || identityHandle != normalizedHandle || !validDID(identity.DID) {
		return nil, authMethodError(ErrAuthMethodConfiguration, errors.New("handle or DID does not match discovery"))
	}
	if _, err := validateHTTPSURL(identity.Issuer); err != nil {
		return nil, authMethodError(ErrAuthMethodConfiguration, err)
	}
	if _, err := validateHTTPSURL(identity.TokenEndpoint); err != nil {
		return nil, authMethodError(ErrAuthMethodConfiguration, err)
	}
	origin, err := pdsHTTPSOrigin(identity.PDS)
	if err != nil {
		return nil, authMethodError(ErrAuthMethodConfiguration, err)
	}
	if err := session.Validate(); err != nil {
		return nil, authMethodError(ErrAuthMethodSession, err)
	}
	if session.DID != identity.DID || session.Issuer != identity.Issuer ||
		session.TokenEndpoint != identity.TokenEndpoint {
		return nil, authMethodError(
			ErrAuthMethodConfiguration,
			errors.New("session DID, issuer or token endpoint does not match discovery"),
		)
	}
	lock := make(chan struct{}, 1)
	lock <- struct{}{}
	return &resourceAuthMethod{
		client:   client,
		handle:   normalizedHandle,
		identity: identity,
		origin:   origin,
		session:  session,
		mu:       lock,
	}, nil
}

func (a *resourceAuthMethod) DoWithAuth(
	httpClient *http.Client,
	request *http.Request,
	_ syntax.NSID,
) (*http.Response, error) {
	if a == nil || a.client == nil || request == nil || request.URL == nil {
		return nil, authMethodError(ErrAuthMethodConfiguration, errors.New("auth method and request URL are required"))
	}
	if !requestMatchesOrigin(request, a.origin) {
		return nil, authMethodError(
			ErrAuthMethodHost,
			errors.New("only HTTPS requests to the discovered PDS origin are allowed"),
		)
	}
	if httpClient == nil {
		return nil, authMethodError(ErrAuthMethodConfiguration, errors.New("HTTP client is required"))
	}

	select {
	case <-a.mu:
	case <-request.Context().Done():
		return nil, authMethodError(ErrAuthMethodTransport, request.Context().Err())
	}
	defer func() { a.mu <- struct{}{} }()
	if err := a.validateSession(); err != nil {
		return nil, authMethodError(ErrAuthMethodSession, err)
	}
	if err := requireRegistryGrant(request.Context(), a.session); err != nil {
		return nil, authMethodError(ErrAuthMethodSession, err)
	}
	if a.session.AccessToken.Reveal() == "" {
		if err := a.refresh(request.Context()); err != nil {
			kind := ErrAuthMethodSession
			if errors.Is(err, ErrAuthMethodRelocated) {
				kind = ErrAuthMethodRelocated
			}
			return nil, authMethodError(kind, err)
		}
	}

	for attempt := range 2 {
		attemptRequest, err := authRequestForAttempt(request, attempt)
		if err != nil {
			return nil, authMethodError(ErrAuthMethodNonReplayable, err)
		}
		if attemptRequest.Header == nil {
			attemptRequest.Header = make(http.Header)
		}
		key, err := parsePrivateKey(a.session.DPoPPrivateKey)
		if err != nil {
			return nil, authMethodError(ErrAuthMethodSession, err)
		}
		token := a.session.AccessToken
		proof, err := a.client.dpopProof(key, attemptRequest.Method, attemptRequest.URL.String(), a.origin, token)
		if err != nil {
			return nil, authMethodError(ErrAuthMethodSession, err)
		}
		attemptRequest.Header.Set("Authorization", "DPoP "+token.Reveal())
		attemptRequest.Header.Set("DPoP", proof)
		response, err := httpClient.Do(attemptRequest)
		if err != nil {
			return nil, authMethodError(ErrAuthMethodTransport, safeTransportCause(err))
		}
		if response == nil {
			return nil, authMethodError(ErrAuthMethodTransport, errors.New("HTTP client returned an empty response"))
		}
		if response.StatusCode != http.StatusBadRequest && response.StatusCode != http.StatusUnauthorized {
			return response, nil
		}
		body, readErr := readAndRestoreAuthBody(response)
		if readErr != nil {
			_ = response.Body.Close()
			return nil, authMethodError(
				ErrAuthMethodTransport,
				&AuthStatusError{StatusCode: response.StatusCode, Err: safeTransportCause(readErr)},
			)
		}
		authSignal := strings.ToLower(response.Header.Get("WWW-Authenticate") + " " + string(body))
		if strings.Contains(authSignal, "use_dpop_nonce") && response.Header.Get("DPoP-Nonce") != "" {
			a.client.setNonce(a.origin, response.Header.Get("DPoP-Nonce"))
			if attempt != 0 {
				_ = response.Body.Close()
				return nil, authMethodError(
					ErrAuthMethodNonce,
					errors.New("nonce challenge persisted after the single retry"),
				)
			}
			if !authRequestReplayable(request) {
				_ = response.Body.Close()
				return nil, authMethodError(
					ErrAuthMethodNonReplayable,
					errors.New("nonce challenge requires a retry but request body has no GetBody"),
				)
			}
			_ = response.Body.Close()
			continue
		}
		if response.StatusCode == http.StatusUnauthorized && strings.Contains(authSignal, "invalid_token") {
			if attempt != 0 {
				_ = response.Body.Close()
				return nil, authMethodError(
					ErrAuthMethodToken,
					errors.New("invalid-token challenge persisted after the single retry"),
				)
			}
			if !authRequestReplayable(request) {
				_ = response.Body.Close()
				return nil, authMethodError(
					ErrAuthMethodNonReplayable,
					errors.New("invalid-token challenge requires a retry but request body has no GetBody"),
				)
			}
			_ = response.Body.Close()
			if err := a.refresh(request.Context()); err != nil {
				kind := ErrAuthMethodSession
				if errors.Is(err, ErrAuthMethodRelocated) {
					kind = ErrAuthMethodRelocated
				}
				return nil, authMethodError(kind, err)
			}
			continue
		}
		return response, nil
	}
	return nil, authMethodError(ErrAuthMethodTransport, errors.New("resource request exceeded the two-attempt limit"))
}

func (a *resourceAuthMethod) refresh(ctx context.Context) error {
	refreshed, identity, err := a.client.Refresh(ctx, a.handle, a.session)
	if err != nil {
		return err
	}
	origin, err := pdsHTTPSOrigin(identity.PDS)
	if err != nil || origin != a.origin {
		return ErrAuthMethodRelocated
	}
	*a.session = *refreshed
	a.identity = identity
	a.handle = identity.Handle
	if err := requireRegistryGrant(ctx, a.session); err != nil {
		return err
	}
	if a.session.AccessToken.Reveal() == "" {
		return ErrSessionUnavailable
	}
	return a.validateSession()
}

func (a *resourceAuthMethod) validateSession() error {
	if err := a.session.Validate(); err != nil {
		return err
	}
	if a.session.DID != a.identity.DID || a.session.Issuer != a.identity.Issuer ||
		a.session.TokenEndpoint != a.identity.TokenEndpoint {
		return errors.New("session DID, issuer or token endpoint changed after auth method construction")
	}
	return nil
}

func authMethodError(kind, err error) error {
	return &AuthMethodError{Kind: kind, Err: err}
}

func pdsHTTPSOrigin(value string) (string, error) {
	validated, err := validateHTTPSURL(value)
	if err != nil {
		return "", err
	}
	parsed, err := url.Parse(validated)
	if err != nil || parsed.Host == "" || parsed.User != nil {
		return "", errors.New("invalid discovered PDS origin")
	}
	return "https://" + strings.ToLower(parsed.Host), nil
}

func requestMatchesOrigin(request *http.Request, origin string) bool {
	if request.URL == nil || request.URL.Scheme != "https" || request.URL.Host == "" || request.URL.User != nil {
		return false
	}
	if "https://"+strings.ToLower(request.URL.Host) != origin {
		return false
	}
	return request.Host == "" || strings.EqualFold(request.Host, request.URL.Host)
}

func authRequestReplayable(request *http.Request) bool {
	return request.Body == nil || request.Body == http.NoBody || request.GetBody != nil
}

func authRequestForAttempt(request *http.Request, attempt int) (*http.Request, error) {
	cloned := request.Clone(request.Context())
	cloned.Header = request.Header.Clone()
	if request.Body == nil || request.Body == http.NoBody {
		cloned.Body = request.Body
		return cloned, nil
	}
	if attempt == 0 {
		cloned.Body = request.Body
		return cloned, nil
	}
	if request.GetBody == nil {
		return nil, errors.New("request body cannot be replayed")
	}
	body, err := request.GetBody()
	if err != nil {
		return nil, fmt.Errorf("reopen request body: %w", err)
	}
	cloned.Body = body
	return cloned, nil
}

type restoredAuthBody struct {
	io.Reader
	io.Closer
}

func readAndRestoreAuthBody(response *http.Response) ([]byte, error) {
	original := response.Body
	if original == nil {
		response.Body = http.NoBody
		return nil, nil
	}
	body, err := io.ReadAll(io.LimitReader(original, 4096))
	response.Body = restoredAuthBody{Reader: io.MultiReader(bytes.NewReader(body), original), Closer: original}
	return body, err
}

func NewSessionAPIClient(
	client *Client,
	identity Identity,
	handle string,
	session *Session,
) (*atclient.APIClient, error) {
	return newSessionAPIClient(client, identity, handle, session, nil)
}

func newSessionAPIClient(
	client *Client,
	identity Identity,
	handle string,
	session *Session,
	roundTripper http.RoundTripper,
) (*atclient.APIClient, error) {
	origin, err := pdsHTTPSOrigin(identity.PDS)
	if err != nil {
		return nil, authMethodError(ErrAuthMethodConfiguration, err)
	}
	auth, err := NewAuthMethod(client, identity, handle, session)
	if err != nil {
		return nil, err
	}
	if roundTripper == nil {
		defaultTransport, ok := http.DefaultTransport.(*http.Transport)
		if !ok {
			return nil, authMethodError(
				ErrAuthMethodConfiguration,
				errors.New("default HTTP transport cannot be safely cloned"),
			)
		}
		transport := defaultTransport.Clone()
		transport.DialContext = (&net.Dialer{Timeout: 5 * time.Second, KeepAlive: 30 * time.Second}).DialContext
		transport.TLSHandshakeTimeout = 5 * time.Second
		transport.ResponseHeaderTimeout = 10 * time.Second
		if transport.TLSClientConfig == nil {
			transport.TLSClientConfig = &tls.Config{}
		} else {
			transport.TLSClientConfig = transport.TLSClientConfig.Clone()
		}
		transport.TLSClientConfig.MinVersion = tls.VersionTLS12
		roundTripper = transport
	}
	api := atclient.NewAPIClient(origin)
	api.Auth = auth
	api.Client = &http.Client{
		Transport: originPinnedRoundTripper{origin: origin, next: roundTripper},
		Timeout:   30 * time.Second,
		CheckRedirect: func(_ *http.Request, _ []*http.Request) error {
			return http.ErrUseLastResponse
		},
	}
	return api, nil
}

type originPinnedRoundTripper struct {
	origin string
	next   http.RoundTripper
}

func (transport originPinnedRoundTripper) RoundTrip(request *http.Request) (*http.Response, error) {
	if transport.next == nil || request == nil || request.URL == nil ||
		!requestMatchesOrigin(request, transport.origin) {
		return nil, authMethodError(
			ErrAuthMethodHost,
			errors.New("only HTTPS requests to the discovered PDS origin are allowed"),
		)
	}
	return transport.next.RoundTrip(request)
}

type ATClientTransport struct {
	Client *atclient.APIClient
}

func NewATClientTransport(client *atclient.APIClient) *ATClientTransport {
	return &ATClientTransport{Client: client}
}

func (t *ATClientTransport) Do(
	ctx context.Context,
	method, endpoint string,
	query url.Values,
	body []byte,
	contentType string,
) (int, []byte, error) {
	request, err := t.request(method, endpoint, query, body, contentType)
	if err != nil {
		return 0, nil, err
	}
	response, err := t.Client.Do(ctx, request)
	if err != nil {
		return authStatusFromError(err), nil, err
	}
	if response == nil || response.Body == nil {
		return 0, nil, errors.New("XRPC client returned an empty response")
	}
	defer response.Body.Close()
	const maximum = 2 << 20
	encoded, err := io.ReadAll(io.LimitReader(response.Body, maximum+1))
	if err != nil {
		return response.StatusCode, nil, err
	}
	if len(encoded) > maximum {
		return response.StatusCode, nil, errors.New("XRPC response exceeds the JSON transport limit")
	}
	return response.StatusCode, encoded, nil
}

func (t *ATClientTransport) OpenStream(
	ctx context.Context,
	endpoint string,
	query url.Values,
) (int, io.ReadCloser, error) {
	request, err := t.request(http.MethodGet, endpoint, query, nil, "")
	if err != nil {
		return 0, nil, err
	}
	request.Headers.Set("Accept", "*/*")
	if endpoint == "com.atproto.sync.getRepo" {
		request.Headers.Set("Accept", "application/vnd.ipld.car")
	}
	response, err := t.Client.Do(ctx, request)
	if err != nil {
		return authStatusFromError(err), nil, err
	}
	if response == nil || response.Body == nil {
		return 0, nil, errors.New("XRPC client returned an empty response")
	}
	return response.StatusCode, response.Body, nil
}

func (t *ATClientTransport) request(
	method, endpoint string,
	query url.Values,
	body []byte,
	contentType string,
) (*atclient.APIRequest, error) {
	if t == nil || t.Client == nil {
		return nil, errors.New("AT Protocol API client is required")
	}
	nsid, err := syntax.ParseNSID(endpoint)
	if err != nil {
		return nil, errors.New("invalid XRPC endpoint")
	}
	var input io.Reader
	if body != nil {
		input = bytes.NewReader(body)
	}
	request := atclient.NewAPIRequest(method, nsid, input)
	request.QueryParams = cloneURLValues(query)
	request.Headers.Set("Accept", "application/json")
	if contentType != "" {
		request.Headers.Set("Content-Type", contentType)
	}
	return request, nil
}

func cloneURLValues(values url.Values) url.Values {
	if values == nil {
		return nil
	}
	cloned := make(url.Values, len(values))
	for key, entries := range values {
		cloned[key] = append([]string(nil), entries...)
	}
	return cloned
}
