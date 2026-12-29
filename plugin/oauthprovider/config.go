// Package oauthprovider ports the parts of Better Auth's oauth-provider and
// cimd plugins that MCP clients use: the authorization code flow with PKCE,
// refresh tokens and revocation, for public clients known by their Client ID
// Metadata Document.
//
// Routes, table names, request and response bodies, error codes and defaults
// follow Better Auth. ADR 0023 lists what is left out and what differs.
package oauthprovider

import (
	"context"
	"errors"
	"fmt"
	"net/http"
	"net/url"
	"slices"
	"strings"
	"time"

	betterauth "github.com/eadwinCode/better-auth-go"
)

// Defaults of the matching Config fields.
const (
	DefaultCodeExpiresIn                = 10 * time.Minute
	DefaultAccessTokenExpiresIn         = time.Hour
	DefaultRefreshTokenExpiresIn        = 30 * 24 * time.Hour
	DefaultMetadataRevalidationInterval = time.Hour

	// scopeOfflineAccess asks for a refresh token.
	scopeOfflineAccess = "offline_access"
	minSecretBytes     = 32
)

// FlowContext describes a running authorization to the application's callbacks.
type FlowContext struct {
	Headers    http.Header
	User       betterauth.User
	Session    betterauth.Session
	ClientID   string
	ClientName string
	Resources  []string
	Scopes     []string
	// Consenting is true only while the user's Allow is handled. Better Auth
	// has no such flag; it lets ConsentReferenceID store something once.
	Consenting bool
	// Data is the "data" object of the consent request, unchecked. Go only.
	Data map[string]any
}

// Signup adds registration steps, and names the page for prompt=create.
type Signup struct {
	// Page defaults to Config.LoginPage.
	Page string
	// ShouldRedirect returns the page the signed-in user must finish first,
	// such as one that verifies the email, or "" to go on.
	ShouldRedirect func(context.Context, FlowContext) (string, error)
}

// SelectAccount turns on account selection and prompt=select_account.
type SelectAccount struct {
	// Page defaults to Config.LoginPage.
	Page string
	// ShouldRedirect reports whether the user must choose an account first.
	ShouldRedirect func(context.Context, FlowContext) (bool, error)
}

// PostLogin adds a choice between sign-in and consent, such as a team.
type PostLogin struct {
	Page string
	// ShouldRedirect reports whether Page must be shown first. It may be nil.
	ShouldRedirect func(context.Context, FlowContext) (bool, error)
	// ConsentReferenceID returns a value to store with the consent and every
	// token made from it. An error stops the flow; return a betterauth.Error
	// to choose the message. It may be nil.
	ConsentReferenceID func(context.Context, FlowContext) (string, error)
}

// RateLimit is the number of requests one address may make in a window.
type RateLimit struct {
	Window   time.Duration
	Max      int
	Disabled bool
}

// RateLimits changes the default limits. A zero value keeps the default.
type RateLimits struct {
	Authorize RateLimit // 30 a minute
	// Token is 20 a minute. A hosted AI app sends the requests of all its
	// users from a few addresses, so consider raising or disabling it.
	Token  RateLimit
	Revoke RateLimit // 30 a minute
}

// RevokeReason says why the plugin itself deleted or revoked tokens.
type RevokeReason string

const (
	// RevokeRefreshReuse means a rotated or revoked refresh token came back.
	// Every token of that user and client is gone.
	RevokeRefreshReuse RevokeReason = "refresh_token_reuse"
	// RevokeCodeReuse means a used authorization code came back. The tokens
	// made from that code are gone.
	RevokeCodeReuse RevokeReason = "code_reuse"
	// RevokeClient means the client gave its refresh token back.
	RevokeClient RevokeReason = "client_revoked"
)

// Revocation is passed to Config.OnTokensRevoked.
type Revocation struct {
	UserID   string
	ClientID string
	// ReferenceID is empty for RevokeRefreshReuse, which ends all of them.
	ReferenceID string
	Reason      RevokeReason
}

// Config is immutable after construction.
type Config struct {
	// Secret signs the query of the login and consent pages. At least 32
	// bytes, the same on every instance. Required.
	Secret []byte
	// LoginPage and ConsentPage are the application's pages: a path on this
	// site or an absolute URL. The signed request is added as the query.
	// Required.
	LoginPage   string
	ConsentPage string
	// ErrorURL shows a problem that must not be sent to the client, such as
	// an unknown client. Empty means a JSON error.
	ErrorURL string

	// Clients lists the client IDs that may connect. Each is the HTTPS
	// address of a Client ID Metadata Document. No other address is ever
	// fetched. Required.
	Clients []string
	// Resources lists the addresses tokens can be made for (RFC 8707).
	// Required.
	Resources []string
	// Scopes lists every scope a client may ask for. Include
	// "offline_access" to give out refresh tokens. Required.
	Scopes []string

	Signup        *Signup
	SelectAccount *SelectAccount
	PostLogin     *PostLogin
	// ValidateRedirectURI can accept or refuse a return address after the
	// built-in check. defaultResult is the result of that check.
	ValidateRedirectURI func(redirectURI string, registered []string, defaultResult bool) bool

	// Issuer names this server in metadata and answers. Empty means the
	// authentication base URL, such as "https://example.com/api/auth".
	Issuer string

	// Zero values below mean the matching default.

	// CodeExpiresIn is also how long the login and consent pages stay usable.
	CodeExpiresIn         time.Duration
	AccessTokenExpiresIn  time.Duration
	RefreshTokenExpiresIn time.Duration
	// RefreshTokenReuseInterval lets a client that lost our answer send the
	// same refresh token again and get the same answer. Zero, the default,
	// treats every reuse as theft.
	RefreshTokenReuseInterval time.Duration
	// MetadataRevalidationInterval is the longest a client document is used
	// without asking for it again. The site's cache headers can shorten it.
	MetadataRevalidationInterval time.Duration
	RateLimits                   RateLimits

	// OnTokensRevoked runs when the plugin ends access by itself. It does not
	// run for Manager calls. Go only.
	OnTokensRevoked func(context.Context, Revocation)

	// HTTPClient fetches client documents. Redirects are always refused. Nil
	// means a client with a five second timeout.
	HTTPClient *http.Client
	// Clock is used by Manager methods and the client document cache. HTTP
	// endpoints use the server's clock. Nil means the system clock.
	Clock betterauth.Clock
}

type systemClock struct{}

func (systemClock) Now() time.Time { return time.Now().UTC() }

func normalizeConfig(config Config) (Config, error) {
	config.Secret = slices.Clone(config.Secret)
	config.Clients = slices.Clone(config.Clients)
	config.Resources = slices.Clone(config.Resources)
	config.Scopes = slices.Clone(config.Scopes)
	if len(config.Secret) < minSecretBytes {
		return Config{}, fmt.Errorf("oauthprovider: Secret must have at least %d bytes", minSecretBytes)
	}
	if len(config.Clients) == 0 || len(config.Resources) == 0 || len(config.Scopes) == 0 {
		return Config{}, errors.New("oauthprovider: Clients, Resources and Scopes are required")
	}
	for _, client := range config.Clients {
		if err := validateClientID(client); err != nil {
			return Config{}, fmt.Errorf("oauthprovider: client %q: %w", client, err)
		}
	}
	for _, resource := range config.Resources {
		if !validResource(resource) {
			return Config{}, fmt.Errorf("oauthprovider: resource %q must be an absolute URI without a fragment", resource)
		}
	}
	for _, scope := range config.Scopes {
		if !validScope(scope) {
			return Config{}, fmt.Errorf("oauthprovider: invalid scope %q", scope)
		}
		if scope == "openid" {
			return Config{}, errors.New("oauthprovider: OpenID Connect is not supported")
		}
	}
	if err := normalizePages(&config); err != nil {
		return Config{}, err
	}
	if config.Issuer != "" {
		parsed, err := url.Parse(config.Issuer)
		if err != nil || parsed.Scheme != "https" || parsed.Host == "" || parsed.User != nil ||
			strings.ContainsAny(config.Issuer, "?#") {
			return Config{}, errors.New("oauthprovider: Issuer must be an https URL without a query or fragment")
		}
		config.Issuer = strings.TrimSuffix(config.Issuer, "/")
	}
	if config.RefreshTokenReuseInterval < 0 {
		return Config{}, errors.New("oauthprovider: RefreshTokenReuseInterval must not be negative")
	}
	for _, duration := range []struct {
		name     string
		value    *time.Duration
		fallback time.Duration
	}{
		{"CodeExpiresIn", &config.CodeExpiresIn, DefaultCodeExpiresIn},
		{"AccessTokenExpiresIn", &config.AccessTokenExpiresIn, DefaultAccessTokenExpiresIn},
		{"RefreshTokenExpiresIn", &config.RefreshTokenExpiresIn, DefaultRefreshTokenExpiresIn},
		{"MetadataRevalidationInterval", &config.MetadataRevalidationInterval, DefaultMetadataRevalidationInterval},
	} {
		if *duration.value == 0 {
			*duration.value = duration.fallback
		}
		if *duration.value < time.Second {
			return Config{}, fmt.Errorf("oauthprovider: %s must be at least one second", duration.name)
		}
	}
	for _, limit := range []struct {
		value *RateLimit
		max   int
	}{{&config.RateLimits.Authorize, 30}, {&config.RateLimits.Token, 20}, {&config.RateLimits.Revoke, 30}} {
		if limit.value.Window < 0 || limit.value.Max < 0 {
			return Config{}, errors.New("oauthprovider: rate limits must not be negative")
		}
		if limit.value.Window == 0 {
			limit.value.Window = time.Minute
		}
		if limit.value.Max == 0 {
			limit.value.Max = limit.max
		}
	}
	if config.Clock == nil {
		config.Clock = systemClock{}
	}
	return config, nil
}

func normalizePages(config *Config) error {
	if config.Signup != nil {
		signup := *config.Signup
		if signup.Page == "" {
			signup.Page = config.LoginPage
		}
		config.Signup = &signup
	}
	if config.SelectAccount != nil {
		selectAccount := *config.SelectAccount
		if selectAccount.Page == "" {
			selectAccount.Page = config.LoginPage
		}
		config.SelectAccount = &selectAccount
	}
	if config.PostLogin != nil {
		postLogin := *config.PostLogin
		if postLogin.ShouldRedirect != nil && !validPage(postLogin.Page) {
			return errors.New("oauthprovider: PostLogin.Page is required with PostLogin.ShouldRedirect")
		}
		config.PostLogin = &postLogin
	}
	if !validPage(config.LoginPage) || !validPage(config.ConsentPage) ||
		(config.ErrorURL != "" && !validPage(config.ErrorURL)) ||
		(config.Signup != nil && !validPage(config.Signup.Page)) ||
		(config.SelectAccount != nil && !validPage(config.SelectAccount.Page)) {
		return errors.New("oauthprovider: pages must be a path on this site or an https URL; LoginPage and ConsentPage are required")
	}
	return nil
}

// validPage accepts "/path" and absolute URLs, and http only for this machine.
func validPage(page string) bool {
	parsed, err := url.Parse(page)
	if err != nil || strings.ContainsAny(page, "#\\") {
		return false
	}
	if parsed.Host == "" {
		return parsed.Scheme == "" && strings.HasPrefix(page, "/") && !strings.HasPrefix(page, "//")
	}
	return parsed.Scheme == "https" || (parsed.Scheme == "http" && loopbackHost(parsed.Hostname()))
}

func validResource(resource string) bool {
	parsed, err := url.Parse(resource)
	if err != nil || strings.Contains(resource, "#") {
		return false
	}
	switch parsed.Scheme {
	case "", "javascript", "data", "vbscript":
		return false
	}
	return parsed.Host != "" || parsed.Opaque != "" || parsed.Path != ""
}

// validScope accepts the characters RFC 6749 allows in one scope.
func validScope(scope string) bool {
	return scope != "" && !strings.ContainsFunc(scope, func(char rune) bool {
		return char <= 0x20 || char > 0x7e || char == '"' || char == '\\'
	})
}
