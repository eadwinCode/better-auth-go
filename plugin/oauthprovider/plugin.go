package oauthprovider

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"slices"
	"strings"
	"sync/atomic"
	"time"

	betterauth "github.com/eadwinCode/better-auth-go"
)

const (
	// PluginID names the plugin.
	PluginID = "oauth-provider"

	pathAuthorize = "/oauth2/authorize"
	pathConsent   = "/oauth2/consent"
	pathToken     = "/oauth2/token"
	pathRevoke    = "/oauth2/revoke"
)

// ErrInvalidToken means an access token is unknown, expired or ended, was made
// for another resource, or belongs to a user who may no longer sign in.
var ErrInvalidToken = errors.New("oauthprovider: invalid access token")

type runtime struct {
	config  Config
	clients *clientDirectory
	server  atomic.Pointer[serverAddress]
}

// serverAddress is known once the plugin is part of a server.
type serverAddress struct {
	baseURL string
	issuer  string
}

// Manager exposes the plugin descriptor and the server-only API. Use one
// Manager for one server.
//
// Methods that take a database need the server's adapter set up the way the
// server does it with Server.Schema: first WithSchema, if the adapter has it
// (SQL adapters do), then betterauth.WrapDatabaseAdapter.
type Manager struct {
	runtime *runtime
}

// NewManager validates the configuration.
func NewManager(config Config) (*Manager, error) {
	normalized, err := normalizeConfig(config)
	if err != nil {
		return nil, err
	}
	return &Manager{runtime: &runtime{
		config: normalized, clients: newClientDirectory(normalized),
	}}, nil
}

// Plugin returns the immutable server plugin descriptor.
func (manager *Manager) Plugin() betterauth.Plugin {
	instance := manager.runtime
	page := []betterauth.RequestHook{betterauth.SessionMiddleware, betterauth.CSRFMiddleware}
	boolean := betterauth.FieldValidation{Kind: betterauth.ValidationBoolean}
	return betterauth.Plugin{
		ID:         PluginID,
		Schema:     providerSchema(),
		Init:       instance.init,
		OnRequest:  instance.takeSignedQuery,
		OnResponse: instance.resumeAfterSignIn,
		Endpoints: []betterauth.PluginEndpoint{
			{
				Name: "oauth2Authorize", Path: pathAuthorize,
				Method: http.MethodGet, Handler: instance.authorize,
			},
			{
				// The client's own site posts this form, as it would link here.
				Name: "oauth2AuthorizePost", Path: pathAuthorize,
				Method: http.MethodPost, SkipOriginCheck: true, Handler: instance.authorize,
			},
			{
				Name: "getOAuthClientPublic", Path: "/oauth2/public-client",
				Method: http.MethodGet, Use: []betterauth.RequestHook{betterauth.SessionMiddleware},
				QueryValidator: betterauth.ObjectValidator{Fields: map[string]betterauth.FieldValidation{
					"client_id": {Kind: betterauth.ValidationString, Required: true, MinLength: 1},
				}},
				Handler: instance.publicClient,
			},
			{
				Name: "oauth2Consent", Path: pathConsent,
				Method: http.MethodPost, Use: page,
				BodyValidator: betterauth.ObjectValidator{Fields: map[string]betterauth.FieldValidation{
					"accept": {Kind: betterauth.ValidationBoolean, Required: true},
					"scope":  {Kind: betterauth.ValidationString},
					"data":   {Kind: betterauth.ValidationObject, Nullable: true},
				}},
				Handler: instance.consent,
			},
			{
				Name: "oauth2Continue", Path: "/oauth2/continue",
				Method: http.MethodPost, Use: page,
				BodyValidator: betterauth.ObjectValidator{Fields: map[string]betterauth.FieldValidation{
					"selected": boolean, "created": boolean, "postLogin": boolean,
				}},
				Handler: instance.goOn,
			},
			// Clients call the next two from their own servers, with no cookie
			// and no Origin. The code or token in the body is the proof.
			{
				Name: "oauth2Token", Path: pathToken,
				Method: http.MethodPost, SkipOriginCheck: true, Handler: instance.token,
			},
			{
				Name: "oauth2Revoke", Path: pathRevoke,
				Method: http.MethodPost, SkipOriginCheck: true, Handler: instance.revoke,
			},
		},
		RateLimits: rateLimits(instance.config.RateLimits),
	}
}

func rateLimits(limits RateLimits) []betterauth.PluginRateLimitRule {
	var rules []betterauth.PluginRateLimitRule
	for path, limit := range map[string]RateLimit{
		pathAuthorize: limits.Authorize, pathToken: limits.Token, pathRevoke: limits.Revoke,
	} {
		if limit.Disabled {
			continue
		}
		rules = append(rules, betterauth.PluginRateLimitRule{
			Matcher: func(context *betterauth.HookContext) bool { return context.Path == path },
			Action:  PluginID + path, Window: limit.Window, Max: limit.Max,
		})
	}
	return rules
}

func (instance *runtime) init(context betterauth.PluginInitContext) (betterauth.PluginInitResult, error) {
	address := &serverAddress{baseURL: context.BaseURL, issuer: instance.config.Issuer}
	if address.issuer == "" {
		address.issuer = strings.TrimSuffix(context.BaseURL, "/")
	}
	if !instance.server.CompareAndSwap(nil, address) && *instance.server.Load() != *address {
		return betterauth.PluginInitResult{}, errors.New("oauthprovider: a Manager can serve only one server")
	}
	return betterauth.PluginInitResult{}, nil
}

// MetadataHandler serves the authorization server metadata (RFC 8414). The
// document lives outside the auth base path, so the application mounts it at
// "/.well-known/oauth-authorization-server" followed by the path of the
// issuer: with the default issuer that is
// "/.well-known/oauth-authorization-server/api/auth".
func (manager *Manager) MetadataHandler() http.Handler {
	return http.HandlerFunc(func(writer http.ResponseWriter, request *http.Request) {
		if request.Method != http.MethodGet && request.Method != http.MethodHead {
			writer.Header().Set("Allow", "GET, HEAD")
			http.Error(writer, "method not allowed", http.StatusMethodNotAllowed)
			return
		}
		address := manager.runtime.server.Load()
		if address == nil {
			http.Error(writer, "not ready", http.StatusServiceUnavailable)
			return
		}
		body, err := json.Marshal(map[string]any{
			"issuer":                                         address.issuer,
			"authorization_endpoint":                         address.baseURL + pathAuthorize,
			"token_endpoint":                                 address.baseURL + pathToken,
			"revocation_endpoint":                            address.baseURL + pathRevoke,
			"response_types_supported":                       []string{"code"},
			"response_modes_supported":                       []string{"query"},
			"grant_types_supported":                          []string{grantTypeCode, grantTypeRefresh},
			"code_challenge_methods_supported":               []string{"S256"},
			"token_endpoint_auth_methods_supported":          []string{"none"},
			"revocation_endpoint_auth_methods_supported":     []string{"none"},
			"scopes_supported":                               manager.runtime.config.Scopes,
			"client_id_metadata_document_supported":          true,
			"authorization_response_iss_parameter_supported": true,
		})
		if err != nil {
			http.Error(writer, "internal error", http.StatusInternalServerError)
			return
		}
		header := writer.Header()
		header.Set("Content-Type", "application/json")
		header.Set("Cache-Control", "public, max-age=15, stale-while-revalidate=15, stale-if-error=86400")
		header.Set("X-Content-Type-Options", "nosniff")
		header.Set("Access-Control-Allow-Origin", "*")
		_, _ = writer.Write(body)
	})
}

// AccessToken is a checked access token.
type AccessToken struct {
	ClientID    string
	ReferenceID string
	Resources   []string
	Scopes      []string
	ExpiresAt   time.Time
	// User holds the ID, email, name and email state only.
	User betterauth.User
}

// VerifyAccessToken checks a bearer token for one resource. It takes the place
// of Better Auth's introspection. It reads the database on every call, so a
// revoked token, an ended session or a disabled user stops at once.
// It returns ErrInvalidToken for a bad token and any other error when the
// check itself failed.
func (manager *Manager) VerifyAccessToken(
	ctx context.Context,
	database betterauth.DatabaseAdapter,
	token, resource string,
) (*AccessToken, error) {
	if token == "" || resource == "" {
		return nil, ErrInvalidToken
	}
	now := manager.runtime.config.Clock.Now().UTC()
	row, err := findOne(ctx, database, ModelAccessToken, betterauth.Eq("token", betterauth.HashToken(token)))
	if err != nil {
		return nil, err
	}
	if row == nil || !date(row, "expiresAt").After(now) || !date(row, "revoked").IsZero() ||
		!slices.Contains(texts(row, "resources"), resource) ||
		!manager.runtime.clients.allowed(text(row, "clientId")) {
		return nil, ErrInvalidToken
	}
	if sessionID := text(row, "sessionId"); sessionID != "" {
		active, err := sessionActive(ctx, database, sessionID, now)
		if err != nil {
			return nil, err
		}
		if !active {
			return nil, ErrInvalidToken
		}
	}
	user, err := findActiveUser(ctx, database, text(row, "userId"))
	if err != nil {
		return nil, err
	}
	if user == nil {
		return nil, ErrInvalidToken
	}
	return &AccessToken{
		ClientID: text(row, "clientId"), ReferenceID: text(row, "referenceId"),
		Resources: texts(row, "resources"), Scopes: texts(row, "scopes"),
		ExpiresAt: date(row, "expiresAt"), User: *user,
	}, nil
}

// Disconnect removes one consent and every token made from it. referenceID is
// the value ConsentReferenceID returned, or "". It is not an error when there
// is nothing to remove.
func (manager *Manager) Disconnect(
	ctx context.Context,
	database betterauth.DatabaseAdapter,
	userID, clientID, referenceID string,
) error {
	return disconnect(ctx, database, ownerWhere(userID, clientID, referenceID)...)
}

// DisconnectUser removes all consents and tokens of a user. Call it after a
// password reset (EmailPasswordConfig.OnPasswordReset): refresh tokens outlive
// the sessions a reset ends.
func (manager *Manager) DisconnectUser(
	ctx context.Context,
	database betterauth.DatabaseAdapter,
	userID string,
) error {
	return disconnect(ctx, database, betterauth.Eq("userId", userID))
}

func disconnect(ctx context.Context, database betterauth.DatabaseAdapter, where ...betterauth.Where) error {
	return database.Transaction(ctx, func(database betterauth.DatabaseAdapter) error {
		for _, model := range []string{ModelConsent, ModelAccessToken, ModelRefreshToken} {
			if _, err := deleteMany(ctx, database, model, where...); err != nil {
				return err
			}
		}
		return nil
	})
}

// DeleteExpired removes tokens that have run out. Nothing depends on it for
// safety; run it now and then to keep the tables small.
func (manager *Manager) DeleteExpired(ctx context.Context, database betterauth.DatabaseAdapter) error {
	now := manager.runtime.config.Clock.Now().UTC()
	for _, model := range []string{ModelAccessToken, ModelRefreshToken} {
		if _, err := deleteMany(ctx, database, model,
			betterauth.Where{Field: "expiresAt", Operator: betterauth.WhereLT, Value: now}); err != nil {
			return err
		}
	}
	return nil
}
