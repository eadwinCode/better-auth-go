package oauthprovider

import (
	"bytes"
	"context"
	"crypto/rand"
	"crypto/sha256"
	"database/sql"
	"encoding/base64"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	betterauth "github.com/eadwinCode/better-auth-go"
	"github.com/eadwinCode/better-auth-go/adapter/memory"
	mongoadapter "github.com/eadwinCode/better-auth-go/adapter/mongodb"
	postgresadapter "github.com/eadwinCode/better-auth-go/adapter/postgresql"
	sqliteadapter "github.com/eadwinCode/better-auth-go/adapter/sqlite"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/stdlib"
	"go.mongodb.org/mongo-driver/v2/mongo"
	"go.mongodb.org/mongo-driver/v2/mongo/options"
	_ "modernc.org/sqlite"
)

const (
	sessionCookie = "__Host-better_auth_session"
	csrfCookie    = "__Host-better_auth_csrf"
	testVerifier  = "a-verifier-that-is-long-enough-for-rfc-7636-abc"
	testResource  = "https://auth.example.com/mcp"
	otherResource = "https://auth.example.com/other"
	testIssuer    = "https://auth.example.com/api/auth"
	testScopes    = "sites:read forms:read offline_access"

	webClient    = "https://claude.ai/oauth/mcp-oauth-client-metadata"
	webRedirect  = "https://claude.ai/api/mcp/auth_callback"
	cliClient    = "https://claude.ai/oauth/claude-code-client-metadata"
	chatClient   = "https://chatgpt.com/oauth/client.json"
	chatRedirect = "https://chatgpt.com/connector_platform_oauth_redirect"
)

// The documents the real apps published on 2026-12-29.
var documents = map[string]string{
	webClient:  `{"client_id":"https://claude.ai/oauth/mcp-oauth-client-metadata","client_name":"Claude","client_uri":"https://claude.ai","redirect_uris":["https://claude.ai/api/mcp/auth_callback"],"grant_types":["authorization_code","refresh_token","urn:ietf:params:oauth:grant-type:jwt-bearer"],"response_types":["code"],"token_endpoint_auth_method":"none"}`,
	cliClient:  `{"client_id":"https://claude.ai/oauth/claude-code-client-metadata","client_name":"Claude Code","client_uri":"https://claude.ai","redirect_uris":["http://localhost/callback","http://127.0.0.1/callback"],"grant_types":["authorization_code","refresh_token"],"response_types":["code"],"application_type":"native","token_endpoint_auth_method":"none"}`,
	chatClient: `{"client_id":"https://chatgpt.com/oauth/client.json","client_uri":"https://chatgpt.com/","redirect_uris":["https://chatgpt.com/connector_platform_oauth_redirect"],"client_name":"ChatGPT","token_endpoint_auth_method":"private_key_jwt","token_endpoint_auth_methods_supported":["none","private_key_jwt"],"grant_types":["authorization_code","refresh_token"],"response_types":["code"],"token_endpoint_auth_signing_alg":"RS256","jwks_uri":"https://chatgpt.com/oauth/jwks.json"}`,
}

type movingClock struct {
	mu  sync.Mutex
	now time.Time
}

func (clock *movingClock) Now() time.Time {
	clock.mu.Lock()
	defer clock.mu.Unlock()
	return clock.now
}

func (clock *movingClock) advance(duration time.Duration) {
	clock.mu.Lock()
	defer clock.mu.Unlock()
	clock.now = clock.now.Add(duration)
}

type discardMailer struct{}

func (discardMailer) Send(context.Context, betterauth.Mail) error { return nil }

type denyImpersonation struct{}

func (denyImpersonation) CanImpersonate(context.Context, betterauth.User, betterauth.User) error {
	return betterauth.ErrNotFound
}

// documentSite answers for the clients' own sites.
type documentSite struct {
	mu      sync.Mutex
	fetches int
	answer  func(*http.Request) (*http.Response, error)
}

func (site *documentSite) RoundTrip(request *http.Request) (*http.Response, error) {
	site.mu.Lock()
	defer site.mu.Unlock()
	site.fetches++
	if site.answer != nil {
		return site.answer(request)
	}
	body, exists := documents[request.URL.String()]
	if !exists {
		return nil, errors.New("unexpected fetch of " + request.URL.String())
	}
	return documentResponse(http.StatusOK, "application/json", body), nil
}

func (site *documentSite) set(answer func(*http.Request) (*http.Response, error)) {
	site.mu.Lock()
	defer site.mu.Unlock()
	site.answer = answer
}

func (site *documentSite) count() int {
	site.mu.Lock()
	defer site.mu.Unlock()
	return site.fetches
}

func documentResponse(status int, contentType, body string) *http.Response {
	return &http.Response{
		StatusCode: status, Header: http.Header{"Content-Type": {contentType}},
		Body: io.NopCloser(strings.NewReader(body)),
	}
}

type testServer struct {
	t        *testing.T
	handler  http.Handler
	database betterauth.DatabaseAdapter
	clock    *movingClock
	manager  *Manager
	site     *documentSite
	mu       sync.Mutex
	revoked  []RevokeReason
}

type user struct {
	id      string
	session *http.Cookie
	csrf    *http.Cookie
}

func testConfig(server *testServer) Config {
	return Config{
		Secret:      bytes.Repeat([]byte("s"), minSecretBytes),
		LoginPage:   "/login",
		ConsentPage: "/connect",
		Clients:     []string{webClient, cliClient, chatClient},
		Resources:   []string{testResource, otherResource},
		Scopes:      []string{"sites:read", "forms:read", "sites:build", "offline_access"},
		RateLimits: RateLimits{
			Authorize: RateLimit{Disabled: true}, Token: RateLimit{Disabled: true}, Revoke: RateLimit{Disabled: true},
		},
		OnTokensRevoked: func(_ context.Context, revocation Revocation) {
			server.mu.Lock()
			defer server.mu.Unlock()
			server.revoked = append(server.revoked, revocation.Reason)
		},
		HTTPClient: &http.Client{Transport: server.site},
		Clock:      server.clock,
	}
}

func newTestServer(t *testing.T, configure ...func(*Config)) *testServer {
	t.Helper()
	return newTestServerOn(t, memory.New(), configure...)
}

func newTestServerOn(t *testing.T, database betterauth.DatabaseAdapter, configure ...func(*Config)) *testServer {
	t.Helper()
	return newTestServerWith(t, database, func(*betterauth.Config) {}, configure...)
}

func newTestServerWith(
	t *testing.T,
	database betterauth.DatabaseAdapter,
	configureServer func(*betterauth.Config),
	configure ...func(*Config),
) *testServer {
	t.Helper()
	server := &testServer{
		t: t, site: &documentSite{},
		clock: &movingClock{now: time.Date(2026, 12, 29, 9, 0, 0, 0, time.UTC)},
	}
	config := testConfig(server)
	for _, apply := range configure {
		apply(&config)
	}
	manager, err := NewManager(config)
	if err != nil {
		t.Fatal(err)
	}
	serverConfig := betterauth.Config{
		PublicURL:      "https://auth.example.com",
		TrustedOrigins: []string{"https://app.example.com"},
		Database:       database, Clock: server.clock, Mailer: discardMailer{},
		ImpersonationAuthorizer: denyImpersonation{},
		Plugins:                 []betterauth.Plugin{manager.Plugin()},
	}
	configureServer(&serverConfig)
	auth, err := betterauth.New(serverConfig)
	if err != nil {
		t.Fatal(err)
	}
	if indexer, ok := database.(interface {
		EnsureIndexes(context.Context, betterauth.Schema) error
	}); ok {
		if err := indexer.EnsureIndexes(t.Context(), auth.Schema()); err != nil {
			t.Fatal(err)
		}
	}
	if migrator, ok := database.(interface {
		Migrate(context.Context, betterauth.Schema) error
	}); ok {
		if err := migrator.Migrate(t.Context(), auth.Schema()); err != nil {
			t.Fatal(err)
		}
	}
	if configurable, ok := database.(betterauth.SchemaConfigurableAdapter); ok {
		if database, err = configurable.WithSchema(auth.Schema()); err != nil {
			t.Fatal(err)
		}
	}
	server.database, err = betterauth.WrapDatabaseAdapter(database, auth.Schema())
	if err != nil {
		t.Fatal(err)
	}
	server.handler, server.manager = auth.Handler(), manager
	return server
}

func newSQLite(t *testing.T) betterauth.DatabaseAdapter {
	t.Helper()
	database, err := sql.Open("sqlite", "file:"+filepath.Join(t.TempDir(), "oauth.db"))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = database.Close() })
	adapter, err := sqliteadapter.New(database)
	if err != nil {
		t.Fatal(err)
	}
	return adapter
}

// newMongo needs a replica set in MONGODB_URI, because the plugin uses
// transactions.
func newMongo(t *testing.T) betterauth.DatabaseAdapter {
	t.Helper()
	uri := os.Getenv("MONGODB_URI")
	if uri == "" {
		t.Skip("MONGODB_URI is not set")
	}
	client, err := mongo.Connect(options.Client().ApplyURI(uri))
	if err != nil {
		t.Fatal(err)
	}
	database := client.Database("oauth_provider_" + strings.ReplaceAll(time.Now().UTC().Format("150405.000000000"), ".", "_"))
	t.Cleanup(func() {
		_ = database.Drop(context.Background())
		_ = client.Disconnect(context.Background())
	})
	adapter, err := mongoadapter.New(mongoadapter.Config{Database: database})
	if err != nil {
		t.Fatal(err)
	}
	return adapter
}

// newPostgres gives each test its own PostgreSQL schema in POSTGRES_DSN.
func newPostgres(t *testing.T) betterauth.DatabaseAdapter {
	t.Helper()
	dsn := os.Getenv("POSTGRES_DSN")
	if dsn == "" {
		t.Skip("POSTGRES_DSN is not set")
	}
	config, err := pgx.ParseConfig(dsn)
	if err != nil {
		t.Fatal(err)
	}
	name := "oauth_provider_" + strings.ToLower(rand.Text())
	config.RuntimeParams["search_path"] = name
	database := stdlib.OpenDB(*config)
	database.SetMaxOpenConns(16)
	if _, err := database.ExecContext(t.Context(), `CREATE SCHEMA "`+name+`"`); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		_, _ = database.ExecContext(context.Background(), `DROP SCHEMA "`+name+`" CASCADE`)
		_ = database.Close()
	})
	adapter, err := postgresadapter.New(database)
	if err != nil {
		t.Fatal(err)
	}
	return adapter
}

// databases are the adapters the main tests run on.
var databases = map[string]func(*testing.T) betterauth.DatabaseAdapter{
	"memory":     func(*testing.T) betterauth.DatabaseAdapter { return memory.New() },
	"sqlite":     newSQLite,
	"postgresql": newPostgres,
	"mongodb":    newMongo,
}

func (server *testServer) send(request *http.Request) *httptest.ResponseRecorder {
	recorder := httptest.NewRecorder()
	server.handler.ServeHTTP(recorder, request)
	return recorder
}

func (server *testServer) json(method, path string, body any, as *user) *httptest.ResponseRecorder {
	server.t.Helper()
	payload, err := json.Marshal(body)
	if err != nil {
		server.t.Fatal(err)
	}
	if body == nil {
		payload = nil
	}
	request := httptest.NewRequest(method, "https://auth.example.com/api/auth"+path, bytes.NewReader(payload))
	request.Header.Set("Origin", "https://app.example.com")
	request.Header.Set("Content-Type", "application/json")
	if as != nil {
		request.AddCookie(as.session)
		request.AddCookie(as.csrf)
		request.Header.Set("X-CSRF-Token", as.csrf.Value)
	}
	return server.send(request)
}

// form posts the way an AI app's own server does: no cookie, no Origin.
func (server *testServer) form(path string, values url.Values) *httptest.ResponseRecorder {
	request := httptest.NewRequest(http.MethodPost, "https://auth.example.com/api/auth"+path,
		strings.NewReader(values.Encode()))
	request.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	return server.send(request)
}

const testPassword = "Correct-Horse-123!"

func (server *testServer) signUp(email string) *user {
	server.t.Helper()
	response := server.json(http.MethodPost, "/sign-up/email", map[string]any{
		"email": email, "password": testPassword, "name": "Ada",
	}, nil)
	if response.Code != http.StatusOK {
		server.t.Fatalf("sign-up status=%d body=%s", response.Code, response.Body)
	}
	created := cookiesOf(response)
	created.id, _ = decode(server.t, response)["user"].(map[string]any)["id"].(string)
	return created
}

// cookiesOf returns the signed-in user of a response.
func cookiesOf(response *httptest.ResponseRecorder) *user {
	created := &user{}
	for _, cookie := range response.Result().Cookies() {
		switch cookie.Name {
		case sessionCookie:
			created.session = cookie
		case csrfCookie:
			created.csrf = cookie
		}
	}
	return created
}

func (server *testServer) update(model, field, value string, update betterauth.Record) {
	server.t.Helper()
	if _, err := server.database.Update(server.t.Context(), betterauth.UpdateQuery{
		Model: model, Where: []betterauth.Where{betterauth.Eq(field, value)}, Update: update,
	}); err != nil {
		server.t.Fatal(err)
	}
}

func authorizeQuery() url.Values {
	sum := sha256.Sum256([]byte(testVerifier))
	return url.Values{
		"response_type": {"code"}, "client_id": {webClient}, "redirect_uri": {webRedirect},
		"code_challenge":        {base64.RawURLEncoding.EncodeToString(sum[:])},
		"code_challenge_method": {"S256"}, "state": {"state-1"},
		"resource": {testResource}, "scope": {testScopes},
	}
}

func (server *testServer) authorize(query url.Values, as *user) *httptest.ResponseRecorder {
	request := httptest.NewRequest(http.MethodGet,
		"https://auth.example.com/api/auth/oauth2/authorize?"+query.Encode(), nil)
	if as != nil {
		request.AddCookie(as.session)
	}
	return server.send(request)
}

// open runs the authorize step and returns the signed query of the consent
// page.
func (server *testServer) open(query url.Values, as *user) string {
	server.t.Helper()
	return signedQueryOf(server.t, location(server.t, server.authorize(query, as)), "/connect")
}

func signedQueryOf(t *testing.T, target *url.URL, page string) string {
	t.Helper()
	if target.Path != page || target.Query().Get("sig") == "" {
		t.Fatalf("went to %s, want %s", target, page)
	}
	return target.RawQuery
}

// answer sends what the consent page sends. An empty scope means all of them.
func (server *testServer) answer(signed string, accept bool, scope string, as *user) *httptest.ResponseRecorder {
	server.t.Helper()
	body := map[string]any{"oauth_query": signed, "accept": accept}
	if scope != "" {
		body["scope"] = scope
	}
	return server.json(http.MethodPost, "/oauth2/consent", body, as)
}

// code runs everything up to the authorization code.
func (server *testServer) code(query url.Values, as *user) string {
	server.t.Helper()
	target := location(server.t, server.authorize(query, as))
	if target.Path == "/connect" {
		target = answerURL(server.t, server.answer(target.RawQuery, true, "", as))
	}
	code := target.Query().Get("code")
	if code == "" {
		server.t.Fatalf("no code in %s", target)
	}
	return code
}

func codeForm(code string) url.Values {
	return url.Values{
		"grant_type": {"authorization_code"}, "client_id": {webClient}, "code": {code},
		"redirect_uri": {webRedirect}, "code_verifier": {testVerifier}, "resource": {testResource},
	}
}

func refreshForm(token string) url.Values {
	return url.Values{
		"grant_type": {"refresh_token"}, "client_id": {webClient}, "refresh_token": {token},
	}
}

func (server *testServer) tokens(form url.Values) tokenResponse {
	server.t.Helper()
	response := server.form("/oauth2/token", form)
	if response.Code != http.StatusOK {
		server.t.Fatalf("token status=%d body=%s", response.Code, response.Body)
	}
	var tokens tokenResponse
	if err := json.Unmarshal(response.Body.Bytes(), &tokens); err != nil {
		server.t.Fatal(err)
	}
	return tokens
}

func (server *testServer) connect(as *user) tokenResponse {
	server.t.Helper()
	return server.tokens(codeForm(server.code(authorizeQuery(), as)))
}

func (server *testServer) verify(token string) (*AccessToken, error) {
	return server.manager.VerifyAccessToken(server.t.Context(), server.database, token, testResource)
}

func (server *testServer) mustWork(token string) *AccessToken {
	server.t.Helper()
	access, err := server.verify(token)
	if err != nil {
		server.t.Fatalf("access token should work: %v", err)
	}
	return access
}

func (server *testServer) mustNotWork(token string) {
	server.t.Helper()
	if _, err := server.verify(token); !errors.Is(err, ErrInvalidToken) {
		server.t.Fatalf("access token should be refused, got %v", err)
	}
}

func (server *testServer) revokedReasons() []RevokeReason {
	server.mu.Lock()
	defer server.mu.Unlock()
	return append([]RevokeReason{}, server.revoked...)
}

func location(t *testing.T, response *httptest.ResponseRecorder) *url.URL {
	t.Helper()
	if response.Code != http.StatusFound {
		t.Fatalf("status=%d body=%s", response.Code, response.Body)
	}
	target, err := url.Parse(response.Header().Get("Location"))
	if err != nil {
		t.Fatal(err)
	}
	return target
}

func answerURL(t *testing.T, response *httptest.ResponseRecorder) *url.URL {
	t.Helper()
	raw, _ := decode(t, response)["url"].(string)
	target, err := url.Parse(raw)
	if err != nil || raw == "" {
		t.Fatalf("no url in %s", response.Body)
	}
	return target
}

func encode(t *testing.T, body map[string]any) string {
	t.Helper()
	payload, err := json.Marshal(body)
	if err != nil {
		t.Fatal(err)
	}
	return string(payload)
}

func decode(t *testing.T, response *httptest.ResponseRecorder) map[string]any {
	t.Helper()
	var body map[string]any
	if err := json.Unmarshal(response.Body.Bytes(), &body); err != nil {
		t.Fatalf("decode %d %q: %v", response.Code, response.Body, err)
	}
	return body
}

func assertOAuthError(t *testing.T, response *httptest.ResponseRecorder, status int, code string) {
	t.Helper()
	if response.Code != status || decode(t, response)["error"] != code {
		t.Fatalf("status=%d body=%s, want %d %s", response.Code, response.Body, status, code)
	}
}
