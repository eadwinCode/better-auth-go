package oauthprovider

import (
	"context"
	"errors"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"
	"time"
)

func TestRealClientsConnect(t *testing.T) {
	t.Parallel()
	server := newTestServer(t)
	ada := server.signUp("ada@example.com")
	for client, redirectURI := range map[string]string{
		webClient: webRedirect, chatClient: chatRedirect, cliClient: "http://localhost:51234/callback",
	} {
		query := authorizeQuery()
		query.Set("client_id", client)
		query.Set("redirect_uri", redirectURI)
		form := codeForm(server.code(query, ada))
		form.Set("client_id", client)
		form.Set("redirect_uri", redirectURI)
		server.mustWork(server.tokens(form).AccessToken)
	}
}

func TestLoopbackRedirect(t *testing.T) {
	t.Parallel()
	cli, err := parseClient(cliClient, []byte(documents[cliClient]))
	if err != nil {
		t.Fatal(err)
	}
	for uri, want := range map[string]bool{
		"http://localhost/callback":                   true,
		"http://localhost:3000/callback":              true,
		"http://127.0.0.1:65000/callback":             true,
		"https://localhost:3000/callback":             false,
		"http://localhost:3000/other":                 false,
		"http://localhost:3000/callback?x=1":          false,
		"http://localhost:3000/callback#x":            false,
		"http://localhost:3000@evil.example/callback": false,
		"http://localhost.evil.example/callback":      false,
		"http://user@localhost/callback":              false,
		"http://[::1]:3000/callback":                  false,
		"http://127.0.0.2/callback":                   false, // The path matches, the host does not.
		"//localhost/callback":                        false,
	} {
		if cli.allowsRedirect(uri) != want {
			t.Errorf("%s: want %v", uri, want)
		}
	}
	web, err := parseClient(webClient, []byte(documents[webClient]))
	if err != nil {
		t.Fatal(err)
	}
	if web.allowsRedirect(strings.Replace(webRedirect, "claude.ai", "claude.ai:8443", 1)) {
		t.Error("a web address must not change its port")
	}
}

func TestClientDocumentRules(t *testing.T) {
	t.Parallel()
	good := `"client_id":"` + webClient + `","client_name":"Claude","redirect_uris":["` + webRedirect + `"]`
	if _, err := parseClient(webClient, []byte("{"+good+"}")); err != nil {
		t.Fatalf("no auth method means none: %v", err)
	}
	for name, document := range map[string]string{
		"not JSON":        `<html>`,
		"other id":        strings.Replace("{"+good+"}", webClient, chatClient, 1),
		"secret":          `{` + good + `,"client_secret":"x"}`,
		"needs a key":     `{` + good + `,"token_endpoint_auth_method":"private_key_jwt"}`,
		"no name":         strings.Replace("{"+good+"}", `"Claude"`, `" "`, 1),
		"number name":     strings.Replace("{"+good+"}", `"Claude"`, `7`, 1),
		"one bad address": strings.Replace("{"+good+"}", `["`, `["javascript:alert(1)","`, 1),
		"other site":      `{` + good + `,"client_uri":"https://evil.example"}`,
		"private logo":    `{` + good + `,"logo_uri":"https://127.0.0.1/logo.png"}`,
		"server field":    `{` + good + `,"skip_consent":true}`,
		"no addresses":    `{"client_id":"` + webClient + `","client_name":"A"}`,
		"plain address":   strings.Replace("{"+good+"}", "https://claude.ai/api", "http://claude.ai/api", 1),
	} {
		if _, err := parseClient(webClient, []byte(document)); err == nil {
			t.Errorf("%s: document was accepted", name)
		}
	}
}

func TestClientDocumentCache(t *testing.T) {
	t.Parallel()
	server := newTestServer(t)
	ada := server.signUp("ada@example.com")
	server.open(authorizeQuery(), ada)
	server.open(authorizeQuery(), ada)
	if fetches := server.site.count(); fetches != 1 {
		t.Fatalf("fetches=%d", fetches)
	}

	// An old copy is not used while the site is down, and the site is not
	// asked on every request.
	server.site.set(func(*http.Request) (*http.Response, error) { return nil, errors.New("down") })
	server.clock.advance(DefaultMetadataRevalidationInterval)
	for range 3 {
		assertOAuthError(t, server.authorize(authorizeQuery(), ada), http.StatusBadRequest, "invalid_client")
	}
	if fetches := server.site.count(); fetches != 2 {
		t.Fatalf("a failing site was asked %d times", fetches-1)
	}

	// A site that hangs is not asked again by those who waited for it.
	server.clock.advance(clientRetryAfter)
	server.site.set(func(*http.Request) (*http.Response, error) {
		server.clock.advance(clientFetchTimeout)
		return nil, errors.New("timed out")
	})
	for range 3 {
		assertOAuthError(t, server.authorize(authorizeQuery(), ada), http.StatusBadRequest, "invalid_client")
	}
	if fetches := server.site.count(); fetches != 3 {
		t.Fatalf("a hanging site was asked %d times", fetches-2)
	}
	server.site.set(nil)
	server.clock.advance(clientRetryAfter)
	server.open(authorizeQuery(), ada)
}

func TestDocumentLifetime(t *testing.T) {
	t.Parallel()
	now := time.Date(2026, 12, 29, 9, 0, 0, 0, time.UTC)
	for name, test := range map[string]struct {
		header http.Header
		want   time.Duration
	}{
		"nothing said":   {http.Header{}, time.Hour},
		"no-store":       {http.Header{"Cache-Control": {"no-store"}}, 0},
		"no-cache":       {http.Header{"Cache-Control": {"max-age=60, No-Cache"}}, 0},
		"max-age":        {http.Header{"Cache-Control": {"public, max-age=60"}}, time.Minute},
		"shared first":   {http.Header{"Cache-Control": {"max-age=60, s-maxage=30"}}, 30 * time.Second},
		"already old":    {http.Header{"Cache-Control": {"max-age=60"}, "Age": {"45"}}, 15 * time.Second},
		"past its time":  {http.Header{"Cache-Control": {"max-age=60"}, "Age": {"90"}}, 0},
		"not a number":   {http.Header{"Cache-Control": {"max-age=soon"}}, 0},
		"said two times": {http.Header{"Cache-Control": {"max-age=60, max-age=90"}}, 0},
		"expires":        {http.Header{"Expires": {now.Add(time.Minute).Format(http.TimeFormat)}}, time.Minute},
		"varies on all":  {http.Header{"Vary": {"*"}, "Cache-Control": {"max-age=60"}}, 0},
	} {
		if got := documentLifetime(test.header, now, time.Hour); got != test.want {
			t.Errorf("%s: %s want %s", name, got, test.want)
		}
	}
}

func TestClientDocumentFetch(t *testing.T) {
	t.Parallel()
	for name, answer := range map[string]*http.Response{
		"redirect":  {StatusCode: http.StatusFound, Header: http.Header{"Location": {"https://evil.example/"}}, Body: http.NoBody},
		"HTML page": documentResponse(http.StatusOK, "text/html", documents[webClient]),
		"too large": documentResponse(http.StatusOK, "application/json", strings.Repeat(" ", clientMaxBytes+1)),
		"not found": documentResponse(http.StatusNotFound, "application/json", documents[webClient]),
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			server := newTestServer(t)
			server.site.set(func(*http.Request) (*http.Response, error) { return answer, nil })
			assertOAuthError(t, server.authorize(authorizeQuery(), nil), http.StatusBadRequest, "invalid_client")
			if fetches := server.site.count(); fetches != 1 {
				t.Fatalf("fetches=%d", fetches)
			}
		})
	}
}

func TestMetadata(t *testing.T) {
	t.Parallel()
	server := newTestServer(t)
	recorder := httptest.NewRecorder()
	server.manager.MetadataHandler().ServeHTTP(recorder,
		httptest.NewRequest(http.MethodGet, "https://auth.example.com/.well-known/oauth-authorization-server", nil))
	body := decode(t, recorder)
	for field, want := range map[string]any{
		"issuer":                                testIssuer,
		"authorization_endpoint":                "https://auth.example.com/api/auth/oauth2/authorize",
		"token_endpoint":                        "https://auth.example.com/api/auth/oauth2/token",
		"client_id_metadata_document_supported": true,
		"authorization_response_iss_parameter_supported": true,
	} {
		if body[field] != want {
			t.Errorf("%s=%v want %v", field, body[field], want)
		}
	}
	if methods, _ := body["code_challenge_methods_supported"].([]any); len(methods) != 1 || methods[0] != "S256" {
		t.Errorf("PKCE methods=%v", methods)
	}
}

func TestErrorPage(t *testing.T) {
	t.Parallel()
	server := newTestServer(t, func(config *Config) { config.ErrorURL = "/connect/error?from=oauth" })
	target := location(t, server.authorize(with(authorizeQuery(), "client_id", "https://evil.example/c"), nil))
	if target.Path != "/connect/error" || target.Query().Get("from") != "oauth" ||
		target.Query().Get("error") != "invalid_client" {
		t.Fatalf("location=%s", target)
	}
}

func TestConfigRules(t *testing.T) {
	t.Parallel()
	for name, change := range map[string]func(*Config){
		"no clients":       func(config *Config) { config.Clients = nil },
		"http client":      func(config *Config) { config.Clients = []string{"http://a.example/c"} },
		"client no path":   func(config *Config) { config.Clients = []string{"https://a.example"} },
		"client dots":      func(config *Config) { config.Clients = []string{"https://a.example/x/../c"} },
		"no resources":     func(config *Config) { config.Resources = nil },
		"resource path":    func(config *Config) { config.Resources = []string{"/mcp"} },
		"no scopes":        func(config *Config) { config.Scopes = nil },
		"scope with space": func(config *Config) { config.Scopes = []string{"a b"} },
		"OpenID scope":     func(config *Config) { config.Scopes = []string{"openid"} },
		"no login page":    func(config *Config) { config.LoginPage = "" },
		"no consent page":  func(config *Config) { config.ConsentPage = "" },
		"other-site page":  func(config *Config) { config.LoginPage = "//evil.example/login" },
		"short secret":     func(config *Config) { config.Secret = []byte("short") },
		"negative limit":   func(config *Config) { config.RateLimits.Token.Max = -1 },
		"negative reuse":   func(config *Config) { config.RefreshTokenReuseInterval = -time.Second },
		"no team page": func(config *Config) {
			config.PostLogin = &PostLogin{ShouldRedirect: func(context.Context, FlowContext) (bool, error) { return true, nil }}
		},
		"plain issuer":  func(config *Config) { config.Issuer = "http://a.example" },
		"negative time": func(config *Config) { config.CodeExpiresIn = -time.Second },
	} {
		config := testConfig(&testServer{site: &documentSite{}})
		change(&config)
		if _, err := NewManager(config); err == nil {
			t.Errorf("%s: accepted", name)
		}
	}
}

// A return address that passes must point at the listed host, whatever tricks
// the text holds.
func FuzzAllowsRedirect(f *testing.F) {
	for _, seed := range []string{
		webRedirect, "http://localhost:1/callback", "http://localhost:3000@evil.example/callback",
		"http://localhost%00.evil.example/callback", `http://localhost\@evil.example/callback`,
	} {
		f.Add(seed)
	}
	cli, err := parseClient(cliClient, []byte(documents[cliClient]))
	if err != nil {
		f.Fatal(err)
	}
	f.Fuzz(func(t *testing.T, uri string) {
		if !cli.allowsRedirect(uri) {
			return
		}
		parsed, err := url.Parse(uri)
		if err != nil || !loopbackHost(parsed.Hostname()) || parsed.Path != "/callback" ||
			parsed.User != nil || parsed.RawQuery != "" || parsed.Fragment != "" {
			t.Fatalf("accepted %q", uri)
		}
	})
}
