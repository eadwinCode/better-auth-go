package betterauth_test

import (
	"bytes"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"net/url"
	"slices"
	"strings"
	"testing"
	"time"

	betterauth "github.com/eadwinCode/better-auth-go"
	"github.com/eadwinCode/better-auth-go/plugin/oauthprovider"
)

const (
	oauthClientID    = "https://app.example.com/client.json"
	oauthRedirectURI = "https://app.example.com/callback"
	oauthCLIClientID = "https://cli.example.com/client.json"
	oauthResource    = "https://auth.example.com/mcp"
	oauthVerifier    = "a-verifier-that-is-long-enough-for-rfc-7636-abc"
	oauthPassword    = "Correct-Horse-123!"
)

// oauthDocuments answers like the oracle's fixed client documents.
type oauthDocuments struct{}

func (oauthDocuments) RoundTrip(request *http.Request) (*http.Response, error) {
	redirectURI := map[string]string{
		oauthClientID: oauthRedirectURI, oauthCLIClientID: "http://localhost/callback",
	}[request.URL.String()]
	if redirectURI == "" {
		return nil, fmt.Errorf("unexpected fetch of %s", request.URL)
	}
	body, err := json.Marshal(map[string]any{
		"client_id": request.URL.String(), "client_name": "Test App",
		"client_uri": "https://" + request.URL.Host, "redirect_uris": []string{redirectURI},
		"grant_types": []string{"authorization_code", "refresh_token"}, "response_types": []string{"code"},
		"token_endpoint_auth_method": "none",
	})
	return &http.Response{
		StatusCode: http.StatusOK, Header: http.Header{"Content-Type": {"application/json"}},
		Body: io.NopCloser(bytes.NewReader(body)),
	}, err
}

// oauthSide is one of the two implementations. Every test runs the same steps
// on both and compares what comes back.
type oauthSide struct {
	name   string
	issuer string
	// json sends a page's request with the user's cookies.
	json func(t *testing.T, method, path string, body any) oracleResponse
	// raw sends a request without cookies or Origin, as an app's server does.
	raw func(t *testing.T, request *http.Request) oracleResponse
	// open loads an address in the user's browser.
	open func(t *testing.T, path string) oracleResponse
}

func newOAuthSides(t *testing.T, oracle *typescriptOracle, suffix string, reuse time.Duration) []*oauthSide {
	t.Helper()
	clock := &movingCompatibilityClock{now: time.Now().UTC()}
	manager, err := oauthprovider.NewManager(oauthprovider.Config{
		Secret: bytes.Repeat([]byte("s"), 32), LoginPage: "/login", ConsentPage: "/connect",
		ErrorURL:  "/error",
		Clients:   []string{oauthClientID, oauthCLIClientID},
		Resources: []string{oauthResource, "https://auth.example.com/other"},
		Scopes:    []string{"sites:read", "forms:read", "offline_access"}, RefreshTokenReuseInterval: reuse,
		HTTPClient: &http.Client{Transport: oauthDocuments{}}, Clock: clock,
	})
	if err != nil {
		t.Fatal(err)
	}
	goClient, _ := managementCompatibilityServerConfig(t, func(server *betterauth.Config) {
		server.Clock, server.Tokens = clock, nil
		server.Plugins = []betterauth.Plugin{manager.Plugin()}
	})
	// The cookie that carries the request through a social sign-in.
	var carried *http.Cookie
	serve := func(request *http.Request) oracleResponse {
		recorder := httptest.NewRecorder()
		goClient.handler.ServeHTTP(recorder, request)
		return goResponse(recorder)
	}
	ts := oracle.clone(t)
	ts.basePath += suffix
	send := func(t *testing.T, client *http.Client, request *http.Request) oracleResponse {
		t.Helper()
		response, err := client.Do(request)
		if err != nil {
			t.Fatal(err)
		}
		defer response.Body.Close()
		body, err := io.ReadAll(io.LimitReader(response.Body, 1<<20))
		if err != nil {
			t.Fatal(err)
		}
		return oracleResponse{status: response.StatusCode, header: response.Header, body: body}
	}
	return []*oauthSide{
		{
			name: "Go", issuer: "https://auth.example.com/api/auth",
			json: func(t *testing.T, method, path string, body any) oracleResponse {
				result := goResponse(goClient.request(t, method, path, body, true))
				for _, cookie := range result.cookies {
					if cookie.Name == "__Host-better_auth_oauth_query" {
						carried = cookie
					}
				}
				return result
			},
			raw: func(_ *testing.T, request *http.Request) oracleResponse { return serve(request) },
			open: func(_ *testing.T, path string) oracleResponse {
				request := httptest.NewRequest(http.MethodGet, "https://auth.example.com/api/auth"+path, nil)
				if goClient.session != nil {
					request.AddCookie(goClient.session)
				}
				asBrowser(request)
				if carried != nil {
					request.AddCookie(carried)
				}
				return serve(request)
			},
		},
		{
			name: "TypeScript", issuer: oracle.origin + ts.basePath,
			json: func(t *testing.T, method, path string, body any) oracleResponse {
				return ts.request(t, method, path, body, "")
			},
			raw: func(t *testing.T, request *http.Request) oracleResponse {
				return send(t, &http.Client{CheckRedirect: ts.client.CheckRedirect}, request)
			},
			open: func(t *testing.T, path string) oracleResponse {
				request, err := http.NewRequest(http.MethodGet, oracle.origin+ts.basePath+path, nil)
				if err != nil {
					t.Fatal(err)
				}
				asBrowser(request)
				return send(t, ts.client, request)
			},
		},
	}
}

// asBrowser adds what a browser sends when it opens a page.
func asBrowser(request *http.Request) {
	request.Header.Set("Accept", "text/html")
	request.Header.Set("Sec-Fetch-Mode", "navigate")
}

func (side *oauthSide) signUp(t *testing.T, email string) {
	t.Helper()
	result := side.json(t, http.MethodPost, "/sign-up/email", map[string]any{
		"email": email, "password": oauthPassword, "name": "OAuth User",
	})
	if result.status != http.StatusOK {
		t.Fatalf("%s sign-up status=%d body=%s", side.name, result.status, result.body)
	}
}

func (side *oauthSide) authorize(t *testing.T, query url.Values) *url.URL {
	t.Helper()
	result := side.open(t, "/oauth2/authorize?"+query.Encode())
	target, err := url.Parse(result.header.Get("Location"))
	if err != nil || result.status != http.StatusFound {
		t.Fatalf("%s authorize status=%d body=%s", side.name, result.status, result.body)
	}
	return target
}

func (side *oauthSide) form(t *testing.T, path string, values url.Values) oracleResponse {
	t.Helper()
	request, err := http.NewRequest(http.MethodPost, side.issuer+path, strings.NewReader(values.Encode()))
	if err != nil {
		t.Fatal(err)
	}
	request.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	return side.raw(t, request)
}

// next reads the address in a {"redirect":true,"url":...} answer.
func (side *oauthSide) next(t *testing.T, result oracleResponse) *url.URL {
	t.Helper()
	if result.status != http.StatusOK {
		t.Fatalf("%s status=%d body=%s", side.name, result.status, result.body)
	}
	body := decodeObject(t, result.body)
	raw, _ := body["url"].(string)
	target, err := url.Parse(raw)
	if err != nil || raw == "" || body["redirect"] != true {
		t.Fatalf("%s answered %s", side.name, result.body)
	}
	return target
}

func (side *oauthSide) consent(t *testing.T, signed string, extra map[string]any) oracleResponse {
	t.Helper()
	body := map[string]any{"accept": true, "oauth_query": signed}
	for name, value := range extra {
		body[name] = value
	}
	return side.json(t, http.MethodPost, "/oauth2/consent", body)
}

func (side *oauthSide) code(t *testing.T, query url.Values) string {
	t.Helper()
	target := side.authorize(t, query)
	if target.Path == "/connect" {
		target = side.next(t, side.consent(t, target.RawQuery, nil))
	}
	code := target.Query().Get("code")
	if code == "" {
		t.Fatalf("%s gave no code: %s", side.name, target)
	}
	return code
}

func (side *oauthSide) tokens(t *testing.T, form url.Values) map[string]any {
	t.Helper()
	result := side.form(t, "/oauth2/token", form)
	if result.status != http.StatusOK {
		t.Fatalf("%s token status=%d body=%s", side.name, result.status, result.body)
	}
	return decodeObject(t, result.body)
}

func oauthQuery() url.Values {
	sum := sha256.Sum256([]byte(oauthVerifier))
	return url.Values{
		"response_type": {"code"}, "client_id": {oauthClientID}, "redirect_uri": {oauthRedirectURI},
		"code_challenge":        {base64.RawURLEncoding.EncodeToString(sum[:])},
		"code_challenge_method": {"S256"}, "state": {"state-1"}, "resource": {oauthResource},
		"scope": {"sites:read forms:read offline_access"},
	}
}

func oauthCodeForm(code string) url.Values {
	return url.Values{
		"grant_type": {"authorization_code"}, "client_id": {oauthClientID}, "code": {code},
		"redirect_uri": {oauthRedirectURI}, "code_verifier": {oauthVerifier}, "resource": {oauthResource},
	}
}

func oauthRefreshForm(token any) url.Values {
	return url.Values{
		"grant_type": {"refresh_token"}, "client_id": {oauthClientID}, "refresh_token": {fmt.Sprint(token)},
	}
}

// describe turns a response into text without the values that differ by
// nature: tokens, codes, signatures and each server's own address.
func (side *oauthSide) describe(result oracleResponse) string {
	var body map[string]any
	if json.Unmarshal(result.body, &body) == nil && body != nil {
		if raw, ok := body["url"].(string); ok {
			return fmt.Sprintf("%d url %s", result.status, side.describeURL(raw))
		}
		if code, ok := body["error"].(string); ok {
			return fmt.Sprintf("%d %s: %v", result.status, code, body["error_description"])
		}
		var names []string
		for name := range body {
			names = append(names, name)
		}
		slices.Sort(names)
		return fmt.Sprintf("%d %v scope=%v type=%v", result.status, names, body["scope"], body["token_type"])
	}
	// Go writes "null" where Better Auth sometimes writes nothing.
	return fmt.Sprintf("%d %s", result.status, strings.TrimSuffix(strings.TrimSpace(string(result.body)), "null"))
}

func (side *oauthSide) describeURL(raw string) string {
	target, err := url.Parse(raw)
	if err != nil {
		return raw
	}
	query := target.Query()
	for _, name := range []string{"code", "sig", "exp", "ba_iat"} {
		if query.Has(name) {
			query.Set(name, "*")
		}
	}
	if query.Get("iss") == side.issuer {
		query.Set("iss", "ISSUER")
	}
	path := target.Path
	if target.Host != "" && !strings.HasPrefix(side.issuer, target.Scheme+"://"+target.Host+"/") {
		path = target.Host + path
	}
	// Better Auth adds the base path of the server to its error page.
	path = strings.TrimPrefix(path, strings.TrimPrefix(side.issuer, target.Scheme+"://"+target.Host))
	fragment, _ := url.ParseQuery(target.Fragment)
	if fragment.Get("iss") == side.issuer {
		fragment.Set("iss", "ISSUER")
	}
	return fmt.Sprintf("%s?%s#%s", path, query.Encode(), fragment.Encode())
}

func assertSameOAuth(t *testing.T, step string, descriptions []string) {
	t.Helper()
	if descriptions[0] != descriptions[1] {
		t.Errorf("%s:\n        Go: %s\nTypeScript: %s", step, descriptions[0], descriptions[1])
	}
}

func TestBetterAuthV177OAuthProviderCompatibility(t *testing.T) {
	oracle := newTypeScriptOracle(t)

	t.Run("authorize", func(t *testing.T) {
		sides := newOAuthSides(t, oracle, "-oauth", 0)
		email := uniqueCompatibilityEmail("oauth-authorize")
		compare := func(t *testing.T, query url.Values) {
			t.Helper()
			var results []string
			for _, side := range sides {
				results = append(results, side.describeURL(side.authorize(t, query).String()))
			}
			assertSameOAuth(t, "authorize", results)
		}
		t.Run("signed out", func(t *testing.T) { compare(t, oauthQuery()) })
		t.Run("signed out and silent", func(t *testing.T) {
			query := oauthQuery()
			query.Set("prompt", "none")
			compare(t, query)
		})
		for _, side := range sides {
			side.signUp(t, email)
		}
		for name, change := range map[string]func(url.Values){
			"consent":              func(url.Values) {},
			"all scopes":           func(query url.Values) { query.Del("scope") },
			"no resource":          func(query url.Values) { query.Del("resource") },
			"no state":             func(query url.Values) { query.Del("state") },
			"silent":               func(query url.Values) { query.Set("prompt", "none") },
			"login":                func(query url.Values) { query.Set("prompt", "login") },
			"login and consent":    func(query url.Values) { query.Set("prompt", "login consent") },
			"create":               func(query url.Values) { query.Set("prompt", "create") },
			"old login":            func(query url.Values) { query.Set("max_age", "0") },
			"fresh login":          func(query url.Values) { query.Set("max_age", "600") },
			"bad max_age":          func(query url.Values) { query.Set("max_age", "-1") },
			"no response type":     func(query url.Values) { query.Del("response_type") },
			"token response":       func(query url.Values) { query.Set("response_type", "token") },
			"request object":       func(query url.Values) { query.Set("request", "x") },
			"request address":      func(query url.Values) { query.Set("request_uri", "https://app.example.com/r") },
			"no client":            func(query url.Values) { query.Del("client_id") },
			"other redirect":       func(query url.Values) { query.Set("redirect_uri", oauthRedirectURI+"/x") },
			"no redirect":          func(query url.Values) { query.Del("redirect_uri") },
			"unknown scope":        func(query url.Values) { query.Set("scope", "sites:read admin root") },
			"unknown resource":     func(query url.Values) { query.Set("resource", "https://other.example/mcp") },
			"no PKCE":              func(query url.Values) { query.Del("code_challenge"); query.Del("code_challenge_method") },
			"no PKCE method":       func(query url.Values) { query.Del("code_challenge_method") },
			"plain PKCE":           func(query url.Values) { query.Set("code_challenge_method", "plain") },
			"scope twice":          func(query url.Values) { query.Add("scope", "sites:read") },
			"state twice":          func(query url.Values) { query.Add("state", "state-2") },
			"unknown prompt":       func(query url.Values) { query.Set("prompt", "dance") },
			"silent with login":    func(query url.Values) { query.Set("prompt", "none login") },
			"unsupported accounts": func(query url.Values) { query.Set("prompt", "select_account") },
			"loopback port": func(query url.Values) {
				query.Set("client_id", oauthCLIClientID)
				query.Set("redirect_uri", "http://localhost:51234/callback")
			},
			"loopback path": func(query url.Values) {
				query.Set("client_id", oauthCLIClientID)
				query.Set("redirect_uri", "http://localhost:51234/other")
			},
		} {
			t.Run(name, func(t *testing.T) {
				query := oauthQuery()
				change(query)
				compare(t, query)
			})
		}
	})

	t.Run("sign-in resumes", func(t *testing.T) {
		email := uniqueCompatibilityEmail("oauth-resume")
		var results []string
		for _, side := range newOAuthSides(t, oracle, "-oauth", 0) {
			side.signUp(t, email)
			query := oauthQuery()
			query.Set("prompt", "login")
			login := side.authorize(t, query)
			result := side.json(t, http.MethodPost, "/sign-in/email", map[string]any{
				"email": email, "password": oauthPassword, "oauth_query": login.RawQuery,
			})
			next := side.next(t, result)
			results = append(results, side.describe(result))
			if code := side.next(t, side.consent(t, next.RawQuery, nil)).Query().Get("code"); code == "" {
				t.Fatalf("%s gave no code after sign-in", side.name)
			}
		}
		assertSameOAuth(t, "sign-in", results)
	})

	t.Run("social sign-in resumes", func(t *testing.T) {
		var results []string
		for _, side := range newOAuthSides(t, oracle, "-oauth", 0) {
			origin := map[string]string{"Go": "https://app.example.com", "TypeScript": oracle.origin}[side.name]
			login := side.authorize(t, oauthQuery())
			start := side.json(t, http.MethodPost, "/sign-in/social", map[string]any{
				"provider": "test", "callbackURL": origin + "/linked", "disableRedirect": true,
				"oauth_query": login.RawQuery,
			})
			if start.status != http.StatusOK {
				t.Fatalf("%s social status=%d body=%s", side.name, start.status, start.body)
			}
			provider, err := url.Parse(fmt.Sprint(decodeObject(t, start.body)["url"]))
			if err != nil {
				t.Fatal(err)
			}
			callback := strings.TrimPrefix(provider.Query().Get("redirect_uri"), side.issuer)
			result := side.open(t, callback+"?code=valid-code&state="+url.QueryEscape(provider.Query().Get("state")))
			results = append(results, fmt.Sprintf("%d %s", result.status, side.describeURL(result.header.Get("Location"))))
		}
		assertSameOAuth(t, "callback", results)
		if !strings.Contains(results[0], "/connect?") {
			t.Fatalf("callback went to %s", results[0])
		}
	})

	t.Run("consent", func(t *testing.T) {
		email := uniqueCompatibilityEmail("oauth-consent")
		results := map[string][]string{}
		for _, side := range newOAuthSides(t, oracle, "-oauth", 0) {
			side.signUp(t, email)
			signed := side.authorize(t, oauthQuery()).RawQuery
			record := func(step string, result oracleResponse) {
				results[step] = append(results[step], side.describe(result))
			}
			record("public client", side.json(t, http.MethodGet,
				"/oauth2/public-client?client_id="+url.QueryEscape(oauthClientID), nil))
			record("changed query", side.consent(t, signed+"&extra=1", nil))
			record("wider scope", side.consent(t, signed, map[string]any{"scope": "sites:read admin"}))
			record("deny", side.consent(t, signed, map[string]any{"accept": false}))
			record("continue without a step", side.json(t, http.MethodPost, "/oauth2/continue",
				map[string]any{"oauth_query": signed}))
			record("allow less", side.consent(t, signed, map[string]any{"scope": "sites:read"}))
			again := oauthQuery()
			again.Set("scope", "sites:read")
			results["remembered"] = append(results["remembered"], side.describeURL(side.authorize(t, again).String()))
			results["asks for more"] = append(results["asks for more"],
				side.describeURL(side.authorize(t, oauthQuery()).String()))
			again.Set("prompt", "consent")
			results["asks again"] = append(results["asks again"], side.describeURL(side.authorize(t, again).String()))
		}
		for step, descriptions := range results {
			assertSameOAuth(t, step, descriptions)
		}
	})

	t.Run("token", func(t *testing.T) {
		email := uniqueCompatibilityEmail("oauth-token")
		results := map[string][]string{}
		for _, side := range newOAuthSides(t, oracle, "-oauth", 0) {
			side.signUp(t, email)
			for name, change := range map[string]func(url.Values){
				"code":              func(url.Values) {},
				"no resource":       func(form url.Values) { form.Del("resource") },
				"wrong verifier":    func(form url.Values) { form.Set("code_verifier", strings.Repeat("x", 43)) },
				"no verifier":       func(form url.Values) { form.Del("code_verifier") },
				"unknown code":      func(form url.Values) { form.Set("code", "nope") },
				"no code":           func(form url.Values) { form.Del("code") },
				"no client":         func(form url.Values) { form.Del("client_id") },
				"other client":      func(form url.Values) { form.Set("client_id", oauthCLIClientID) },
				"no redirect":       func(form url.Values) { form.Del("redirect_uri") },
				"other redirect":    func(form url.Values) { form.Set("redirect_uri", oauthRedirectURI+"/x") },
				"other resource":    func(form url.Values) { form.Set("resource", "https://auth.example.com/other") },
				"no grant type":     func(form url.Values) { form.Del("grant_type") },
				"password grant":    func(form url.Values) { form.Set("grant_type", "password") },
				"client secret":     func(form url.Values) { form.Set("client_secret", "x") },
				"refresh, no token": func(form url.Values) { form.Set("grant_type", "refresh_token") },
			} {
				form := oauthCodeForm(side.code(t, oauthQuery()))
				change(form)
				results[name] = append(results[name], side.describe(side.form(t, "/oauth2/token", form)))
			}
			record := func(step string, result oracleResponse) {
				results[step] = append(results[step], side.describe(result))
			}
			request, err := http.NewRequest(http.MethodPost, side.issuer+"/oauth2/token",
				strings.NewReader(oauthCodeForm(side.code(t, oauthQuery())).Encode()))
			if err != nil {
				t.Fatal(err)
			}
			request.Header.Set("Content-Type", "application/x-www-form-urlencoded")
			request.SetBasicAuth(url.QueryEscape(oauthClientID), "x")
			basic := side.raw(t, request)
			results["basic secret"] = append(results["basic secret"],
				side.describe(basic)+" "+basic.header.Get("WWW-Authenticate"))
			short := oauthQuery()
			short.Set("scope", "sites:read")
			record("no offline_access", side.form(t, "/oauth2/token", oauthCodeForm(side.code(t, short))))

			code := side.code(t, oauthQuery())
			first := side.tokens(t, oauthCodeForm(code))
			wrong := oauthRefreshForm(first["refresh_token"])
			wrong.Set("client_id", oauthCLIClientID)
			record("refresh by another client", side.form(t, "/oauth2/token", wrong))
			wrong = oauthRefreshForm(first["refresh_token"])
			wrong.Set("scope", "admin")
			record("refresh with more scopes", side.form(t, "/oauth2/token", wrong))
			wrong = oauthRefreshForm(first["refresh_token"])
			wrong.Set("resource", "https://auth.example.com/other")
			record("refresh for another resource", side.form(t, "/oauth2/token", wrong))
			record("refresh with an unknown token", side.form(t, "/oauth2/token", oauthRefreshForm("nope")))
			narrow := oauthRefreshForm(first["refresh_token"])
			narrow.Set("scope", "sites:read offline_access")
			record("refresh with less scopes", side.form(t, "/oauth2/token", narrow))
			record("used refresh token", side.form(t, "/oauth2/token", oauthRefreshForm(first["refresh_token"])))

			code = side.code(t, oauthQuery())
			second := side.tokens(t, oauthCodeForm(code))
			record("used code", side.form(t, "/oauth2/token", oauthCodeForm(code)))
			record("refresh after a used code", side.form(t, "/oauth2/token", oauthRefreshForm(second["refresh_token"])))

			// A connection outlives the browser session it was made in.
			third := side.tokens(t, oauthCodeForm(side.code(t, oauthQuery())))
			if out := side.json(t, http.MethodPost, "/sign-out", map[string]any{}); out.status != http.StatusOK {
				t.Fatalf("%s sign-out status=%d body=%s", side.name, out.status, out.body)
			}
			record("refresh after sign-out", side.form(t, "/oauth2/token", oauthRefreshForm(third["refresh_token"])))
		}
		for step, descriptions := range results {
			assertSameOAuth(t, step, descriptions)
		}
	})

	t.Run("refresh again in time", func(t *testing.T) {
		email := uniqueCompatibilityEmail("oauth-replay")
		results := map[string][]string{}
		for _, side := range newOAuthSides(t, oracle, "-oauth-replay", time.Minute) {
			side.signUp(t, email)
			first := side.tokens(t, oauthCodeForm(side.code(t, oauthQuery())))
			form := oauthRefreshForm(first["refresh_token"])
			second, again := side.tokens(t, form), side.tokens(t, form)
			if second["access_token"] != again["access_token"] || second["refresh_token"] != again["refresh_token"] {
				t.Fatalf("%s did not repeat its answer: %v %v", side.name, second, again)
			}
			form.Set("scope", "sites:read")
			results["other scope"] = append(results["other scope"], side.describe(side.form(t, "/oauth2/token", form)))
			results["next"] = append(results["next"],
				side.describe(side.form(t, "/oauth2/token", oauthRefreshForm(second["refresh_token"]))))
		}
		for step, descriptions := range results {
			assertSameOAuth(t, step, descriptions)
		}
	})

	t.Run("revoke", func(t *testing.T) {
		email := uniqueCompatibilityEmail("oauth-revoke")
		results := map[string][]string{}
		for _, side := range newOAuthSides(t, oracle, "-oauth", 0) {
			side.signUp(t, email)
			tokens := side.tokens(t, oauthCodeForm(side.code(t, oauthQuery())))
			revoke := func(step, client string, token any) {
				form := url.Values{"token": {fmt.Sprint(token)}}
				if client != "" {
					form.Set("client_id", client)
				}
				results[step] = append(results[step], side.describe(side.form(t, "/oauth2/revoke", form)))
			}
			revoke("revoke without a client", "", tokens["refresh_token"])
			// Deliberate difference: Go answers 200 for an unknown token, as
			// RFC 7009 section 2.2 asks. Better Auth means to do the same,
			// but its check never matches and it answers 400.
			unknown := side.form(t, "/oauth2/revoke", url.Values{"client_id": {oauthClientID}, "token": {"nope"}})
			if want := map[string]int{"Go": 200, "TypeScript": 400}[side.name]; unknown.status != want {
				t.Errorf("%s unknown token status=%d want %d", side.name, unknown.status, want)
			}
			revoke("revoke by another client", oauthCLIClientID, tokens["refresh_token"])
			revoke("revoke the access token", oauthClientID, tokens["access_token"])
			next := side.tokens(t, oauthRefreshForm(tokens["refresh_token"]))
			revoke("revoke the refresh token", oauthClientID, next["refresh_token"])
			results["refresh after revoke"] = append(results["refresh after revoke"],
				side.describe(side.form(t, "/oauth2/token", oauthRefreshForm(next["refresh_token"]))))
		}
		for step, descriptions := range results {
			assertSameOAuth(t, step, descriptions)
		}
	})
}
