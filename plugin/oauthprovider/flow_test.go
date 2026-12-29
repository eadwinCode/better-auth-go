package oauthprovider

import (
	"bytes"
	"context"
	"errors"
	"net/http"
	"net/http/httptest"
	"net/url"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	betterauth "github.com/eadwinCode/better-auth-go"
	"github.com/eadwinCode/better-auth-go/adapter/memory"
	"github.com/eadwinCode/better-auth-go/plugin/twofactor"
)

func TestWholeFlow(t *testing.T) {
	t.Parallel()
	for name, open := range databases {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			server := newTestServerOn(t, open(t))
			ada := server.signUp("ada@example.com")
			signed := server.open(authorizeQuery(), ada)

			shown := server.json(http.MethodGet, "/oauth2/public-client?client_id="+url.QueryEscape(webClient), nil, ada)
			if shown.Code != http.StatusOK || decode(t, shown)["client_name"] != "Claude" {
				t.Fatalf("public client status=%d body=%s", shown.Code, shown.Body)
			}

			// The user leaves forms:read unticked.
			target := answerURL(t, server.answer(signed, true, "sites:read offline_access", ada))
			query := target.Query()
			if target.Host != "claude.ai" || query.Get("state") != "state-1" || query.Get("iss") != testIssuer {
				t.Fatalf("return address=%s", target)
			}
			tokens := server.tokens(codeForm(query.Get("code")))
			if tokens.TokenType != "Bearer" || tokens.ExpiresIn != 3600 ||
				tokens.ExpiresAt != server.clock.Now().Add(time.Hour).Unix() ||
				tokens.Scope != "sites:read offline_access" {
				t.Fatalf("tokens=%+v", tokens)
			}
			access := server.mustWork(tokens.AccessToken)
			if access.User.ID != ada.id || access.User.Email != "ada@example.com" || access.User.Name != "Ada" ||
				access.ClientID != webClient || !slices.Equal(access.Scopes, []string{"sites:read", "offline_access"}) ||
				!slices.Equal(access.Resources, []string{testResource}) {
				t.Fatalf("access=%+v", access)
			}

			server.clock.advance(time.Hour + time.Second)
			server.mustNotWork(tokens.AccessToken)
			renewed := server.tokens(refreshForm(tokens.RefreshToken))
			if renewed.RefreshToken == tokens.RefreshToken {
				t.Fatal("refresh must change the token")
			}
			server.mustWork(renewed.AccessToken)

			// A used refresh token ends everything, the new tokens too.
			assertOAuthError(t, server.form("/oauth2/token", refreshForm(tokens.RefreshToken)),
				http.StatusBadRequest, "invalid_grant")
			server.mustNotWork(renewed.AccessToken)
			assertOAuthError(t, server.form("/oauth2/token", refreshForm(renewed.RefreshToken)),
				http.StatusBadRequest, "invalid_grant")
			if reasons := server.revokedReasons(); !slices.Equal(reasons, []RevokeReason{RevokeRefreshReuse}) {
				t.Fatalf("revoked=%v", reasons)
			}

			// The consent is still there, so the client gets back in without
			// a page. Rows go away once they have run out, and not before.
			again := server.connect(ada)
			if err := server.manager.DeleteExpired(t.Context(), server.database); err != nil {
				t.Fatal(err)
			}
			server.mustWork(again.AccessToken)
			server.clock.advance(DefaultRefreshTokenExpiresIn + time.Second)
			if err := server.manager.DeleteExpired(t.Context(), server.database); err != nil {
				t.Fatal(err)
			}
			if rows(t, server, ModelAccessToken) != 0 || rows(t, server, ModelRefreshToken) != 0 {
				t.Fatal("expired rows are still there")
			}
		})
	}
}

func rows(t *testing.T, server *testServer, model string) int64 {
	t.Helper()
	count, err := server.database.Count(t.Context(), betterauth.CountQuery{Model: model})
	if err != nil {
		t.Fatal(err)
	}
	return count
}

func TestNothingSecretIsStored(t *testing.T) {
	t.Parallel()
	server := newTestServer(t, func(config *Config) { config.RefreshTokenReuseInterval = time.Minute })
	ada := server.signUp("ada@example.com")
	unused := server.code(authorizeQuery(), ada)
	first := server.tokens(codeForm(server.code(authorizeQuery(), ada)))
	second := server.tokens(refreshForm(first.RefreshToken))
	secrets := []string{unused, first.AccessToken, first.RefreshToken, second.AccessToken, second.RefreshToken}
	for _, model := range []string{ModelRefreshToken, ModelAccessToken, ModelConsent, betterauth.ModelVerification} {
		found, err := server.database.FindMany(t.Context(), betterauth.FindManyQuery{Model: model})
		if err != nil || len(found) == 0 {
			t.Fatalf("%s: %d rows, %v", model, len(found), err)
		}
		for _, row := range found {
			for field, value := range row {
				stored, _ := value.(string)
				if slices.ContainsFunc(secrets, func(secret string) bool { return strings.Contains(stored, secret) }) {
					t.Fatalf("%s.%s holds a raw secret", model, field)
				}
			}
		}
	}
}

func TestAuthorizeProblemsShownHere(t *testing.T) {
	t.Parallel()
	server := newTestServer(t)
	ada := server.signUp("ada@example.com")
	for name, test := range map[string]struct {
		change func(url.Values)
		code   string
	}{
		"unknown client":        {func(query url.Values) { query.Set("client_id", "https://evil.example/client.json") }, "invalid_client"},
		"no client":             {func(query url.Values) { query.Del("client_id") }, "invalid_request"},
		"client twice":          {func(query url.Values) { query.Add("client_id", webClient) }, "invalid_request"},
		"other address":         {func(query url.Values) { query.Set("redirect_uri", "https://evil.example/") }, "invalid_redirect"},
		"no address":            {func(query url.Values) { query.Del("redirect_uri") }, "invalid_redirect"},
		"longer address":        {func(query url.Values) { query.Set("redirect_uri", webRedirect+"/more") }, "invalid_redirect"},
		"address with a query":  {func(query url.Values) { query.Set("redirect_uri", webRedirect+"?a=b") }, "invalid_redirect"},
		"address with fragment": {func(query url.Values) { query.Set("redirect_uri", webRedirect+"#") }, "invalid_request"},
		"account choice":        {func(query url.Values) { query.Set("prompt", "select_account") }, "unsupported_prompt_select_account"},
		"too long":              {func(query url.Values) { query.Set("other", strings.Repeat("a", maxAuthorizeQuery)) }, "invalid_request"},
	} {
		t.Run(name, func(t *testing.T) {
			query := authorizeQuery()
			test.change(query)
			response := server.authorize(query, ada)
			assertOAuthError(t, response, http.StatusBadRequest, test.code)
			if response.Header().Get("Location") != "" {
				t.Fatalf("location=%q", response.Header().Get("Location"))
			}
		})
	}
	// Only listed addresses are ever fetched.
	if fetches := server.site.count(); fetches != 1 {
		t.Fatalf("fetches=%d", fetches)
	}
}

func TestAuthorizeProblemsSentToClient(t *testing.T) {
	t.Parallel()
	server := newTestServer(t)
	ada := server.signUp("ada@example.com")
	for name, test := range map[string]struct {
		change func(url.Values)
		code   string
	}{
		"no PKCE":          {func(query url.Values) { query.Del("code_challenge") }, "invalid_request"},
		"plain PKCE":       {func(query url.Values) { query.Set("code_challenge_method", "plain") }, "invalid_request"},
		"no PKCE method":   {func(query url.Values) { query.Del("code_challenge_method") }, "invalid_request"},
		"wrong resource":   {func(query url.Values) { query.Set("resource", "https://other.example/mcp") }, "invalid_target"},
		"unknown scope":    {func(query url.Values) { query.Set("scope", "sites:read admin") }, "invalid_scope"},
		"no response type": {func(query url.Values) { query.Del("response_type") }, "invalid_request"},
		"request object":   {func(query url.Values) { query.Set("request", "x") }, "request_not_supported"},
		"request address":  {func(query url.Values) { query.Set("request_uri", "x") }, "request_uri_not_supported"},
		"mixed prompt":     {func(query url.Values) { query.Set("prompt", "none login") }, "invalid_request"},
		"unknown prompt":   {func(query url.Values) { query.Set("prompt", "dance") }, "invalid_request"},
		"bad max_age":      {func(query url.Values) { query.Set("max_age", "-1") }, "invalid_request"},
		"silent":           {func(query url.Values) { query.Set("prompt", "none") }, "consent_required"},
		"silent, too old":  {func(query url.Values) { query.Set("prompt", "none"); query.Set("max_age", "0") }, "login_required"},
		"repeated setting": {func(query url.Values) { query.Add("scope", "sites:read") }, "invalid_request"},
	} {
		t.Run(name, func(t *testing.T) {
			query := authorizeQuery()
			test.change(query)
			target := location(t, server.authorize(query, ada))
			answer := target.Query()
			if target.Host != "claude.ai" || answer.Get("error") != test.code ||
				answer.Get("state") != "state-1" || answer.Get("iss") != testIssuer || answer.Has("code") {
				t.Fatalf("location=%s want %s", target, test.code)
			}
		})
	}
	query := authorizeQuery()
	query.Set("response_type", "token")
	target := location(t, server.authorize(query, ada))
	if !strings.Contains(target.Fragment, "error=unsupported_response_type") || target.RawQuery != "" {
		t.Fatalf("token response goes to %s", target)
	}
}

func TestAuthorizeAnswersFetchAndForm(t *testing.T) {
	t.Parallel()
	server := newTestServer(t)
	ada := server.signUp("ada@example.com")
	request := httptest.NewRequest(http.MethodGet,
		"https://auth.example.com/api/auth/oauth2/authorize?"+authorizeQuery().Encode(), nil)
	request.Header.Set("Sec-Fetch-Mode", "cors")
	request.AddCookie(ada.session)
	response := server.send(request)
	if response.Code != http.StatusOK || decode(t, response)["redirect"] != true {
		t.Fatalf("fetch status=%d body=%s", response.Code, response.Body)
	}
	signedQueryOf(t, answerURL(t, response), "/connect")
	signedQueryOf(t, location(t, server.form("/oauth2/authorize", authorizeQuery())), "/login")
}

func TestSignInResumesTheRequest(t *testing.T) {
	t.Parallel()
	server := newTestServer(t)
	ada := server.signUp("ada@example.com")
	query := authorizeQuery()
	query.Set("prompt", "login")
	query.Set("max_age", "60")
	server.clock.advance(time.Minute + time.Second)
	signed := signedQueryOf(t, location(t, server.authorize(query, ada)), "/login")

	wrong := server.json(http.MethodPost, "/sign-in/email", map[string]any{
		"email": "ada@example.com", "password": "Wrong-Horse-123!", "oauth_query": signed,
	}, nil)
	if wrong.Code < 400 || strings.Contains(wrong.Body.String(), "redirect") {
		t.Fatalf("wrong password status=%d body=%s", wrong.Code, wrong.Body)
	}
	response := server.json(http.MethodPost, "/sign-in/email", map[string]any{
		"email": "ada@example.com", "password": testPassword, "oauth_query": signed,
	}, nil)
	if response.Code != http.StatusOK {
		t.Fatalf("sign-in status=%d body=%s", response.Code, response.Body)
	}
	again := cookiesOf(response)
	if again.session == nil || again.csrf == nil {
		t.Fatal("the sign-in lost its cookies")
	}
	next := signedQueryOf(t, answerURL(t, response), "/connect")
	// The page answers with the new session, and is not sent to login again.
	if code := answerURL(t, server.answer(next, true, "", again)).Query().Get("code"); code == "" {
		t.Fatal("no code after sign-in")
	}

	// A new account goes on in the same way.
	signed = signedQueryOf(t, location(t, server.authorize(authorizeQuery(), nil)), "/login")
	created := server.json(http.MethodPost, "/sign-up/email", map[string]any{
		"email": "bob@example.com", "password": testPassword, "name": "Bob", "oauth_query": signed,
	}, nil)
	signedQueryOf(t, answerURL(t, created), "/connect")

	// With prompt=create the page has to say that the account is made.
	signed = signedQueryOf(t, location(t, server.authorize(with(authorizeQuery(), "prompt", "create"), nil)), "/login")
	created = server.json(http.MethodPost, "/sign-up/email", map[string]any{
		"email": "eve@example.com", "password": testPassword, "name": "Eve", "oauth_query": signed,
	}, nil)
	signed = signedQueryOf(t, answerURL(t, created), "/login")
	signedQueryOf(t, answerURL(t, server.json(http.MethodPost, "/oauth2/continue",
		map[string]any{"created": true, "oauth_query": signed}, cookiesOf(created))), "/connect")
}

// socialProvider signs everybody in as the same user.
type socialProvider struct{}

func (socialProvider) AuthorizationURL(state, _, _, _ string) (string, error) {
	return "https://social.example/authorize?state=" + url.QueryEscape(state), nil
}

func (socialProvider) Exchange(context.Context, string, string, string, string) (betterauth.OAuthResult, error) {
	return betterauth.OAuthResult{Profile: betterauth.OAuthProfile{
		ProviderAccountID: "1", Email: "ada@example.com", EmailVerified: true, Name: "Ada",
	}}, nil
}

func TestSocialSignInResumesTheRequest(t *testing.T) {
	t.Parallel()
	for name, open := range databases {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			cipher, err := betterauth.NewAESGCMTokenCipher(bytes.Repeat([]byte{7}, 32))
			if err != nil {
				t.Fatal(err)
			}
			server := newTestServerWith(t, open(t), func(config *betterauth.Config) {
				config.SocialProviders = map[string]betterauth.OAuthProvider{"social": socialProvider{}}
				config.ProviderTokenCipher = cipher
				config.AllowedRedirectURLs = []string{"https://app.example.com/home"}
			})
			browser := map[string]*http.Cookie{}
			keep := func(response *httptest.ResponseRecorder) {
				for _, cookie := range response.Result().Cookies() {
					browser[cookie.Name] = cookie
				}
			}
			start := func(signed string) string {
				body := map[string]any{
					"provider": "social", "callbackURL": "https://app.example.com/home", "disableRedirect": true,
				}
				if signed != "" {
					body["oauth_query"] = signed
				}
				request := httptest.NewRequest(http.MethodPost, "https://auth.example.com/api/auth/sign-in/social",
					strings.NewReader(encode(t, body)))
				request.Header.Set("Origin", "https://app.example.com")
				request.Header.Set("Content-Type", "application/json")
				for _, cookie := range browser {
					request.AddCookie(cookie)
				}
				response := server.send(request)
				if response.Code != http.StatusOK {
					t.Fatalf("start status=%d body=%s", response.Code, response.Body)
				}
				keep(response)
				return answerURL(t, response).Query().Get("state")
			}
			finish := func(state string) *url.URL {
				request := httptest.NewRequest(http.MethodGet,
					"https://auth.example.com/api/auth/callback/social?code=x&state="+url.QueryEscape(state), nil)
				for _, cookie := range browser {
					request.AddCookie(cookie)
				}
				response := server.send(request)
				keep(response)
				return location(t, response)
			}

			// A browser drops a cookie over 4096 bytes. This request is longer.
			long := strings.Repeat("s", 5000)
			signed := signedQueryOf(t, location(t, server.authorize(with(authorizeQuery(), "state", long), nil)), "/login")
			state := start(signed)
			cookie := browser[requestCookie]
			if cookie == nil || len(cookie.String()) > 300 {
				t.Fatalf("cookie=%v", cookie)
			}
			old := *cookie
			target := finish(state)
			signedQueryOf(t, target, "/connect")
			if target.Query().Get("state") != long {
				t.Fatal("the request changed on its way")
			}
			if browser[requestCookie].MaxAge >= 0 {
				t.Fatal("the cookie is still there")
			}

			// The key works once.
			delete(browser, requestCookie)
			state = start("")
			browser[requestCookie] = &old
			if target := finish(state); target.Path != "/home" {
				t.Fatalf("an old key went to %s", target)
			}
		})
	}
}

func TestTwoFactorResumesTheRequest(t *testing.T) {
	t.Parallel()
	cipher, err := betterauth.NewAESGCMTokenCipher(bytes.Repeat([]byte{7}, 32))
	if err != nil {
		t.Fatal(err)
	}
	second, err := twofactor.New(twofactor.Config{Issuer: "Example", Cipher: cipher, SkipVerificationOnEnable: true})
	if err != nil {
		t.Fatal(err)
	}
	server := newTestServerWith(t, memory.New(), func(config *betterauth.Config) {
		config.Plugins = append(config.Plugins, second)
	})
	ada := server.signUp("ada@example.com")
	enabled := server.json(http.MethodPost, "/two-factor/enable", map[string]any{"password": testPassword}, ada)
	codes, _ := decode(t, enabled)["backupCodes"].([]any)
	if enabled.Code != http.StatusOK || len(codes) == 0 {
		t.Fatalf("enable status=%d body=%s", enabled.Code, enabled.Body)
	}
	server.clock.advance(time.Minute)

	// The query goes with the last step, the one that signs the user in.
	signed := signedQueryOf(t, location(t, server.authorize(with(authorizeQuery(), "prompt", "login"), nil)), "/login")
	first := server.json(http.MethodPost, "/sign-in/email", map[string]any{
		"email": "ada@example.com", "password": testPassword, "oauth_query": signed,
	}, nil)
	if first.Code != http.StatusOK || decode(t, first)["twoFactorRedirect"] != true {
		t.Fatalf("sign-in status=%d body=%s", first.Code, first.Body)
	}
	request := httptest.NewRequest(http.MethodPost, "https://auth.example.com/api/auth/two-factor/verify-backup-code",
		strings.NewReader(encode(t, map[string]any{"code": codes[0], "oauth_query": signed})))
	request.Header.Set("Origin", "https://app.example.com")
	request.Header.Set("Content-Type", "application/json")
	for _, cookie := range first.Result().Cookies() {
		request.AddCookie(cookie)
	}
	verified := server.send(request)
	if verified.Code != http.StatusOK {
		t.Fatalf("second step status=%d body=%s", verified.Code, verified.Body)
	}
	next := signedQueryOf(t, answerURL(t, verified), "/connect")
	if code := answerURL(t, server.answer(next, true, "", cookiesOf(verified))).Query().Get("code"); code == "" {
		t.Fatal("no code after the second step")
	}
}

func TestSignedQueryRules(t *testing.T) {
	t.Parallel()
	server := newTestServer(t)
	ada := server.signUp("ada@example.com")
	signed := server.open(authorizeQuery(), ada)
	for name, changed := range map[string]string{
		"not signed":     authorizeQuery().Encode(),
		"other scope":    strings.Replace(signed, "sites%3Aread", "sites%3Abuild", 1),
		"added":          signed + "&extra=1",
		"two signatures": signed + "&sig=x",
		"not a query":    "%zz",
	} {
		assertOAuthError(t, server.answer(changed, true, "", ada), http.StatusBadRequest, "invalid_signature")
		if t.Failed() {
			t.Fatal(name)
		}
	}
	assertOAuthError(t, server.answer("", true, "", ada), http.StatusBadRequest, "invalid_request")

	// The page may send the parameters back in another order.
	parts := strings.Split(signed, "&")
	slices.Reverse(parts)
	if response := server.answer(strings.Join(parts, "&"), true, "", ada); response.Code != http.StatusOK {
		t.Fatalf("other order status=%d body=%s", response.Code, response.Body)
	}
	server.clock.advance(DefaultCodeExpiresIn + time.Second)
	assertOAuthError(t, server.answer(signed, true, "", ada), http.StatusBadRequest, "invalid_signature")
}

func TestConsentIsRemembered(t *testing.T) {
	t.Parallel()
	server := newTestServer(t)
	ada := server.signUp("ada@example.com")
	narrow := authorizeQuery()
	narrow.Set("scope", "sites:read")
	server.code(narrow, ada)
	if target := location(t, server.authorize(narrow, ada)); target.Host != "claude.ai" || target.Query().Get("code") == "" {
		t.Fatalf("second time goes to %s", target)
	}
	server.open(authorizeQuery(), ada) // More scopes.
	other := with(narrow, "resource", otherResource)
	server.open(other, ada)
	server.open(with(narrow, "prompt", "consent"), ada)
	server.open(narrow, server.signUp("bob@example.com"))
}

// with returns a copy of query with one value changed.
func with(query url.Values, name, value string) url.Values {
	copied := url.Values{}
	for key, values := range query {
		copied[key] = slices.Clone(values)
	}
	copied.Set(name, value)
	return copied
}

func TestConsentRules(t *testing.T) {
	t.Parallel()
	server := newTestServer(t)
	ada := server.signUp("ada@example.com")
	signed := server.open(authorizeQuery(), ada)
	assertOAuthError(t, server.answer(signed, true, "sites:build", ada), http.StatusBadRequest, "invalid_request")
	forged := &user{session: ada.session, csrf: &http.Cookie{Name: csrfCookie, Value: ""}}
	if response := server.answer(signed, true, "", forged); response.Code != http.StatusForbidden {
		t.Fatalf("no CSRF token: %d", response.Code)
	}
	if response := server.answer(signed, true, "", nil); response.Code != http.StatusUnauthorized {
		t.Fatalf("signed out: %d", response.Code)
	}
	denied := answerURL(t, server.answer(signed, false, "", ada)).Query()
	if denied.Get("error") != "access_denied" || denied.Get("state") != "state-1" || denied.Has("code") {
		t.Fatalf("denied=%v", denied)
	}
	text := server.json(http.MethodPost, "/oauth2/consent", map[string]any{"oauth_query": signed, "accept": "true"}, ada)
	if text.Code == http.StatusOK && answerURL(t, text).Query().Has("code") {
		t.Fatal("accept as text gave a code")
	}
	if rows(t, server, ModelConsent) != 0 {
		t.Fatal("a refused request stored a consent")
	}
}

func TestImpersonatedAndDisabledUsers(t *testing.T) {
	t.Parallel()
	server := newTestServer(t)
	ada := server.signUp("ada@example.com")
	signed := server.open(authorizeQuery(), ada)
	server.update(betterauth.ModelSession, "userId", ada.id, betterauth.Record{"impersonatedBy": "admin"})
	assertOAuthError(t, server.authorize(authorizeQuery(), ada), http.StatusBadRequest, "access_denied")
	assertOAuthError(t, server.answer(signed, true, "", ada), http.StatusBadRequest, "access_denied")
	if rows(t, server, ModelConsent) != 0 {
		t.Fatal("an impersonated session stored a consent")
	}
	server.update(betterauth.ModelSession, "userId", ada.id, betterauth.Record{"impersonatedBy": nil})
	server.update(betterauth.ModelUser, "id", ada.id, betterauth.Record{"disabledAt": server.clock.Now()})
	signedQueryOf(t, location(t, server.authorize(authorizeQuery(), ada)), "/login")
}

func TestExtraPages(t *testing.T) {
	t.Parallel()
	var mu sync.Mutex
	verified, team, stored := false, "", []string{}
	server := newTestServer(t, func(config *Config) {
		config.Signup = &Signup{Page: "/register", ShouldRedirect: func(context.Context, FlowContext) (string, error) {
			mu.Lock()
			defer mu.Unlock()
			if verified {
				return "", nil
			}
			return "/verify-email", nil
		}}
		config.SelectAccount = &SelectAccount{Page: "/accounts"}
		config.PostLogin = &PostLogin{
			Page: "/team",
			ShouldRedirect: func(context.Context, FlowContext) (bool, error) {
				mu.Lock()
				defer mu.Unlock()
				return team == "", nil
			},
			ConsentReferenceID: func(_ context.Context, flow FlowContext) (string, error) {
				mu.Lock()
				defer mu.Unlock()
				if flow.Consenting {
					if flow.Data["team"] != team {
						return "", betterauth.NewError(betterauth.CodeValidation, "Choose a team.", http.StatusBadRequest, nil)
					}
					stored = append(stored, flow.ClientID)
				}
				return team, nil
			},
		}
	})
	ada := server.signUp("ada@example.com")
	next := func(field, signed string) *url.URL {
		return answerURL(t, server.json(http.MethodPost, "/oauth2/continue",
			map[string]any{field: true, "oauth_query": signed}, ada))
	}
	signedQueryOf(t, location(t, server.authorize(with(authorizeQuery(), "prompt", "create"), nil)), "/register")
	query := with(authorizeQuery(), "prompt", "select_account")
	signed := signedQueryOf(t, location(t, server.authorize(query, ada)), "/accounts")
	signed = signedQueryOf(t, next("selected", signed), "/verify-email")
	// The page cannot claim that its work is done.
	signed = signedQueryOf(t, next("created", signed), "/verify-email")
	mu.Lock()
	verified = true
	mu.Unlock()
	signed = signedQueryOf(t, next("created", signed), "/team")
	signed = signedQueryOf(t, next("postLogin", signed), "/team")
	mu.Lock()
	team = "team-1"
	mu.Unlock()
	signed = signedQueryOf(t, next("postLogin", signed), "/connect")

	refused := server.answer(signed, true, "", ada)
	if refused.Code != http.StatusBadRequest || decode(t, refused)["message"] != "Choose a team." {
		t.Fatalf("refused status=%d body=%s", refused.Code, refused.Body)
	}
	allowed := server.json(http.MethodPost, "/oauth2/consent", map[string]any{
		"oauth_query": signed, "accept": true, "data": map[string]any{"team": "team-1"},
	}, ada)
	tokens := server.tokens(codeForm(answerURL(t, allowed).Query().Get("code")))
	if access := server.mustWork(tokens.AccessToken); access.ReferenceID != "team-1" {
		t.Fatalf("access=%+v", access)
	}
	if !slices.Equal(stored, []string{webClient}) {
		t.Fatalf("stored=%v", stored)
	}
	assertOAuthError(t, server.json(http.MethodPost, "/oauth2/continue",
		map[string]any{"oauth_query": signed}, ada), http.StatusBadRequest, "invalid_request")
	// Another reference is another consent.
	mu.Lock()
	team = "team-2"
	mu.Unlock()
	server.open(authorizeQuery(), ada)
}

func TestCodeRules(t *testing.T) {
	t.Parallel()
	server := newTestServer(t)
	ada := server.signUp("ada@example.com")
	for name, test := range map[string]struct {
		change func(url.Values)
		status int
		code   string
	}{
		"wrong verifier":  {func(form url.Values) { form.Set("code_verifier", strings.Repeat("x", 43)) }, 401, "invalid_request"},
		"no verifier":     {func(form url.Values) { form.Del("code_verifier") }, 400, "invalid_request"},
		"other client":    {func(form url.Values) { form.Set("client_id", chatClient) }, 400, "invalid_grant"},
		"other address":   {func(form url.Values) { form.Set("redirect_uri", chatRedirect) }, 400, "invalid_grant"},
		"no address":      {func(form url.Values) { form.Del("redirect_uri") }, 400, "invalid_request"},
		"other resource":  {func(form url.Values) { form.Set("resource", otherResource) }, 400, "invalid_target"},
		"unknown code":    {func(form url.Values) { form.Set("code", "nope") }, 400, "invalid_grant"},
		"no code":         {func(form url.Values) { form.Del("code") }, 400, "invalid_request"},
		"no grant type":   {func(form url.Values) { form.Del("grant_type") }, 400, "invalid_request"},
		"password":        {func(form url.Values) { form.Set("grant_type", "password") }, 400, "unsupported_grant_type"},
		"repeated client": {func(form url.Values) { form.Add("client_id", webClient) }, 400, "invalid_request"},
		"no client":       {func(form url.Values) { form.Del("client_id") }, 400, "invalid_request"},
		"unknown client":  {func(form url.Values) { form.Set("client_id", "https://evil.example/client.json") }, 400, "invalid_client"},
		"secret":          {func(form url.Values) { form.Set("client_secret", "x") }, 400, "invalid_client"},
		"assertion":       {func(form url.Values) { form.Set("client_assertion", "x") }, 400, "invalid_client"},
	} {
		t.Run(name, func(t *testing.T) {
			form := codeForm(server.code(authorizeQuery(), ada))
			test.change(form)
			assertOAuthError(t, server.form("/oauth2/token", form), test.status, test.code)
		})
	}
	if rows(t, server, ModelAccessToken) != 0 {
		t.Fatal("a refused exchange made a token")
	}
	assertOAuthError(t, server.json(http.MethodPost, "/oauth2/token", map[string]any{"grant_type": "x"}, nil),
		http.StatusUnsupportedMediaType, "invalid_request")

	late := server.code(authorizeQuery(), ada)
	server.clock.advance(DefaultCodeExpiresIn)
	assertOAuthError(t, server.form("/oauth2/token", codeForm(late)), http.StatusBadRequest, "invalid_grant")

	code := server.code(authorizeQuery(), ada)
	tokens := server.tokens(codeForm(code))
	server.mustWork(tokens.AccessToken)
	assertOAuthError(t, server.form("/oauth2/token", codeForm(code)), http.StatusBadRequest, "invalid_grant")
	server.mustNotWork(tokens.AccessToken)
	if reasons := server.revokedReasons(); !slices.Equal(reasons, []RevokeReason{RevokeCodeReuse}) {
		t.Fatalf("revoked=%v", reasons)
	}

	// Taking the permission back stops a code that was not used yet.
	pending := server.code(authorizeQuery(), ada)
	if err := server.manager.Disconnect(t.Context(), server.database, ada.id, webClient, ""); err != nil {
		t.Fatal(err)
	}
	assertOAuthError(t, server.form("/oauth2/token", codeForm(pending)), http.StatusBadRequest, "invalid_grant")

	// So does signing out.
	pending = server.code(authorizeQuery(), ada)
	server.update(betterauth.ModelSession, "userId", ada.id, betterauth.Record{"revokedAt": server.clock.Now()})
	assertOAuthError(t, server.form("/oauth2/token", codeForm(pending)), http.StatusBadRequest, "invalid_request")
}

func TestRefreshRules(t *testing.T) {
	t.Parallel()
	server := newTestServer(t)
	ada := server.signUp("ada@example.com")
	short := authorizeQuery()
	short.Set("scope", "sites:read")
	if tokens := server.tokens(codeForm(server.code(short, ada))); tokens.RefreshToken != "" {
		t.Fatal("a refresh token without offline_access")
	}
	tokens := server.connect(ada)
	for name, test := range map[string]struct {
		field, value, code string
	}{
		"other client":   {"client_id", chatClient, "invalid_grant"},
		"wider scope":    {"scope", "sites:build", "invalid_scope"},
		"other resource": {"resource", otherResource, "invalid_target"},
		"access token":   {"refresh_token", tokens.AccessToken, "invalid_grant"},
		"nothing":        {"refresh_token", "", "invalid_request"},
	} {
		response := server.form("/oauth2/token", with(refreshForm(tokens.RefreshToken), test.field, test.value))
		if response.Code != http.StatusBadRequest || decode(t, response)["error"] != test.code {
			t.Fatalf("%s: status=%d body=%s", name, response.Code, response.Body)
		}
	}
	server.mustNotWork(tokens.RefreshToken)

	// None of those used the token up. Asking for less now does not take the
	// rest away later.
	tokens = server.tokens(with(refreshForm(tokens.RefreshToken), "scope", "sites:read"))
	if tokens.Scope != "sites:read" || !slices.Equal(server.mustWork(tokens.AccessToken).Scopes, []string{"sites:read"}) {
		t.Fatalf("narrow tokens=%+v", tokens)
	}
	tokens = server.tokens(refreshForm(tokens.RefreshToken))
	if tokens.Scope != testScopes {
		t.Fatalf("full tokens=%+v", tokens)
	}

	// Signing out ends the access token, but not the connection.
	server.update(betterauth.ModelSession, "userId", ada.id, betterauth.Record{"revokedAt": server.clock.Now()})
	server.mustNotWork(tokens.AccessToken)
	tokens = server.tokens(refreshForm(tokens.RefreshToken))
	server.mustWork(tokens.AccessToken)

	server.clock.advance(DefaultRefreshTokenExpiresIn)
	assertOAuthError(t, server.form("/oauth2/token", refreshForm(tokens.RefreshToken)),
		http.StatusBadRequest, "invalid_grant")
}

func TestRefreshReuseInterval(t *testing.T) {
	t.Parallel()
	server := newTestServer(t, func(config *Config) { config.RefreshTokenReuseInterval = 30 * time.Second })
	first := server.connect(server.signUp("ada@example.com"))
	second := server.tokens(refreshForm(first.RefreshToken))
	server.clock.advance(10 * time.Second)
	again := server.tokens(refreshForm(first.RefreshToken))
	if again.AccessToken != second.AccessToken || again.RefreshToken != second.RefreshToken ||
		again.ExpiresAt != second.ExpiresAt || again.ExpiresIn != second.ExpiresIn-10 {
		t.Fatalf("again=%+v second=%+v", again, second)
	}
	// Another question does not get the kept answer, and is not theft.
	assertOAuthError(t, server.form("/oauth2/token", with(refreshForm(first.RefreshToken), "scope", "sites:read")),
		http.StatusBadRequest, "invalid_grant")
	server.mustWork(second.AccessToken)
	server.clock.advance(21 * time.Second)
	assertOAuthError(t, server.form("/oauth2/token", refreshForm(first.RefreshToken)),
		http.StatusBadRequest, "invalid_grant")
	server.mustNotWork(second.AccessToken)
}

func TestRefreshAtTheSameTime(t *testing.T) {
	t.Parallel()
	for name, open := range databases {
		if name == "sqlite" {
			// SQLite answers "database is locked" to some of the requests.
			continue
		}
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			server := newTestServerOn(t, open(t))
			tokens := server.connect(server.signUp("ada@example.com"))
			responses := make([]*httptest.ResponseRecorder, 8)
			var group sync.WaitGroup
			for index := range responses {
				group.Go(func() {
					responses[index] = server.form("/oauth2/token", refreshForm(tokens.RefreshToken))
				})
			}
			group.Wait()
			won := 0
			for _, response := range responses {
				switch response.Code {
				case http.StatusOK:
					won++
				case http.StatusBadRequest:
				default:
					t.Errorf("status=%d body=%s", response.Code, response.Body)
				}
			}
			if won != 1 {
				t.Fatalf("%d requests got tokens from one refresh token", won)
			}
			if live := rows(t, server, ModelRefreshToken); live > 2 {
				t.Fatalf("%d refresh tokens: a losing request left its own behind", live)
			}
		})
	}
}

// Whatever the order, a Disconnect that has finished leaves no tokens behind.
func TestDisconnectAtTheSameTime(t *testing.T) {
	t.Parallel()
	for name, open := range databases {
		if name == "sqlite" {
			continue // It locks the whole file, so there is no such moment.
		}
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			server := newTestServerOn(t, open(t))
			ada := server.signUp("ada@example.com")
			for round := range 40 {
				form := codeForm(server.code(authorizeQuery(), ada))
				if round%2 == 1 {
					form = refreshForm(server.tokens(form).RefreshToken)
				}
				var group sync.WaitGroup
				var response *httptest.ResponseRecorder
				var ended error
				group.Go(func() { response = server.form("/oauth2/token", form) })
				group.Go(func() {
					// Try different moments of the exchange.
					time.Sleep(time.Duration(round) * 100 * time.Microsecond)
					ended = server.manager.Disconnect(t.Context(), server.database, ada.id, webClient, "")
				})
				group.Wait()
				if ended != nil {
					t.Fatal(ended)
				}
				if response.Code != http.StatusOK && response.Code != http.StatusBadRequest {
					t.Fatalf("status=%d body=%s", response.Code, response.Body)
				}
				if rows(t, server, ModelAccessToken) != 0 || rows(t, server, ModelRefreshToken) != 0 {
					t.Fatalf("round %d: tokens outlived the disconnect", round)
				}
			}
		})
	}
}

func TestEndingAccess(t *testing.T) {
	t.Parallel()
	for name, end := range map[string]func(*testing.T, *testServer, *user, tokenResponse){
		"Disconnect": func(t *testing.T, server *testServer, ada *user, _ tokenResponse) {
			if err := server.manager.Disconnect(t.Context(), server.database, ada.id, webClient, ""); err != nil {
				t.Fatal(err)
			}
			server.open(authorizeQuery(), ada)
		},
		"DisconnectUser": func(t *testing.T, server *testServer, ada *user, _ tokenResponse) {
			if err := server.manager.DisconnectUser(t.Context(), server.database, ada.id); err != nil {
				t.Fatal(err)
			}
			server.open(authorizeQuery(), ada)
		},
		"disabled user": func(_ *testing.T, server *testServer, ada *user, _ tokenResponse) {
			server.update(betterauth.ModelUser, "id", ada.id, betterauth.Record{"disabledAt": server.clock.Now()})
		},
		"deleted user": func(t *testing.T, server *testServer, ada *user, _ tokenResponse) {
			if err := server.database.Delete(t.Context(), betterauth.DeleteQuery{
				Model: betterauth.ModelUser, Where: []betterauth.Where{betterauth.Eq("id", ada.id)},
			}); err != nil {
				t.Fatal(err)
			}
		},
		"client revokes": func(t *testing.T, server *testServer, _ *user, tokens tokenResponse) {
			response := server.form("/oauth2/revoke",
				url.Values{"client_id": {webClient}, "token": {tokens.RefreshToken}})
			if response.Code != http.StatusOK || !slices.Equal(server.revokedReasons(), []RevokeReason{RevokeClient}) {
				t.Fatalf("status=%d revoked=%v", response.Code, server.revokedReasons())
			}
		},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			server := newTestServer(t)
			ada, bob := server.signUp("ada@example.com"), server.signUp("bob@example.com")
			tokens, others := server.connect(ada), server.connect(bob)
			end(t, server, ada, tokens)
			server.mustNotWork(tokens.AccessToken)
			response := server.form("/oauth2/token", refreshForm(tokens.RefreshToken))
			if response.Code != http.StatusBadRequest {
				t.Fatalf("refresh status=%d body=%s", response.Code, response.Body)
			}
			server.mustWork(others.AccessToken)
		})
	}
}

func TestRevokeOneToken(t *testing.T) {
	t.Parallel()
	server := newTestServer(t)
	tokens := server.connect(server.signUp("ada@example.com"))
	// Another client cannot end it, and is not told that it exists.
	for _, token := range []string{tokens.RefreshToken, tokens.AccessToken, "unknown"} {
		response := server.form("/oauth2/revoke", url.Values{"client_id": {chatClient}, "token": {token}})
		if response.Code != http.StatusOK {
			t.Fatalf("status=%d", response.Code)
		}
	}
	server.mustWork(tokens.AccessToken)
	assertOAuthError(t, server.form("/oauth2/revoke", url.Values{"token": {tokens.AccessToken}}),
		http.StatusUnauthorized, "invalid_client")
	server.form("/oauth2/revoke", url.Values{"client_id": {webClient}, "token": {tokens.AccessToken}})
	server.mustNotWork(tokens.AccessToken)
	server.mustWork(server.tokens(refreshForm(tokens.RefreshToken)).AccessToken)
}

func TestVerifyChecksTheResource(t *testing.T) {
	t.Parallel()
	server := newTestServer(t)
	tokens := server.connect(server.signUp("ada@example.com"))
	for _, resource := range []string{"", otherResource, testResource + "/"} {
		if _, err := server.manager.VerifyAccessToken(t.Context(), server.database, tokens.AccessToken, resource); !errors.Is(err, ErrInvalidToken) {
			t.Fatalf("resource %q: %v", resource, err)
		}
	}
}

func TestRateLimits(t *testing.T) {
	t.Parallel()
	server := newTestServer(t, func(config *Config) {
		config.RateLimits = RateLimits{Token: RateLimit{Max: 200}, Revoke: RateLimit{Disabled: true}}
	})
	limits := map[string]int{}
	for _, rule := range server.manager.Plugin().RateLimits {
		for _, path := range []string{pathAuthorize, pathToken, pathRevoke, pathConsent} {
			if rule.Matcher(&betterauth.HookContext{Path: path}) && rule.Window == time.Minute {
				limits[path] = rule.Max
			}
		}
	}
	if len(limits) != 2 || limits[pathAuthorize] != 30 || limits[pathToken] != 200 {
		t.Fatalf("limits=%v", limits)
	}
}
