package oauthprovider

import (
	stdcontext "context"
	"errors"
	"fmt"
	"net/http"
	"net/url"
	"slices"
	"strings"
	"time"

	betterauth "github.com/eadwinCode/better-auth-go"
)

// requestCookie holds the key of a request that waits for a social sign-in.
// Better Auth puts the signed query in its own OAuth state. The query itself is
// too long for a cookie: browsers drop one over 4096 bytes without a word.
const requestCookie = "__Host-better_auth_oauth_query"

type signedRequestKey struct{}

func currentRequest(context *betterauth.HookContext) *signedRequest {
	request, _ := context.Context.Value(signedRequestKey{}).(*signedRequest)
	return request
}

// takeSignedQuery removes "oauth_query" from any request body, checks it, and
// keeps it for the endpoint and for resumeAfterSignIn.
func (instance *runtime) takeSignedQuery(context *betterauth.HookContext) (*betterauth.PluginResponse, error) {
	body, ok := context.Body.(map[string]any)
	if !ok {
		return nil, nil
	}
	value, exists := body["oauth_query"]
	if !exists {
		return nil, nil
	}
	delete(body, "oauth_query")
	raw, isText := value.(string)
	if value == nil || (isText && raw == "") {
		return nil, nil
	}
	request := instance.readSignedQuery(raw, context.Clock.Now())
	if request == nil {
		return betterauth.JSONResponse(http.StatusBadRequest, map[string]string{"error": "invalid_signature"})
	}
	context.Context = stdcontext.WithValue(context.Context, signedRequestKey{}, request)
	return nil, nil
}

// resumeAfterSignIn goes on with the authorization when a response signs the
// user in. It runs after all other plugins, so a sign-in that two-factor has
// put on hold does not count.
func (instance *runtime) resumeAfterSignIn(
	context *betterauth.HookContext,
	response *betterauth.PluginResponse,
) error {
	request := currentRequest(context)
	callback := strings.HasPrefix(context.Path, "/callback/")
	if callback {
		if cookie, err := context.Request.Cookie(requestCookie); err == nil {
			if request, err = instance.takeRequest(context, cookie.Value); err != nil {
				return err
			}
			if err := setRequestCookie(response, "", -1); err != nil {
				return err
			}
		}
	}
	social := context.Path == "/sign-in/social"
	if request == nil && social {
		// This sign-in has no request, so one left over from an earlier try
		// must not catch it when it comes back.
		if _, err := context.Request.Cookie(requestCookie); err == nil {
			return setRequestCookie(response, "", -1)
		}
	}
	if request == nil || response.Status >= http.StatusBadRequest {
		return nil
	}
	if social {
		key, err := instance.keepRequest(context, request)
		if err != nil {
			return err
		}
		return setRequestCookie(response, key, int(instance.config.CodeExpiresIn/time.Second))
	}
	token := sessionTokenOf(response, context.Cookies.Name)
	if token == "" {
		return nil
	}
	issued, err := context.ResumeSession(token)
	if errors.Is(err, betterauth.ErrNoSession) {
		// Another plugin ended the session in the same response.
		return nil
	}
	if err != nil {
		return err
	}
	context.Session, context.User = &issued.Session, &issued.User

	query := withoutPrompt(request.query, "login")
	if signedInSince(issued.Session, request.issuedAt) {
		query = withoutMaxAge(query)
	}
	target, err := instance.runAuthorize(context, query, authorizeSettings{})
	var next *betterauth.PluginResponse
	if err != nil {
		next, err = oauthFailure(err)
	} else if mode := context.Headers.Get("Sec-Fetch-Mode"); callback || mode == "navigate" ||
		(mode == "" && strings.Contains(context.Headers.Get("Accept"), "text/html")) {
		next = &betterauth.PluginResponse{Status: http.StatusFound, Headers: http.Header{"Location": {target}}}
	} else {
		next, err = redirectJSON(target)
	}
	if err != nil {
		return err
	}
	// The session cookie and the CSRF token stay.
	response.Headers.Del("Location")
	response.Status, response.Body = next.Status, next.Body
	for name, values := range next.Headers {
		response.Headers[name] = values
	}
	return nil
}

// keepRequest stores the signed query and returns the key to get it back.
func (instance *runtime) keepRequest(context *betterauth.HookContext, request *signedRequest) (string, error) {
	key, err := context.GenerateToken(32)
	if err != nil {
		return "", err
	}
	id, err := context.GenerateID()
	if err != nil {
		return "", err
	}
	now := context.Clock.Now().UTC()
	if _, err := context.Database.Create(context.Context, betterauth.CreateQuery{
		Model: betterauth.ModelVerification, ForceAllowID: true,
		Data: betterauth.Record{
			"id": id, "identifier": identifierRequest, "value": betterauth.HashToken(key),
			"createdAt": now, "expiresAt": now.Add(instance.config.CodeExpiresIn),
			"metadata": map[string]any{"query": request.raw},
		},
	}); err != nil {
		return "", fmt.Errorf("oauthprovider: keep request: %w", err)
	}
	return key, nil
}

// takeRequest returns a kept request once, or nil. The signature and the time
// are checked again.
func (instance *runtime) takeRequest(context *betterauth.HookContext, key string) (*signedRequest, error) {
	row, err := missingIsNil(context.Database.ConsumeOne(context.Context, betterauth.DeleteQuery{
		Model: betterauth.ModelVerification,
		Where: []betterauth.Where{
			betterauth.Eq("identifier", identifierRequest), betterauth.Eq("value", betterauth.HashToken(key)),
		},
	}))
	if err != nil {
		return nil, fmt.Errorf("oauthprovider: take request: %w", err)
	}
	if row == nil {
		return nil, nil
	}
	return instance.readSignedQuery(metadata(row)["query"], context.Clock.Now()), nil
}

func setRequestCookie(response *betterauth.PluginResponse, value string, maxAge int) error {
	return response.SetCookie(&http.Cookie{
		Name: requestCookie, Value: value, Path: "/", MaxAge: maxAge,
		Secure: true, HttpOnly: true, SameSite: http.SameSiteLaxMode,
	})
}

// sessionTokenOf returns the session cookie a response sets.
func sessionTokenOf(response *betterauth.PluginResponse, name string) string {
	token := ""
	for _, value := range response.Headers.Values("Set-Cookie") {
		if cookie, err := http.ParseSetCookie(value); err == nil && cookie.Name == name {
			token = cookie.Value
			if cookie.MaxAge < 0 {
				token = ""
			}
		}
	}
	return token
}

// signedInSince reports whether the session is newer than the signed query,
// which means the user signed in again because the client asked for it.
func signedInSince(session betterauth.Session, issuedAt time.Time) bool {
	return !session.CreatedAt.Truncate(time.Millisecond).Before(issuedAt)
}

func missingQuery() *oauthError { return fail("invalid_request", "missing oauth query") }

// consent takes the user's Allow or Deny and returns the address the browser
// must open next.
func (instance *runtime) consent(context *betterauth.HookContext) (*betterauth.PluginResponse, error) {
	signed := currentRequest(context)
	if signed == nil {
		return oauthFailure(missingQuery())
	}
	query := signed.query
	asked := strings.Fields(query.Get("scope"))
	body, _ := context.Body.(map[string]any)
	scopes := asked
	if chosen, ok := body["scope"].(string); ok {
		scopes = unique(strings.Fields(chosen))
		if len(missing(scopes, asked)) > 0 {
			return oauthFailure(fail("invalid_request", "Scope not originally requested"))
		}
	}
	// Only a real true counts. The validator also lets the text "true" pass.
	if accept, _ := body["accept"].(bool); !accept {
		// The query is signed, so its return address was checked before.
		return redirectJSON(instance.clientURL(query.Get("redirect_uri"), query,
			fail("access_denied", "User denied access")))
	}
	if problem := refuseImpersonation(context); problem != nil {
		return oauthFailure(problem)
	}
	if slices.Contains(strings.Fields(query.Get("prompt")), "login") {
		if !signedInSince(*context.Session, signed.issuedAt) {
			return instance.resume(context, query, authorizeSettings{})
		}
		query = withoutMaxAge(withoutPrompt(query, "login"))
	}
	client, err := instance.clients.find(context.Context, query.Get("client_id"))
	if err != nil {
		return oauthFailure(fail("invalid_client", err.Error()))
	}

	data, _ := body["data"].(map[string]any)
	referenceID, err := instance.referenceID(context, FlowContext{
		Headers: context.Headers.Clone(), User: *context.User, Session: *context.Session,
		ClientID: client.ID, ClientName: client.Name,
		Resources: unique(query["resource"]), Scopes: scopes, Consenting: true, Data: data,
	})
	if err != nil {
		return nil, err
	}
	if err := storeConsent(context, client.ID, referenceID, scopes, unique(query["resource"])); err != nil {
		return nil, err
	}
	query = withoutPrompt(query, "consent")
	query.Set("scope", strings.Join(scopes, " "))
	return instance.resume(context, query, authorizeSettings{
		postLoginDone: signed.postLoginSession == context.Session.ID,
		consented:     true, referenceID: referenceID,
	})
}

func storeConsent(
	context *betterauth.HookContext,
	clientID, referenceID string,
	scopes, resources []string,
) error {
	now := context.Clock.Now().UTC()
	row, err := missingIsNil(context.Database.Update(context.Context, betterauth.UpdateQuery{
		Model: ModelConsent, Where: ownerWhere(context.User.ID, clientID, referenceID),
		Update: betterauth.Record{"scopes": scopes, "resources": resources, "updatedAt": now},
	}))
	if err != nil {
		return fmt.Errorf("oauthprovider: store consent: %w", err)
	}
	if row != nil {
		return nil
	}
	id, err := context.GenerateID()
	if err != nil {
		return err
	}
	if _, err := context.Database.Create(context.Context, betterauth.CreateQuery{
		Model: ModelConsent, ForceAllowID: true,
		Data: betterauth.Record{
			"id": id, "clientId": clientID, "userId": context.User.ID, "referenceId": optional(referenceID),
			"scopes": scopes, "resources": resources, "createdAt": now, "updatedAt": now,
		},
	}); err != nil {
		return fmt.Errorf("oauthprovider: store consent: %w", err)
	}
	return nil
}

// goOn resumes after the account, sign-up or post-login page. Nothing the
// page says is trusted: the checks run again and open the page once more if
// its work is not done.
func (instance *runtime) goOn(context *betterauth.HookContext) (*betterauth.PluginResponse, error) {
	signed := currentRequest(context)
	body, _ := context.Body.(map[string]any)
	is := func(name string) bool { value, _ := body[name].(bool); return value }
	query := url.Values(nil)
	if signed != nil {
		query = signed.query
	}
	settings := authorizeSettings{}
	switch {
	case is("selected"):
		query = withoutPrompt(query, "select_account")
	case is("created"):
		query = withoutPrompt(query, "create")
	case is("postLogin"):
		settings.postLoginDone = signed != nil && signed.postLoginSession == context.Session.ID
	default:
		return oauthFailure(fail("invalid_request", "Missing parameters"))
	}
	if signed == nil {
		return oauthFailure(missingQuery())
	}
	return instance.resume(context, query, settings)
}

func (instance *runtime) resume(
	context *betterauth.HookContext,
	query url.Values,
	settings authorizeSettings,
) (*betterauth.PluginResponse, error) {
	target, err := instance.runAuthorize(context, query, settings)
	if err != nil {
		return oauthFailure(err)
	}
	return redirectJSON(target)
}

// publicClient tells the consent page who is asking.
func (instance *runtime) publicClient(context *betterauth.HookContext) (*betterauth.PluginResponse, error) {
	client, err := instance.clients.find(context.Context, context.Query.Get("client_id"))
	if err != nil {
		return oauthFailure(&oauthError{
			status: http.StatusNotFound, code: "not_found", description: "client not found",
		})
	}
	details := map[string]any{
		"client_id": client.ID, "client_name": client.Name, "redirect_uris": client.RedirectURIs,
	}
	for name, value := range map[string]string{
		"client_uri": client.URI, "logo_uri": client.LogoURI,
		"tos_uri": client.TermsURI, "policy_uri": client.PolicyURI,
	} {
		if value != "" {
			details[name] = value
		}
	}
	if len(client.Contacts) > 0 {
		details["contacts"] = client.Contacts
	}
	return betterauth.JSONResponse(http.StatusOK, details)
}
