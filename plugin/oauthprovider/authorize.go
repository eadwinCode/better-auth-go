package oauthprovider

import (
	"errors"
	"fmt"
	"net/http"
	"net/url"
	"slices"
	"strconv"
	"strings"
	"time"

	betterauth "github.com/eadwinCode/better-auth-go"
)

const maxAuthorizeQuery = 8 << 10

// oauthError is an error with a code from the OAuth specifications.
type oauthError struct {
	status      int
	code        string
	description string
	// challenge goes into WWW-Authenticate.
	challenge string
}

func (err *oauthError) Error() string { return "oauthprovider: " + err.code + ": " + err.description }

func fail(code, description string) *oauthError {
	return &oauthError{status: http.StatusBadRequest, code: code, description: description}
}

// authorizeSettings says how the authorization was reached.
type authorizeSettings struct {
	// fromClient is true for the endpoint itself, false when a page of the
	// application resumes the flow.
	fromClient bool
	// postLoginDone skips the post-login page.
	postLoginDone bool
	// consented is set right after the user pressed Allow.
	consented   bool
	referenceID string
}

// authorizeRequest is a checked request from a client.
type authorizeRequest struct {
	query     url.Values
	client    *client
	redirect  string
	scopes    []string
	resources []string
	prompts   []string
}

func (request *authorizeRequest) prompt(value string) bool {
	return slices.Contains(request.prompts, value)
}

// authorize serves GET, and POST with a form body (OpenID Connect Core
// section 3.1.2.1).
func (instance *runtime) authorize(context *betterauth.HookContext) (*betterauth.PluginResponse, error) {
	query := context.Request.URL.Query()
	if context.Request.Method == http.MethodPost {
		form, err := readForm(context, maxAuthorizeQuery)
		if err != nil {
			return oauthFailure(err)
		}
		query = form
	} else if len(context.Request.URL.RawQuery) > maxAuthorizeQuery {
		return oauthFailure(fail("invalid_request", "the request is too long"))
	}
	target, err := instance.runAuthorize(context, query, authorizeSettings{fromClient: true})
	if err != nil {
		return oauthFailure(err)
	}
	return redirect(context, target)
}

// runAuthorize returns the address the browser must open next. It comes back
// here after each page, and every check runs again.
func (instance *runtime) runAuthorize(
	context *betterauth.HookContext,
	raw url.Values,
	settings authorizeSettings,
) (string, error) {
	raw = withoutSigning(raw)
	request, err := instance.checkAuthorizeQuery(context, raw)
	if err != nil {
		var problem *oauthError
		if errors.As(err, &problem) {
			return instance.clientProblem(context, raw, problem)
		}
		return "", err
	}
	if request.prompt("select_account") && instance.config.SelectAccount == nil {
		return instance.pageProblem(fail("unsupported_prompt_select_account", "unsupported prompt type"))
	}
	if request.client, err = instance.clients.find(context.Context, raw.Get("client_id")); err != nil {
		return instance.pageProblem(fail("invalid_client", err.Error()))
	}
	if !request.client.allowsCode() {
		return instance.pageProblem(fail("unauthorized_client",
			"client is not authorized to use the authorization_code grant"))
	}
	if !instance.redirectAllowed(request.client, request.redirect) {
		return instance.pageProblem(fail("invalid_redirect", "invalid redirect uri"))
	}
	// From here on a problem goes back to the client.
	if problem := instance.checkAgainstConfig(request); problem != nil {
		return instance.clientURL(request.redirect, raw, problem), nil
	}
	return instance.nextStep(context, request, settings)
}

// singleParameters may appear once. The order is upstream's, and decides
// which of several problems is reported.
var singleParameters = []string{
	"response_type", "request", "request_uri", "redirect_uri", "scope", "state", "client_id", "prompt",
	"display", "ui_locales", "max_age", "acr_values", "login_hint", "id_token_hint", "code_challenge",
	"code_challenge_method", "nonce", "claims",
}

// checkAuthorizeQuery checks the shape of a request before anything is known
// about the client.
func (instance *runtime) checkAuthorizeQuery(
	_ *betterauth.HookContext,
	query url.Values,
) (*authorizeRequest, error) {
	switch {
	case query.Has("request") && query.Has("request_uri"):
		return nil, fail("invalid_request", "request and request_uri cannot be used together")
	case query.Has("request"):
		return nil, fail("request_not_supported", "request object not supported")
	case query.Has("request_uri"):
		return nil, fail("request_uri_not_supported", "request_uri not supported")
	}
	for _, name := range singleParameters {
		if len(query[name]) > 1 {
			return nil, fail("invalid_request", name+" must not appear more than once")
		}
		value := query.Get(name)
		if !query.Has(name) {
			if name == "client_id" {
				return nil, fail("invalid_request", "client_id is required")
			}
			continue
		}
		switch name {
		case "response_type":
			if value != "code" {
				return nil, fail("unsupported_response_type", "response_type must be one of: code")
			}
		case "redirect_uri":
			if !safeRedirectURI(value) {
				return nil, fail("invalid_request", "redirect_uri: Invalid URL")
			}
		case "client_id":
			if value == "" {
				return nil, fail("invalid_request", "client_id: client_id is required")
			}
		case "prompt":
			if problem := checkPrompt(value); problem != nil {
				return nil, problem
			}
		case "max_age":
			if _, err := strconv.ParseUint(strings.TrimSpace(value), 10, 31); err != nil {
				return nil, fail("invalid_request", "max_age: max_age must be a non-negative integer")
			}
		case "code_challenge_method":
			if value != "S256" {
				return nil, fail("invalid_request", "code_challenge_method must be one of: S256")
			}
		}
	}
	for _, resource := range query["resource"] {
		if !validResource(resource) {
			return nil, fail("invalid_request", "resource: resource must be an absolute URI")
		}
	}
	if !query.Has("response_type") {
		return nil, fail("invalid_request", "response_type is required")
	}
	return &authorizeRequest{
		query: query, redirect: query.Get("redirect_uri"), prompts: strings.Fields(query.Get("prompt")),
		resources: unique(query["resource"]),
	}, nil
}

func checkPrompt(value string) *oauthError {
	prompts := unique(strings.Fields(value))
	if len(prompts) == 0 {
		return fail("invalid_request", "prompt: prompt must include at least one value")
	}
	for _, prompt := range prompts {
		if !slices.Contains([]string{"none", "consent", "login", "create", "select_account"}, prompt) {
			return fail("invalid_request", "prompt: unsupported prompt value: "+prompt)
		}
	}
	if len(prompts) > 1 && slices.Contains(prompts, "none") {
		return fail("invalid_request", "prompt: prompt=none cannot be combined with other prompt values")
	}
	return nil
}

func (instance *runtime) checkAgainstConfig(request *authorizeRequest) *oauthError {
	request.scopes = unique(strings.Fields(request.query.Get("scope")))
	if !request.query.Has("scope") {
		request.scopes = slices.Clone(instance.config.Scopes)
		request.query.Set("scope", strings.Join(request.scopes, " "))
	}
	if invalid := missing(request.scopes, instance.config.Scopes); len(invalid) > 0 {
		return fail("invalid_scope", "The following scopes are invalid: "+strings.Join(invalid, ", "))
	}
	if request.query.Has("claims") {
		return fail("invalid_request", "openid scope must be requested when using the claims parameter")
	}
	if invalid := missing(request.resources, instance.config.Resources); len(invalid) > 0 {
		return fail("invalid_target", "requested resource "+invalid[0]+" is not configured")
	}
	if request.query.Get("code_challenge") == "" || !request.query.Has("code_challenge_method") {
		return fail("invalid_request", "pkce is required for public clients")
	}
	return nil
}

// nextStep walks through the pages in upstream's order.
func (instance *runtime) nextStep(
	context *betterauth.HookContext,
	request *authorizeRequest,
	settings authorizeSettings,
) (string, error) {
	config := &instance.config
	silent := request.prompt("none")
	now := context.Clock.Now().UTC()
	// show opens a page, or tells the client why it cannot when the client
	// asked for no pages.
	show := func(page, silentCode, silentText, postLoginSession string) (string, error) {
		if silent {
			return instance.clientURL(request.redirect, request.query, fail(silentCode, silentText)), nil
		}
		return page + separator(page) + instance.signQuery(request.query, now, postLoginSession), nil
	}

	maxAge, hasMaxAge := request.query.Get("max_age"), request.query.Has("max_age")
	fresh := false
	if context.Session != nil && hasMaxAge {
		seconds, _ := strconv.ParseInt(strings.TrimSpace(maxAge), 10, 64)
		fresh = seconds > 0 && now.Sub(context.Session.CreatedAt) <= time.Duration(seconds)*time.Second
	}
	if context.Session == nil || context.User == nil || (hasMaxAge && !fresh) ||
		request.prompt("login") || request.prompt("create") {
		page := config.LoginPage
		if request.prompt("create") && config.Signup != nil {
			page = config.Signup.Page
		}
		return show(page, "login_required", "authentication required", "")
	}
	if hasMaxAge {
		request.query = withoutMaxAge(request.query)
	}
	if problem := refuseImpersonation(context); problem != nil {
		return instance.pageProblem(problem)
	}

	flow := FlowContext{
		Headers: context.Headers.Clone(), User: *context.User, Session: *context.Session,
		ClientID: request.client.ID, ClientName: request.client.Name,
		Resources: request.resources, Scopes: request.scopes,
	}
	if settings.fromClient && config.SelectAccount != nil {
		choose := request.prompt("select_account")
		if !choose && config.SelectAccount.ShouldRedirect != nil {
			var err error
			if choose, err = config.SelectAccount.ShouldRedirect(context.Context, flow); err != nil {
				return "", err
			}
		}
		if choose {
			return show(config.SelectAccount.Page, "account_selection_required",
				"End-User account selection is required", "")
		}
	}
	if config.Signup != nil && config.Signup.ShouldRedirect != nil {
		page, err := config.Signup.ShouldRedirect(context.Context, flow)
		if err != nil {
			return "", err
		}
		if page != "" {
			if !validPage(page) {
				return "", fmt.Errorf("oauthprovider: Signup.ShouldRedirect returned an invalid page %q", page)
			}
			return show(page, "interaction_required", "End-User interaction is required", "")
		}
	}
	if !settings.postLoginDone && config.PostLogin != nil && config.PostLogin.ShouldRedirect != nil {
		choose, err := config.PostLogin.ShouldRedirect(context.Context, flow)
		if err != nil {
			return "", err
		}
		if choose {
			return show(config.PostLogin.Page, "interaction_required", "End-User interaction is required", "")
		}
	}

	if !settings.consented {
		allowed := false
		if !request.prompt("consent") {
			var err error
			if settings.referenceID, err = instance.referenceID(context, flow); err != nil {
				return "", err
			}
			if allowed, err = consentCovers(context, request, settings.referenceID); err != nil {
				return "", err
			}
		}
		if !allowed {
			postLoginSession := ""
			if config.PostLogin != nil {
				postLoginSession = context.Session.ID
			}
			return show(config.ConsentPage, "consent_required", "End-User consent is required", postLoginSession)
		}
	}
	return instance.issueCode(context, request, settings.referenceID)
}

// refuseImpersonation stops an administrator who acts as a user from giving an
// app lasting access to that user's account.
func refuseImpersonation(context *betterauth.HookContext) *oauthError {
	if context.Session.ImpersonatorID == "" {
		return nil
	}
	return fail("access_denied", "not available while acting as another user")
}

func (instance *runtime) referenceID(context *betterauth.HookContext, flow FlowContext) (string, error) {
	if instance.config.PostLogin == nil || instance.config.PostLogin.ConsentReferenceID == nil {
		return "", nil
	}
	return instance.config.PostLogin.ConsentReferenceID(context.Context, flow)
}

// consentCovers reports whether the user already allowed all of this.
func consentCovers(context *betterauth.HookContext, request *authorizeRequest, referenceID string) (bool, error) {
	row, err := findOne(context.Context, context.Database, ModelConsent,
		ownerWhere(context.User.ID, request.client.ID, referenceID)...)
	return row != nil && len(missing(request.scopes, texts(row, "scopes"))) == 0 &&
		len(missing(request.resources, texts(row, "resources"))) == 0, err
}

func (instance *runtime) issueCode(
	context *betterauth.HookContext,
	request *authorizeRequest,
	referenceID string,
) (string, error) {
	code, err := context.GenerateToken(32)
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
			"id": id, "identifier": identifierCode, "value": betterauth.HashToken(code),
			"createdAt": now, "expiresAt": now.Add(instance.config.CodeExpiresIn),
			"metadata": map[string]any{
				"userId": context.User.ID, "sessionId": context.Session.ID, "referenceId": referenceID,
				"clientId": request.client.ID, "redirectUri": request.redirect,
				"codeChallenge": request.query.Get("code_challenge"),
				"scope":         strings.Join(request.scopes, " "), "resource": strings.Join(request.resources, " "),
			},
		},
	}); err != nil {
		return "", fmt.Errorf("oauthprovider: store code: %w", err)
	}
	return instance.answerURL(request.redirect, request.query.Get("state"), url.Values{"code": {code}}, false), nil
}

func (instance *runtime) redirectAllowed(client *client, redirectURI string) bool {
	allowed := client.allowsRedirect(redirectURI)
	if instance.config.ValidateRedirectURI != nil && safeRedirectURI(redirectURI) {
		return instance.config.ValidateRedirectURI(redirectURI, slices.Clone(client.RedirectURIs), allowed)
	}
	return allowed
}

// clientProblem sends a problem to the client, but only when the client and
// its return address check out (RFC 6749 section 4.1.2.1).
func (instance *runtime) clientProblem(
	context *betterauth.HookContext,
	query url.Values,
	problem *oauthError,
) (string, error) {
	redirectURI := query.Get("redirect_uri")
	if len(query["client_id"]) == 1 && len(query["redirect_uri"]) == 1 {
		client, err := instance.clients.find(context.Context, query.Get("client_id"))
		if err == nil && instance.redirectAllowed(client, redirectURI) {
			return instance.clientURL(redirectURI, query, problem), nil
		}
	}
	return instance.pageProblem(problem)
}

// pageProblem shows a problem on this server and never sends it on.
func (instance *runtime) pageProblem(problem *oauthError) (string, error) {
	page := instance.config.ErrorURL
	if page == "" {
		return "", problem
	}
	return page + separator(page) + url.Values{
		"error": {problem.code}, "error_description": {problem.description},
	}.Encode(), nil
}

// clientURL sends a problem to a checked return address.
func (instance *runtime) clientURL(redirectURI string, query url.Values, problem *oauthError) string {
	// A client that asked for a token in the address expects its errors there
	// too, behind the "#".
	mode, kind := query.Get("response_mode"), strings.Fields(query.Get("response_type"))
	fragment := mode == "fragment" ||
		(mode != "query" && (slices.Contains(kind, "token") || slices.Contains(kind, "id_token")))
	state := ""
	if len(query["state"]) == 1 {
		state = query.Get("state")
	}
	return instance.answerURL(redirectURI, state, url.Values{
		"error": {problem.code}, "error_description": {problem.description},
	}, fragment)
}

func (instance *runtime) answerURL(redirectURI, state string, answer url.Values, fragment bool) string {
	if state != "" {
		answer.Set("state", state)
	}
	answer.Set("iss", instance.server.Load().issuer)
	if fragment {
		return redirectURI + "#" + answer.Encode()
	}
	return redirectURI + separator(redirectURI) + answer.Encode()
}

func separator(address string) string {
	switch {
	case !strings.Contains(address, "?"):
		return "?"
	case strings.HasSuffix(address, "?"), strings.HasSuffix(address, "&"):
		return ""
	}
	return "&"
}

func unique(values []string) []string {
	var result []string
	for _, value := range values {
		if !slices.Contains(result, value) {
			result = append(result, value)
		}
	}
	return result
}

// missing returns the values that are not in allowed.
func missing(values, allowed []string) []string {
	var result []string
	for _, value := range values {
		if !slices.Contains(allowed, value) {
			result = append(result, value)
		}
	}
	return result
}

// redirect answers a page load with a redirect, and a fetch with JSON: a
// fetch would follow the redirect itself and end up nowhere.
func redirect(context *betterauth.HookContext, target string) (*betterauth.PluginResponse, error) {
	if context.Headers.Get("Sec-Fetch-Mode") == "cors" ||
		strings.Contains(context.Headers.Get("Accept"), "application/json") {
		return redirectJSON(target)
	}
	return &betterauth.PluginResponse{Status: http.StatusFound, Headers: http.Header{
		"Location": {target}, "Referrer-Policy": {"no-referrer"},
	}}, nil
}

func redirectJSON(target string) (*betterauth.PluginResponse, error) {
	return betterauth.JSONResponse(http.StatusOK, map[string]any{"redirect": true, "url": target})
}

// oauthFailure answers an oauthError as JSON and passes other errors on.
func oauthFailure(err error) (*betterauth.PluginResponse, error) {
	var problem *oauthError
	if !errors.As(err, &problem) {
		return nil, err
	}
	response, err := betterauth.JSONResponse(problem.status, map[string]string{
		"error": problem.code, "error_description": problem.description,
	})
	if err == nil && problem.challenge != "" {
		response.Headers.Set("WWW-Authenticate", problem.challenge)
	}
	return response, err
}
