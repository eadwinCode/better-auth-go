package oauthprovider

import (
	"context"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/base64"
	"fmt"
	"io"
	"mime"
	"net/http"
	"net/url"
	"slices"
	"strings"
	"time"

	betterauth "github.com/eadwinCode/better-auth-go"
)

const (
	grantTypeCode    = "authorization_code"
	grantTypeRefresh = "refresh_token"

	maxTokenBody = 16 << 10
)

type tokenResponse struct {
	AccessToken  string `json:"access_token"`
	ExpiresIn    int64  `json:"expires_in"`
	ExpiresAt    int64  `json:"expires_at"`
	TokenType    string `json:"token_type"`
	RefreshToken string `json:"refresh_token,omitempty"`
	Scope        string `json:"scope"`
}

// tokenOwner is what a code or a refresh token stands for.
type tokenOwner struct {
	userID, clientID, sessionID, referenceID, codeID string
	// scopes and resources are what the user allowed. asked holds what this
	// request wants for the access token.
	scopes, resources           []string
	askedScopes, askedResources []string
}

func (instance *runtime) token(context *betterauth.HookContext) (*betterauth.PluginResponse, error) {
	response, err := instance.tokens(context)
	if err != nil {
		return oauthFailure(err)
	}
	return betterauth.JSONResponse(http.StatusOK, response)
}

func (instance *runtime) tokens(context *betterauth.HookContext) (*tokenResponse, error) {
	form, err := readForm(context, maxTokenBody)
	if err != nil {
		return nil, err
	}
	for _, name := range []string{
		"grant_type", "client_id", "code", "code_verifier", "redirect_uri", "refresh_token", "scope",
	} {
		if len(form[name]) > 1 {
			return nil, fail("invalid_request", name+" must not appear more than once")
		}
	}
	grantType := form.Get("grant_type")
	switch grantType {
	case "":
		return nil, fail("invalid_request", "grant_type is required")
	case grantTypeCode, grantTypeRefresh:
	default:
		return nil, fail("unsupported_grant_type", "unsupported grant_type "+grantType)
	}
	if err := instance.checkClient(context, form, http.StatusBadRequest); err != nil {
		return nil, err
	}
	if grantType == grantTypeCode {
		return instance.exchangeCode(context, form)
	}
	return instance.refresh(context, form)
}

func readForm(context *betterauth.HookContext, limit int64) (url.Values, error) {
	mediaType, _, err := mime.ParseMediaType(context.Request.Header.Get("Content-Type"))
	if err != nil || mediaType != "application/x-www-form-urlencoded" || context.Request.Body == nil {
		return nil, &oauthError{
			status: http.StatusUnsupportedMediaType, code: "invalid_request",
			description: "the body must be application/x-www-form-urlencoded",
		}
	}
	raw, err := io.ReadAll(io.LimitReader(context.Request.Body, limit+1))
	if err != nil || int64(len(raw)) > limit {
		return nil, fail("invalid_request", "the body could not be read or is too long")
	}
	form, err := url.ParseQuery(string(raw))
	if err != nil {
		return nil, fail("invalid_request", "the body is not a valid form")
	}
	return form, nil
}

// checkClient accepts a listed public client. The document is not fetched
// here: an outage of the client's site must not end its connections.
func (instance *runtime) checkClient(context *betterauth.HookContext, form url.Values, missingStatus int) error {
	// One that sends proof of who it is expects it to be checked, so say no
	// instead of ignoring it.
	const refused = "client registered for none cannot use "
	switch {
	case context.Request.Header.Get("Authorization") != "":
		return &oauthError{
			status: http.StatusUnauthorized, code: "invalid_client",
			description: refused + "client_secret_basic", challenge: "Basic",
		}
	case form.Has("client_secret"):
		return fail("invalid_client", refused+"client_secret_post")
	case form.Has("client_assertion"):
		return fail("invalid_client", refused+"private_key_jwt")
	}
	clientID := form.Get("client_id")
	if clientID == "" {
		problem := fail("invalid_request", "client_id is required")
		if missingStatus == http.StatusUnauthorized {
			problem = fail("invalid_client", "missing required credentials")
		}
		problem.status = missingStatus
		return problem
	}
	if !instance.clients.allowed(clientID) {
		return fail("invalid_client", "missing client")
	}
	return nil
}

func (instance *runtime) exchangeCode(
	context *betterauth.HookContext,
	form url.Values,
) (*tokenResponse, error) {
	if form.Get("code") == "" {
		return nil, fail("invalid_request", "code is required")
	}
	if form.Get("code_verifier") == "" {
		return nil, fail("invalid_request", "Either code_verifier or client_secret is required")
	}
	codeID := betterauth.HashToken(form.Get("code"))
	now := context.Clock.Now().UTC()
	// Taking the row out is what makes a code work once.
	row, err := missingIsNil(context.Database.ConsumeOne(context.Context, betterauth.DeleteQuery{
		Model: betterauth.ModelVerification,
		Where: []betterauth.Where{
			betterauth.Eq("identifier", identifierCode), betterauth.Eq("value", codeID),
		},
	}))
	if err != nil {
		return nil, fmt.Errorf("oauthprovider: take code: %w", err)
	}
	if row == nil {
		if err := instance.revokeCodeTokens(context, codeID); err != nil {
			return nil, err
		}
		return nil, fail("invalid_grant", "invalid code")
	}
	values := metadata(row)
	if !date(row, "expiresAt").After(now) {
		return nil, fail("invalid_grant", "invalid code")
	}
	if values["clientId"] != form.Get("client_id") {
		return nil, fail("invalid_grant", "invalid client_id")
	}
	if form.Get("redirect_uri") == "" {
		return nil, fail("invalid_request", "redirect_uri is required")
	}
	if form.Get("redirect_uri") != values["redirectUri"] {
		return nil, fail("invalid_grant", "redirect_uri mismatch")
	}
	owner := &tokenOwner{
		userID: values["userId"], clientID: values["clientId"], sessionID: values["sessionId"],
		referenceID: values["referenceId"], codeID: codeID,
		scopes: strings.Fields(values["scope"]), resources: strings.Fields(values["resource"]),
	}
	owner.askedScopes, owner.askedResources = owner.scopes, owner.resources
	if asked := unique(form["resource"]); len(asked) > 0 {
		if len(missing(asked, owner.resources)) > 0 {
			return nil, fail("invalid_target", "requested resource not authorized")
		}
		owner.askedResources = asked
	}
	if !verifierMatches(form.Get("code_verifier"), values["codeChallenge"]) {
		return nil, &oauthError{
			status: http.StatusUnauthorized, code: "invalid_request", description: "code verification failed",
		}
	}
	active, err := sessionActive(context.Context, context.Database, owner.sessionID, now)
	if err != nil {
		return nil, err
	}
	if !active {
		return nil, fail("invalid_request", "session no longer exists")
	}
	var response *tokenResponse
	err = context.Database.Transaction(context.Context, func(database betterauth.DatabaseAdapter) error {
		allowed, err := holdConsent(context.Context, database, owner, now)
		if err != nil {
			return err
		}
		if !allowed {
			return fail("invalid_grant", "invalid code")
		}
		response, err = instance.issueTokens(context, database, owner)
		return err
	})
	return response, err
}

func (instance *runtime) refresh(
	context *betterauth.HookContext,
	form url.Values,
) (*tokenResponse, error) {
	token := form.Get("refresh_token")
	if token == "" {
		return nil, fail("invalid_request", "Missing a required refresh_token for refresh_token grant")
	}
	invalid := fail("invalid_grant", "invalid refresh token")
	now := context.Clock.Now().UTC()
	row, err := findOne(context.Context, context.Database, ModelRefreshToken,
		betterauth.Eq("token", betterauth.HashToken(token)))
	if err != nil {
		return nil, err
	}
	if row == nil {
		return nil, fail("invalid_grant", "session not found")
	}
	owner := &tokenOwner{
		userID: text(row, "userId"), clientID: text(row, "clientId"), sessionID: text(row, "sessionId"),
		referenceID: text(row, "referenceId"), codeID: text(row, "authorizationCodeId"),
		scopes: texts(row, "scopes"), resources: texts(row, "resources"),
	}
	if owner.clientID != form.Get("client_id") || !date(row, "expiresAt").After(now) {
		return nil, invalid
	}
	owner.askedScopes, owner.askedResources = owner.scopes, owner.resources
	if asked := unique(form["resource"]); len(asked) > 0 {
		if len(missing(asked, owner.resources)) > 0 {
			return nil, fail("invalid_target", "requested resource invalid")
		}
		owner.askedResources = asked
	}
	if asked := unique(strings.Fields(form.Get("scope"))); len(asked) > 0 {
		if refused := missing(asked, owner.scopes); len(refused) > 0 {
			return nil, fail("invalid_scope", "unable to issue scope "+refused[0])
		}
		owner.askedScopes = asked
	}

	if !date(row, "revoked").IsZero() {
		if !date(row, "rotatedAt").IsZero() && !date(row, "rotationReplayExpiresAt").Before(now) {
			if response := keptAnswer(token, row, owner, now); response != nil {
				return response, nil
			}
			return nil, invalid
		}
		if err := instance.revokeFamily(context, owner); err != nil {
			return nil, err
		}
		return nil, invalid
	}

	// The browser session may be gone. A refresh token outlives it, but the
	// new tokens must not be tied to a session that has ended.
	active, err := sessionActive(context.Context, context.Database, owner.sessionID, now)
	if err != nil {
		return nil, err
	}
	if !active {
		owner.sessionID = ""
	}
	var response *tokenResponse
	err = context.Database.Transaction(context.Context, func(database betterauth.DatabaseAdapter) error {
		// A transaction can run again after a conflict, so start clean.
		response = nil
		allowed, err := holdConsent(context.Context, database, owner, now)
		if err != nil {
			return err
		}
		if !allowed {
			return invalid
		}
		if response, err = instance.issueTokens(context, database, owner); err != nil {
			return err
		}
		rotation := betterauth.Record{"revoked": now, "rotatedAt": now}
		if interval := instance.config.RefreshTokenReuseInterval; interval > 0 {
			sealed, err := sealReplay(token, replay{
				Scopes: owner.askedScopes, Resources: owner.askedResources, Response: *response,
			})
			if err != nil {
				return err
			}
			rotation["rotationReplayResponse"] = sealed
			rotation["rotationReplayExpiresAt"] = now.Add(interval)
		}
		// Only one of two requests at the same time finds revoked empty. The
		// other leaves the transaction, and its tokens with it.
		rotated, err := missingIsNil(database.Update(context.Context, betterauth.UpdateQuery{
			Model:  ModelRefreshToken,
			Where:  []betterauth.Where{betterauth.Eq("id", text(row, "id")), betterauth.Eq("revoked", nil)},
			Update: rotation,
		}))
		if err != nil {
			return fmt.Errorf("oauthprovider: rotate refresh token: %w", err)
		}
		if rotated == nil {
			return invalid
		}
		return nil
	})
	if err != nil {
		return nil, err
	}
	return response, nil
}

// holdConsent reports whether the user still allows this client. It also
// changes the consent row, so a Disconnect at the same moment waits for this
// transaction and then sees its tokens, or this one sees that the consent is
// gone. It must be the first step of the transaction.
func holdConsent(
	ctx context.Context,
	database betterauth.DatabaseAdapter,
	owner *tokenOwner,
	now time.Time,
) (bool, error) {
	row, err := findOne(ctx, database, ModelConsent, ownerWhere(owner.userID, owner.clientID, owner.referenceID)...)
	if err != nil || row == nil {
		return false, err
	}
	// MongoDB skips a write that changes nothing, and it keeps milliseconds.
	used := now.Truncate(time.Millisecond)
	if last := date(row, "updatedAt"); !used.After(last) {
		used = last.Add(time.Millisecond)
	}
	held, err := missingIsNil(database.Update(ctx, betterauth.UpdateQuery{
		Model: ModelConsent, Where: []betterauth.Where{betterauth.Eq("id", text(row, "id"))},
		Update: betterauth.Record{"updatedAt": used},
	}))
	if err != nil {
		return false, fmt.Errorf("oauthprovider: hold consent: %w", err)
	}
	return held != nil, nil
}

// keptAnswer returns the answer to the first use of a refresh token when the
// client asks for exactly the same thing again.
func keptAnswer(token string, row betterauth.Record, owner *tokenOwner, now time.Time) *tokenResponse {
	kept, err := openReplay(token, text(row, "rotationReplayResponse"))
	if err != nil || !sameValues(kept.Scopes, owner.askedScopes) || !sameValues(kept.Resources, owner.askedResources) {
		return nil
	}
	kept.Response.ExpiresIn = max(0, kept.Response.ExpiresAt-now.Unix())
	return &kept.Response
}

func sameValues(left, right []string) bool {
	return len(missing(left, right)) == 0 && len(missing(right, left)) == 0
}

// issueTokens makes an access token, and a refresh token if the user allowed
// offline_access.
func (instance *runtime) issueTokens(
	context *betterauth.HookContext,
	database betterauth.DatabaseAdapter,
	owner *tokenOwner,
) (*tokenResponse, error) {
	user, err := findActiveUser(context.Context, database, owner.userID)
	if err != nil {
		return nil, err
	}
	if user == nil {
		return nil, fail("invalid_user", "missing user, user may have been deleted")
	}
	now := context.Clock.Now().UTC()
	expiresAt := now.Add(instance.config.AccessTokenExpiresIn)
	response := &tokenResponse{
		TokenType: "Bearer", ExpiresIn: int64(instance.config.AccessTokenExpiresIn / time.Second),
		ExpiresAt: expiresAt.Unix(), Scope: strings.Join(owner.askedScopes, " "),
	}
	store := func(model string, expiresAt time.Time, scopes, resources []string, refreshID string) (string, string, error) {
		token, err := context.GenerateToken(32)
		if err != nil {
			return "", "", err
		}
		id, err := context.GenerateID()
		if err != nil {
			return "", "", err
		}
		data := betterauth.Record{
			"id": id, "token": betterauth.HashToken(token), "clientId": owner.clientID,
			"sessionId": optional(owner.sessionID), "userId": owner.userID,
			"referenceId": optional(owner.referenceID), "authorizationCodeId": optional(owner.codeID),
			"scopes": scopes, "resources": resources, "createdAt": now, "expiresAt": expiresAt, "revoked": nil,
		}
		if model == ModelAccessToken {
			data["refreshId"] = optional(refreshID)
		}
		if _, err := database.Create(context.Context, betterauth.CreateQuery{
			Model: model, ForceAllowID: true, Data: data,
		}); err != nil {
			return "", "", fmt.Errorf("oauthprovider: store %s: %w", model, err)
		}
		return id, token, nil
	}
	refreshID := ""
	if slices.Contains(owner.scopes, scopeOfflineAccess) {
		// The refresh token keeps everything the user allowed, even when this
		// request asks for less (RFC 6749 section 6).
		if refreshID, response.RefreshToken, err = store(ModelRefreshToken,
			now.Add(instance.config.RefreshTokenExpiresIn), owner.scopes, owner.resources, ""); err != nil {
			return nil, err
		}
	}
	_, response.AccessToken, err = store(ModelAccessToken, expiresAt, owner.askedScopes, owner.askedResources, refreshID)
	return response, err
}

// revokeCodeTokens handles a code that is not there. If it was used before,
// someone holds a copy, and the tokens made from it go (RFC 6749 section
// 4.1.2).
func (instance *runtime) revokeCodeTokens(context *betterauth.HookContext, codeID string) error {
	var found betterauth.Record
	for _, model := range []string{ModelAccessToken, ModelRefreshToken} {
		row, err := findOne(context.Context, context.Database, model, betterauth.Eq("authorizationCodeId", codeID))
		if err != nil {
			return err
		}
		if row == nil {
			continue
		}
		found = row
		if _, err := deleteMany(context.Context, context.Database, model,
			betterauth.Eq("authorizationCodeId", codeID)); err != nil {
			return err
		}
	}
	if found != nil {
		instance.tokensRevoked(context, Revocation{
			UserID: text(found, "userId"), ClientID: text(found, "clientId"),
			ReferenceID: text(found, "referenceId"), Reason: RevokeCodeReuse,
		})
	}
	return nil
}

// revokeFamily ends all access of one client to one user. Either the client
// or a thief holds an old refresh token, and there is no way to tell which.
func (instance *runtime) revokeFamily(context *betterauth.HookContext, owner *tokenOwner) error {
	where := []betterauth.Where{betterauth.Eq("clientId", owner.clientID), betterauth.Eq("userId", owner.userID)}
	err := context.Database.Transaction(context.Context, func(database betterauth.DatabaseAdapter) error {
		for _, model := range []string{ModelAccessToken, ModelRefreshToken} {
			if _, err := deleteMany(context.Context, database, model, where...); err != nil {
				return err
			}
		}
		return nil
	})
	if err != nil {
		return err
	}
	instance.tokensRevoked(context, Revocation{
		UserID: owner.userID, ClientID: owner.clientID, Reason: RevokeRefreshReuse,
	})
	return nil
}

func (instance *runtime) tokensRevoked(context *betterauth.HookContext, revocation Revocation) {
	if instance.config.OnTokensRevoked != nil {
		instance.config.OnTokensRevoked(context.Context, revocation)
	}
}

// revoke lets a client give a token back (RFC 7009). A refresh token takes
// its access tokens with it. An unknown token, or one of another client, gets
// the same answer as a success.
func (instance *runtime) revoke(context *betterauth.HookContext) (*betterauth.PluginResponse, error) {
	form, err := readForm(context, maxTokenBody)
	if err != nil {
		return oauthFailure(err)
	}
	if err := instance.checkClient(context, form, http.StatusUnauthorized); err != nil {
		return oauthFailure(err)
	}
	token := form.Get("token")
	if token == "" || len(form["token"]) > 1 {
		return oauthFailure(fail("invalid_request", "token is required"))
	}
	if err := instance.revokeToken(context, form.Get("client_id"), betterauth.HashToken(token)); err != nil {
		return nil, err
	}
	return betterauth.JSONResponse(http.StatusOK, nil)
}

func (instance *runtime) revokeToken(context *betterauth.HookContext, clientID, hash string) error {
	access, err := deleteMany(context.Context, context.Database, ModelAccessToken,
		betterauth.Eq("token", hash), betterauth.Eq("clientId", clientID))
	if err != nil || access > 0 {
		return err
	}
	row, err := findOne(context.Context, context.Database, ModelRefreshToken,
		betterauth.Eq("token", hash), betterauth.Eq("clientId", clientID))
	if err != nil || row == nil {
		return err
	}
	owner := &tokenOwner{userID: text(row, "userId"), clientID: clientID}
	revoked, err := missingIsNil(context.Database.Update(context.Context, betterauth.UpdateQuery{
		Model:  ModelRefreshToken,
		Where:  []betterauth.Where{betterauth.Eq("id", text(row, "id")), betterauth.Eq("revoked", nil)},
		Update: betterauth.Record{"revoked": context.Clock.Now().UTC()},
	}))
	if err != nil {
		return fmt.Errorf("oauthprovider: revoke refresh token: %w", err)
	}
	if revoked == nil {
		// It was rotated or revoked before, so this is a reuse.
		return instance.revokeFamily(context, owner)
	}
	if _, err := deleteMany(context.Context, context.Database, ModelAccessToken,
		betterauth.Eq("refreshId", text(row, "id"))); err != nil {
		return err
	}
	instance.tokensRevoked(context, Revocation{
		UserID: owner.userID, ClientID: clientID, ReferenceID: text(row, "referenceId"), Reason: RevokeClient,
	})
	return nil
}

func verifierMatches(verifier, challenge string) bool {
	sum := sha256.Sum256([]byte(verifier))
	return subtle.ConstantTimeCompare(
		[]byte(base64.RawURLEncoding.EncodeToString(sum[:])), []byte(challenge),
	) == 1
}
