package oauthprovider

import (
	"crypto/hmac"
	"crypto/sha256"
	"encoding/base64"
	"maps"
	"net/url"
	"slices"
	"strconv"
	"strings"
	"time"
)

// Better Auth gives the login and consent pages the whole request as a signed
// query. The page sends that query back as "oauth_query". The names match
// upstream, so its browser plugin (oauthProviderClient) works here too.
const (
	paramSignature        = "sig"
	paramExpires          = "exp"
	paramIssuedAt         = "ba_iat"
	paramPostLoginCleared = "ba_pl"
	paramSignedNames      = "ba_param"
)

// signedRequest is an "oauth_query" that passed its checks.
type signedRequest struct {
	raw      string
	query    url.Values
	issuedAt time.Time
	// postLoginSession is the session that finished the post-login page.
	postLoginSession string
}

func signature(secret []byte, params url.Values) string {
	sorted := make(url.Values, len(params))
	for name, values := range params {
		sorted[name] = slices.Sorted(slices.Values(values))
	}
	mac := hmac.New(sha256.New, secret)
	// Encode sorts by name, so the order the page kept does not matter.
	mac.Write([]byte(sorted.Encode()))
	return base64.StdEncoding.EncodeToString(mac.Sum(nil))
}

func (instance *runtime) signQuery(query url.Values, now time.Time, postLoginSession string) string {
	params := withoutSigning(query)
	params.Set(paramExpires, strconv.FormatInt(now.Add(instance.config.CodeExpiresIn).Unix(), 10))
	params.Set(paramIssuedAt, strconv.FormatInt(now.UnixMilli(), 10))
	if postLoginSession != "" {
		params.Set(paramPostLoginCleared, postLoginSession)
	}
	// The names let the page drop its own parameters before it sends the
	// query back.
	params.Set(paramSignedNames, "")
	params[paramSignedNames] = slices.Sorted(maps.Keys(params))
	params.Set(paramSignature, signature(instance.config.Secret, params))
	return params.Encode()
}

// readSignedQuery returns nil for a query that is forged, changed or too old.
func (instance *runtime) readSignedQuery(raw string, now time.Time) *signedRequest {
	params, err := url.ParseQuery(strings.TrimPrefix(raw, "?"))
	if err != nil || len(params[paramSignature]) != 1 {
		return nil
	}
	given := params.Get(paramSignature)
	params.Del(paramSignature)
	if !hmac.Equal([]byte(given), []byte(signature(instance.config.Secret, params))) {
		return nil
	}
	expires, err := strconv.ParseInt(params.Get(paramExpires), 10, 64)
	if err != nil || now.After(time.Unix(expires, 0)) {
		return nil
	}
	issuedAt, err := strconv.ParseInt(params.Get(paramIssuedAt), 10, 64)
	if err != nil {
		return nil
	}
	return &signedRequest{
		raw: raw, query: withoutSigning(params), issuedAt: time.UnixMilli(issuedAt),
		postLoginSession: params.Get(paramPostLoginCleared),
	}
}

func withoutSigning(query url.Values) url.Values {
	params := maps.Clone(query)
	for _, name := range []string{
		paramSignature, paramExpires, paramIssuedAt, paramPostLoginCleared, paramSignedNames,
	} {
		params.Del(name)
	}
	return params
}

// withoutPrompt drops one prompt value once the user has done what it asks.
func withoutPrompt(query url.Values, prompt string) url.Values {
	params := maps.Clone(query)
	left := slices.DeleteFunc(strings.Fields(query.Get("prompt")), func(value string) bool {
		return value == prompt
	})
	if len(left) == 0 {
		params.Del("prompt")
	} else {
		params.Set("prompt", strings.Join(left, " "))
	}
	return params
}

func withoutMaxAge(query url.Values) url.Values {
	params := maps.Clone(query)
	params.Del("max_age")
	return params
}
