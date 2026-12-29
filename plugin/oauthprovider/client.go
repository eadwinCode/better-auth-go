package oauthprovider

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"mime"
	"net/http"
	"net/netip"
	"net/url"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"sync"
	"time"

	betterauth "github.com/eadwinCode/better-auth-go"
)

const (
	clientFetchTimeout = 5 * time.Second
	clientMaxBytes     = 5 << 10
	// clientRetryAfter keeps a broken site from being asked on every request.
	clientRetryAfter = time.Second
)

// client is a checked Client ID Metadata Document.
type client struct {
	ID           string   `json:"client_id"`
	Name         string   `json:"client_name"`
	URI          string   `json:"client_uri"`
	LogoURI      string   `json:"logo_uri"`
	TermsURI     string   `json:"tos_uri"`
	PolicyURI    string   `json:"policy_uri"`
	Contacts     []string `json:"contacts"`
	RedirectURIs []string `json:"redirect_uris"`
	GrantTypes   []string `json:"grant_types"`
	AuthMethod   string   `json:"token_endpoint_auth_method"`
	// Some clients prefer a signed assertion but can also go without. They
	// list both here.
	AuthMethods []string `json:"token_endpoint_auth_methods_supported"`
}

// clientDirectory fetches and keeps the documents of the listed clients.
type clientDirectory struct {
	http    *http.Client
	clock   betterauth.Clock
	maxAge  time.Duration
	entries map[string]*clientEntry
}

type clientEntry struct {
	mu         sync.Mutex
	client     *client
	freshUntil time.Time
	failedAt   time.Time
	failure    error
}

func newClientDirectory(config Config) *clientDirectory {
	httpClient := &http.Client{Timeout: clientFetchTimeout}
	if config.HTTPClient != nil {
		copied := *config.HTTPClient
		httpClient = &copied
	}
	httpClient.CheckRedirect = func(*http.Request, []*http.Request) error {
		return http.ErrUseLastResponse
	}
	directory := &clientDirectory{
		http: httpClient, clock: config.Clock, maxAge: config.MetadataRevalidationInterval,
		entries: make(map[string]*clientEntry, len(config.Clients)),
	}
	for _, id := range config.Clients {
		directory.entries[id] = &clientEntry{}
	}
	return directory
}

func (directory *clientDirectory) allowed(id string) bool {
	_, exists := directory.entries[id]
	return exists
}

// find returns a listed client.
func (directory *clientDirectory) find(ctx context.Context, id string) (*client, error) {
	entry, exists := directory.entries[id]
	if !exists {
		return nil, errors.New("client_id is not permitted by this server")
	}
	// The lock is held during the fetch, so many requests make one fetch.
	entry.mu.Lock()
	defer entry.mu.Unlock()
	now := directory.clock.Now()
	if entry.client != nil && now.Before(entry.freshUntil) {
		return entry.client, nil
	}
	if entry.failure != nil && now.Sub(entry.failedAt) < clientRetryAfter {
		return nil, entry.failure
	}
	fetched, lifetime, err := directory.fetch(ctx, id)
	if err != nil {
		// A site that hangs uses up the whole pause before it fails, so the
		// pause starts now and not when the fetch began.
		entry.client, entry.failure, entry.failedAt = nil, err, directory.clock.Now()
		return nil, err
	}
	entry.client, entry.freshUntil, entry.failure = fetched, now.Add(lifetime), nil
	return fetched, nil
}

func (directory *clientDirectory) fetch(ctx context.Context, id string) (*client, time.Duration, error) {
	// Others may be waiting for this fetch, so it must not stop when the
	// first caller goes away.
	ctx, cancel := context.WithTimeout(context.WithoutCancel(ctx), clientFetchTimeout)
	defer cancel()
	request, err := http.NewRequestWithContext(ctx, http.MethodGet, id, nil)
	if err != nil {
		return nil, 0, errors.New("client_id is not a valid URL")
	}
	request.Header.Set("Accept", "application/json")
	response, err := directory.http.Do(request)
	if err != nil {
		return nil, 0, errors.New("failed to fetch metadata document")
	}
	defer func() { _ = response.Body.Close() }()
	if response.StatusCode != http.StatusOK {
		return nil, 0, fmt.Errorf("metadata document fetch returned HTTP %d", response.StatusCode)
	}
	mediaType, _, err := mime.ParseMediaType(response.Header.Get("Content-Type"))
	if err != nil || (mediaType != "application/json" &&
		(!strings.HasPrefix(mediaType, "application/") || !strings.HasSuffix(mediaType, "+json"))) {
		return nil, 0, errors.New("metadata document must be JSON")
	}
	raw, err := io.ReadAll(io.LimitReader(response.Body, clientMaxBytes+1))
	if err != nil {
		return nil, 0, errors.New("failed to fetch metadata document")
	}
	if len(raw) > clientMaxBytes {
		return nil, 0, errors.New("metadata document exceeds 5KB size limit")
	}
	parsed, err := parseClient(id, raw)
	if err != nil {
		return nil, 0, err
	}
	return parsed, min(directory.maxAge, documentLifetime(response.Header, directory.clock.Now(), directory.maxAge)), nil
}

// documentLifetime reads the cache headers of a client's site. Without any it
// returns fallback.
func documentLifetime(header http.Header, now time.Time, fallback time.Duration) time.Duration {
	directives := map[string]string{}
	for _, item := range strings.Split(strings.Join(header.Values("Cache-Control"), ","), ",") {
		name, value, _ := strings.Cut(strings.TrimSpace(item), "=")
		name = strings.ToLower(name)
		if _, repeated := directives[name]; repeated {
			value = "invalid"
		}
		directives[name] = strings.Trim(value, `"`)
	}
	for _, name := range []string{"no-store", "private", "no-cache"} {
		if _, exists := directives[name]; exists {
			return 0
		}
	}
	for _, field := range strings.Split(strings.Join(header.Values("Vary"), ","), ",") {
		if strings.TrimSpace(field) == "*" {
			return 0
		}
	}
	var age time.Duration
	if seconds, err := strconv.ParseUint(header.Get("Age"), 10, 31); err == nil {
		age = time.Duration(seconds) * time.Second
	}
	sent, err := http.ParseTime(header.Get("Date"))
	if err != nil {
		sent = now
	}
	age = max(age, now.Sub(sent))
	for _, name := range []string{"s-maxage", "max-age"} {
		if value, exists := directives[name]; exists {
			seconds, err := strconv.ParseUint(value, 10, 31)
			if err != nil {
				return 0
			}
			return max(0, time.Duration(seconds)*time.Second-age)
		}
	}
	if expires, err := http.ParseTime(header.Get("Expires")); err == nil {
		return max(0, expires.Sub(sent)-age)
	}
	return fallback
}

// forbiddenClientFields belong to the server. A document that sets one is
// refused, as in Better Auth.
var forbiddenClientFields = []string{
	"disabled", "client_secret", "client_secret_expires_at", "client_id_issued_at", "skip_consent",
	"enable_end_session", "require_pkce", "reference_id", "user_id", "resources",
	"backchannel_logout_uri", "backchannel_logout_session_required",
	"clientSecret", "clientDiscoveryId", "skipConsent", "enableEndSession", "requirePKCE", "referenceId",
	"userId", "clientId", "applicationType", "tokenEndpointAuthMethod", "redirectUris",
	"postLogoutRedirectUris", "grantTypes", "responseTypes", "scopes", "expiresAt", "createdAt",
	"updatedAt", "softwareId", "softwareVersion", "softwareStatement", "backchannelLogoutUri",
	"backchannelLogoutSessionRequired", "jwksUri", "dpopBoundAccessTokens", "subjectType",
}

func parseClient(id string, raw []byte) (*client, error) {
	var fields map[string]json.RawMessage
	if err := json.Unmarshal(raw, &fields); err != nil || fields == nil {
		return nil, errors.New("metadata document is not a JSON object")
	}
	for _, name := range forbiddenClientFields {
		if _, exists := fields[name]; exists {
			return nil, fmt.Errorf("metadata document MUST NOT contain %q", name)
		}
	}
	document := &client{}
	if err := json.Unmarshal(raw, document); err != nil {
		return nil, errors.New("metadata document has a field of the wrong type")
	}
	if document.ID != id {
		return nil, errors.New("client_id does not match the metadata document URL")
	}
	if strings.TrimSpace(document.Name) == "" {
		return nil, errors.New("client_name must be a non-empty string")
	}
	if document.AuthMethod != "" && document.AuthMethod != "none" &&
		(document.AuthMethod != "private_key_jwt" || !slices.Contains(document.AuthMethods, "none")) {
		return nil, fmt.Errorf("token_endpoint_auth_method %q is not supported", document.AuthMethod)
	}
	if len(document.RedirectURIs) == 0 || slices.ContainsFunc(document.RedirectURIs, func(uri string) bool {
		return !safeRedirectURI(uri)
	}) {
		return nil, errors.New("redirect_uris must be a non-empty array of absolute HTTP(S) or private-use URIs")
	}
	for name, value := range map[string]string{
		"client_uri": document.URI, "logo_uri": document.LogoURI,
		"tos_uri": document.TermsURI, "policy_uri": document.PolicyURI,
	} {
		if value == "" {
			continue
		}
		parsed, err := url.Parse(value)
		if err != nil || (parsed.Scheme != "https" && parsed.Scheme != "http") || parsed.User != nil ||
			!publicHost(parsed.Hostname()) {
			return nil, fmt.Errorf("%s must be a public HTTP(S) URL", name)
		}
	}
	if document.URI != "" && !sameOrigin(document.URI, id) {
		return nil, errors.New("client_uri must have the same origin as client_id")
	}
	return document, nil
}

func (client *client) allowsCode() bool {
	return len(client.GrantTypes) == 0 || slices.Contains(client.GrantTypes, grantTypeCode)
}

var dotSegment = regexp.MustCompile(`(?i)/(?:\.|%2e){1,2}(?:/|$|\?)`)

// validateClientID checks a Client ID Metadata Document address.
func validateClientID(id string) error {
	parsed, err := url.Parse(id)
	if err != nil {
		return errors.New("must be a valid URL")
	}
	if !strings.HasPrefix(id, "https://") || parsed.Host == "" || parsed.User != nil ||
		parsed.Path == "" || strings.ContainsAny(id, "#\\") {
		return errors.New("must be an https URL with a path and no user or fragment")
	}
	if dotSegment.MatchString(id) {
		return errors.New("must not contain dot segments")
	}
	if !publicHost(parsed.Hostname()) {
		return errors.New("must not point to a private address")
	}
	return nil
}

func publicHost(host string) bool {
	host = strings.ToLower(strings.TrimSuffix(host, "."))
	if address, err := netip.ParseAddr(host); err == nil {
		address = address.Unmap()
		return address.IsGlobalUnicast() && !address.IsPrivate()
	}
	return strings.Contains(host, ".") && !strings.HasSuffix(host, ".localhost") &&
		!strings.HasSuffix(host, ".internal") && !strings.HasSuffix(host, ".local")
}

func sameOrigin(left, right string) bool {
	origin := func(raw string) string {
		parsed, err := url.Parse(raw)
		if err != nil {
			return ""
		}
		port := parsed.Port()
		if port == "" {
			port = map[string]string{"https": "443", "http": "80"}[parsed.Scheme]
		}
		return parsed.Scheme + "://" + strings.ToLower(parsed.Hostname()) + ":" + port
	}
	return origin(left) == origin(right)
}

// safeRedirectURI accepts https, http on this machine, and an app's own
// scheme such as cursor://host/path or com.example.app:/path.
func safeRedirectURI(uri string) bool {
	parsed, err := url.Parse(uri)
	if err != nil || parsed.User != nil || strings.ContainsAny(uri, "#\\") {
		return false
	}
	switch parsed.Scheme {
	case "https":
		return parsed.Host != ""
	case "http":
		return loopbackHost(parsed.Hostname())
	case "", "ws", "wss", "file", "ftp", "mailto", "javascript", "data", "vbscript", "blob", "about", "view-source":
		return false
	}
	if parsed.Host != "" {
		return strings.HasPrefix(parsed.Path, "/")
	}
	return strings.Contains(parsed.Scheme, ".") && strings.HasPrefix(parsed.Path, "/") &&
		!strings.HasPrefix(uri[len(parsed.Scheme)+1:], "//")
}

func loopbackHost(host string) bool {
	if host == "localhost" {
		return true
	}
	address, err := netip.ParseAddr(host)
	return err == nil && address.IsLoopback()
}

// allowsRedirect compares whole strings. Only the port of an http loopback
// address may differ (RFC 8252 section 7.3).
func (client *client) allowsRedirect(requested string) bool {
	if !safeRedirectURI(requested) {
		return false
	}
	if slices.Contains(client.RedirectURIs, requested) {
		return true
	}
	stripped, ok := stripLoopbackPort(requested)
	return ok && slices.ContainsFunc(client.RedirectURIs, func(listed string) bool {
		candidate, ok := stripLoopbackPort(listed)
		return ok && candidate == stripped
	})
}

func stripLoopbackPort(uri string) (string, bool) {
	parsed, err := url.Parse(uri)
	if err != nil || parsed.Scheme != "http" || !loopbackHost(parsed.Hostname()) {
		return "", false
	}
	rest, found := strings.CutPrefix(uri, "http://"+parsed.Host)
	if !found {
		return "", false
	}
	return "http://" + strings.TrimSuffix(parsed.Host, ":"+parsed.Port()) + rest, true
}
