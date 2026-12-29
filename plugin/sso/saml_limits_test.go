package sso

import (
	"bytes"
	"compress/flate"
	"context"
	"encoding/base64"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"
	"time"

	"github.com/beevik/etree"
	betterauth "github.com/eadwinCode/better-auth-go"
	"github.com/eadwinCode/better-auth-go/adapter/memory"
)

const (
	samlACS      = "https://auth.example.com/api/auth/sso/saml2/sp/acs/enterprise-saml"
	samlIssuer   = "https://idp.example.com/metadata"
	samlAudience = "https://auth.example.com/api/auth/sso/saml2/sp/metadata"
	decoy        = `<ds:Signature xmlns:ds="http://www.w3.org/2000/09/xmldsig#"/>`
)

// samlDocument is a complete response with this many group values. Each named
// part can be replaced.
func samlDocument(t *testing.T, groups int, replace ...string) *etree.Document {
	t.Helper()
	now := time.Now().UTC()
	stamp, end := now.Format(time.RFC3339), now.Add(10*time.Minute).Format(time.RFC3339)
	text := fmt.Sprintf(`<samlp:Response xmlns:samlp="urn:oasis:names:tc:SAML:2.0:protocol"`+
		` xmlns:saml="urn:oasis:names:tc:SAML:2.0:assertion" ID="_response" Version="2.0"`+
		` IssueInstant="%[1]s" Destination="%[3]s"><saml:Issuer>%[4]s</saml:Issuer>`+
		`<samlp:Status><samlp:StatusCode Value="urn:oasis:names:tc:SAML:2.0:status:Success"/></samlp:Status>`+
		`<saml:Assertion ID="_assertion" Version="2.0" IssueInstant="%[1]s"><saml:Issuer>%[4]s</saml:Issuer>`+
		`<saml:Subject><saml:NameID>ada</saml:NameID>`+
		`<saml:SubjectConfirmation Method="urn:oasis:names:tc:SAML:2.0:cm:bearer">`+
		`<saml:SubjectConfirmationData NotOnOrAfter="%[2]s" Recipient="%[3]s"/></saml:SubjectConfirmation></saml:Subject>`+
		`<saml:Conditions NotBefore="%[1]s" NotOnOrAfter="%[2]s">`+
		`<saml:AudienceRestriction><saml:Audience>%[5]s</saml:Audience></saml:AudienceRestriction></saml:Conditions>`+
		`<saml:AttributeStatement><saml:Attribute Name="email">`+
		`<saml:AttributeValue>ada@example.com</saml:AttributeValue></saml:Attribute>`+
		`<saml:Attribute Name="groups">%[6]s</saml:Attribute></saml:AttributeStatement>`+
		`</saml:Assertion></samlp:Response>`,
		stamp, end, samlACS, samlIssuer, samlAudience,
		strings.Repeat("<saml:AttributeValue>g</saml:AttributeValue>", groups))
	replaced := strings.NewReplacer(replace...).Replace(text)
	if len(replace) > 0 && replaced == text {
		t.Fatal("nothing was replaced")
	}
	document := etree.NewDocument()
	if err := document.ReadFromString(replaced); err != nil {
		t.Fatal(err)
	}
	return document
}

func countElements(root *etree.Element) int {
	count := 0
	walkElements(root, func(*etree.Element) { count++ })
	return count
}

// samlSignIn posts a response that the identity provider started.
func samlSignIn(t *testing.T, certificate string, wantSigned bool, encoded string) *httptest.ResponseRecorder {
	t.Helper()
	cipher, err := betterauth.NewAESGCMTokenCipher([]byte("0123456789abcdef0123456789abcdef"))
	if err != nil {
		t.Fatal(err)
	}
	plugin, err := New(Config{
		Cipher:            cipher,
		SAML:              SAMLPolicy{AllowIDPInitiated: true},
		OutboundURLPolicy: func(context.Context, *url.URL) error { return nil },
		DefaultProviders: []ProviderRegistration{{
			Issuer: samlIssuer, Domain: "example.com", ProviderID: "enterprise-saml",
			SAML: &SAMLConfig{
				Issuer: samlIssuer, EntryPoint: "https://idp.example.com/sso", Certificate: certificate,
				SPEntityID: samlAudience, WantAssertionsSigned: wantSigned,
			},
		}},
	})
	if err != nil {
		t.Fatal(err)
	}
	server, err := betterauth.New(betterauth.Config{
		PublicURL: "https://auth.example.com", TrustedOrigins: []string{"https://app.example.com"},
		Database: memory.New(), Mailer: runtimeMailer{}, ImpersonationAuthorizer: runtimeImpersonation{},
		ProviderTokenCipher: cipher, Plugins: []betterauth.Plugin{plugin},
	})
	if err != nil {
		t.Fatal(err)
	}
	return ssoFormRequest(t, server.Handler(), http.MethodPost, "/sso/saml2/sp/acs/enterprise-saml",
		url.Values{"SAMLResponse": {encoded}})
}

func TestSAMLResponseElementLimit(t *testing.T) {
	t.Parallel()
	key, certificate, certificatePEM := samlCertificate(t)
	// signed returns a response with this many elements. The signature comes
	// after the issuer, as identity providers write it, or at the end.
	signed := func(elements int, early bool) *etree.Document {
		parse := func(groups int) *etree.Document {
			raw, err := base64.StdEncoding.DecodeString(
				signSAMLDocument(t, key, certificate, samlDocument(t, groups), false, true))
			if err != nil {
				t.Fatal(err)
			}
			document := etree.NewDocument()
			if err = document.ReadFromBytes(raw); err != nil {
				t.Fatal(err)
			}
			return document
		}
		document := parse(elements - countElements(parse(0).Root()))
		if early {
			assertion := document.Root().SelectElement("Assertion")
			assertion.InsertChildAt(1, assertion.RemoveChild(assertion.SelectElement("Signature")))
		}
		if count := countElements(document.Root()); count != elements {
			t.Fatalf("fixture has %d elements", count)
		}
		return document
	}
	over := signed(maxSAMLElements, true)
	over.Root().SelectElement("Assertion").CreateElement("saml:Advice")
	// A signature that nobody checked yet is enough to reach the nil pointer.
	unsigned := samlDocument(t, maxSAMLElements, "<samlp:Status>", decoy+"<samlp:Status>")

	for name, test := range map[string]struct {
		document   *etree.Document
		wantSigned bool
		works      bool
	}{
		"at the limit":           {signed(maxSAMLElements, true), true, true},
		"over the limit":         {over, true, false},
		"signature at the end":   {signed(maxSAMLElements, false), true, false},
		"unsigned, over by many": {unsigned, false, false},
	} {
		response := samlSignIn(t, certificatePEM, test.wantSigned, encodeXMLDocument(t, test.document))
		if test.works {
			if response.Code >= http.StatusBadRequest {
				t.Errorf("%s: %d %s", name, response.Code, response.Body)
			}
		} else if response.Code != http.StatusBadRequest || !strings.Contains(response.Body.String(), "too large") {
			t.Errorf("%s: %d %s", name, response.Code, response.Body)
		}
	}
}

func TestSAMLNeedsAudienceAndBearer(t *testing.T) {
	t.Parallel()
	key, certificate, certificatePEM := samlCertificate(t)
	audience := "<saml:AudienceRestriction><saml:Audience>" + samlAudience + "</saml:Audience></saml:AudienceRestriction>"
	for name, test := range map[string]struct {
		replace []string
		works   bool
	}{
		"complete":       {nil, true},
		"no audience":    {[]string{audience, ""}, false},
		"other audience": {[]string{"<saml:Audience>" + samlAudience, "<saml:Audience>https://other.example.com"}, false},
		"no bearer":      {[]string{"cm:bearer", "cm:sender-vouches"}, false},
	} {
		encoded := signSAMLDocument(t, key, certificate, samlDocument(t, 1, test.replace...), false, true)
		response := samlSignIn(t, certificatePEM, true, encoded)
		if test.works != (response.Code < http.StatusBadRequest) || response.Code >= http.StatusInternalServerError {
			t.Errorf("%s: %d %s", name, response.Code, response.Body)
		}
	}
}

func TestSAMLLogoutResponseElementLimit(t *testing.T) {
	t.Parallel()
	_, _, certificatePEM := samlCertificate(t)
	sp, err := serviceProvider("enterprise-saml", &SAMLConfig{
		Issuer: samlIssuer, EntryPoint: "https://idp.example.com/sso", Certificate: certificatePEM,
		SPEntityID: samlAudience,
	}, "https://auth.example.com/api/auth")
	if err != nil {
		t.Fatal(err)
	}
	logout := func(elements int) []byte {
		return []byte(`<samlp:LogoutResponse xmlns:samlp="urn:oasis:names:tc:SAML:2.0:protocol" ID="_l">` +
			decoy + strings.Repeat("<samlp:X/>", elements) + `</samlp:LogoutResponse>`)
	}
	post := func(raw []byte) *http.Request {
		request := httptest.NewRequest(http.MethodPost, sp.SloURL.String(), strings.NewReader(
			url.Values{"SAMLResponse": {base64.StdEncoding.EncodeToString(raw)}}.Encode()))
		request.Header.Set("Content-Type", "application/x-www-form-urlencoded")
		return request
	}
	get := func(raw []byte) *http.Request {
		var packed bytes.Buffer
		writer, _ := flate.NewWriter(&packed, flate.BestCompression)
		_, _ = writer.Write(raw)
		_ = writer.Close()
		return httptest.NewRequest(http.MethodGet, sp.SloURL.String()+"?"+
			url.Values{"SAMLResponse": {base64.StdEncoding.EncodeToString(packed.Bytes())}}.Encode(), nil)
	}
	const limit = 256 << 10
	for name, build := range map[string]func([]byte) *http.Request{"POST": post, "GET": get} {
		check := func(raw []byte) error {
			request := build(raw)
			if err := boundSAMLRequest(request, limit); err != nil {
				t.Fatal(err)
			}
			return validateSAMLLogoutResponse(sp, request, limit)
		}
		if err := check(logout(maxSAMLElements)); !errors.Is(err, errSAMLElements) {
			t.Errorf("%s: many elements: %v", name, err)
		}
		// A small one reaches the library, which refuses the signature.
		if err := check(logout(1)); err == nil || errors.Is(err, errSAMLElements) {
			t.Errorf("%s: few elements: %v", name, err)
		}
	}
	bomb := bytes.Repeat([]byte(" "), limit+1)
	if err := validateSAMLLogoutResponse(sp, get(bomb), limit); err == nil {
		t.Error("a response that unpacks to too much was accepted")
	}
}
