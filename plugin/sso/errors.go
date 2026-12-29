package sso

import (
	"errors"
	"net/http"

	betterauth "github.com/eadwinCode/better-auth-go"
	"github.com/russellhaering/goxmldsig/etreeutils"
)

func reservedProviderIDError() error {
	return betterauth.NewError(
		betterauth.CodeValidation,
		"This providerId is reserved and cannot be used for an SSO provider",
		http.StatusUnprocessableEntity, nil,
	)
}

func badRequest(err error) error {
	return betterauth.NewError(
		betterauth.CodeBadRequest, "Invalid SSO request.", http.StatusBadRequest, err,
	)
}

func forbidden(err error) error {
	return betterauth.NewError(
		betterauth.CodeForbidden, "SSO provider access denied.", http.StatusForbidden, err,
	)
}

func notFound(err error) error {
	return betterauth.NewError(
		betterauth.CodeNotFound, "SSO provider not found.", http.StatusNotFound, err,
	)
}

func conflict(err error) error {
	return betterauth.NewError(
		betterauth.CodeConflict, "SSO provider already exists or conflicts.", http.StatusConflict, err,
	)
}

func providerFailure(err error) error {
	return betterauth.NewError(
		betterauth.CodeProviderFailure, "SSO sign in could not be completed.",
		http.StatusBadGateway, err,
	)
}

var errSAMLElements = errors.New("sso: SAML response has too many XML elements")

func invalidState(err error) error {
	// The library can stop a little earlier than we do.
	if errors.Is(err, errSAMLElements) || errors.Is(err, etreeutils.ErrTraversalLimit) {
		return betterauth.NewError(
			betterauth.CodeBadRequest,
			"The SSO response is too large. It may list too many groups.",
			http.StatusBadRequest, err,
		)
	}
	return betterauth.NewError(
		betterauth.CodeInvalidToken, "The SSO response is invalid or expired.",
		http.StatusBadRequest, err,
	)
}

func internal(err error) error {
	return betterauth.NewError(
		betterauth.CodeInternal, "The SSO request could not be completed.",
		http.StatusInternalServerError, err,
	)
}
