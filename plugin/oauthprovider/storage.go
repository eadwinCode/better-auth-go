package oauthprovider

import (
	"context"
	"errors"
	"fmt"
	"time"

	betterauth "github.com/eadwinCode/better-auth-go"
)

// Table names of Better Auth's oauth-provider plugin.
const (
	ModelRefreshToken = "oauthRefreshToken"
	ModelAccessToken  = "oauthAccessToken"
	ModelConsent      = "oauthConsent"

	// Codes are short-lived and used once, so they live in the core
	// verification model, as in Better Auth.
	identifierCode = "oauth-provider-code"
	// A request that waits for a social sign-in to come back.
	identifierRequest = "oauth-provider-request"
)

func providerSchema() betterauth.Schema {
	text := betterauth.FieldSchema{Type: betterauth.FieldString}
	list := betterauth.FieldSchema{Type: betterauth.FieldStringArray}
	date := betterauth.FieldSchema{Type: betterauth.FieldDate}
	required := func(field betterauth.FieldSchema) betterauth.FieldSchema {
		field.Required = true
		return field
	}
	indexed := func(field betterauth.FieldSchema) betterauth.FieldSchema {
		field.Index = true
		return field
	}
	unique := required(text)
	unique.Unique = true
	user := indexed(required(text))
	user.References = betterauth.ModelUser

	return betterauth.Schema{
		ModelRefreshToken: {Fields: map[string]betterauth.FieldSchema{
			"id":                  unique,
			"token":               unique,
			"clientId":            indexed(required(text)),
			"sessionId":           indexed(text),
			"userId":              user,
			"referenceId":         text,
			"authorizationCodeId": indexed(text),
			"resources":           list,
			"scopes":              required(list),
			"createdAt":           required(date),
			"expiresAt":           indexed(required(date)),
			// revoked is set on rotation too. The row stays, so a second use
			// can be seen.
			"revoked":                 date,
			"rotatedAt":               date,
			"rotationReplayResponse":  text,
			"rotationReplayExpiresAt": date,
		}},
		ModelAccessToken: {Fields: map[string]betterauth.FieldSchema{
			"id":                  unique,
			"token":               unique,
			"clientId":            indexed(required(text)),
			"sessionId":           indexed(text),
			"userId":              user,
			"referenceId":         text,
			"authorizationCodeId": indexed(text),
			"refreshId":           indexed(text),
			"resources":           list,
			"scopes":              required(list),
			"createdAt":           required(date),
			"expiresAt":           indexed(required(date)),
			"revoked":             date,
		}},
		ModelConsent: {Fields: map[string]betterauth.FieldSchema{
			"id":          unique,
			"clientId":    indexed(required(text)),
			"userId":      user,
			"referenceId": text,
			"resources":   list,
			"scopes":      required(list),
			"createdAt":   required(date),
			"updatedAt":   required(date),
		}},
	}
}

// ownerWhere selects the rows of one user, client and reference. An empty
// reference means rows without one, not all rows.
func ownerWhere(userID, clientID, referenceID string) []betterauth.Where {
	return []betterauth.Where{
		betterauth.Eq("userId", userID), betterauth.Eq("clientId", clientID),
		betterauth.Eq("referenceId", optional(referenceID)),
	}
}

// findActiveUser returns nil for a deleted or disabled user.
func findActiveUser(
	ctx context.Context,
	database betterauth.DatabaseAdapter,
	userID string,
) (*betterauth.User, error) {
	row, err := findOne(ctx, database, betterauth.ModelUser, betterauth.Eq("id", userID))
	if err != nil || row == nil || !date(row, "disabledAt").IsZero() {
		return nil, err
	}
	verified, _ := row["emailVerified"].(bool)
	return &betterauth.User{
		ID: text(row, "id"), Email: text(row, "email"), Name: text(row, "name"), EmailVerified: verified,
	}, nil
}

func sessionActive(
	ctx context.Context,
	database betterauth.DatabaseAdapter,
	sessionID string,
	now time.Time,
) (bool, error) {
	row, err := findOne(ctx, database, betterauth.ModelSession, betterauth.Eq("id", sessionID))
	return row != nil && date(row, "revokedAt").IsZero() && date(row, "expiresAt").After(now), err
}

func findOne(
	ctx context.Context,
	database betterauth.DatabaseAdapter,
	model string,
	where ...betterauth.Where,
) (betterauth.Record, error) {
	row, err := missingIsNil(database.FindOne(ctx, betterauth.FindOneQuery{Model: model, Where: where}))
	if err != nil {
		return nil, fmt.Errorf("oauthprovider: read %s: %w", model, err)
	}
	return row, nil
}

func deleteMany(
	ctx context.Context,
	database betterauth.DatabaseAdapter,
	model string,
	where ...betterauth.Where,
) (int64, error) {
	count, err := database.DeleteMany(ctx, betterauth.DeleteQuery{Model: model, Where: where})
	if err != nil {
		return 0, fmt.Errorf("oauthprovider: delete %s: %w", model, err)
	}
	return count, nil
}

func missingIsNil(row betterauth.Record, err error) (betterauth.Record, error) {
	if errors.Is(err, betterauth.ErrNotFound) {
		return nil, nil
	}
	return row, err
}

// optional stores an empty text as null.
func optional(value string) any {
	if value == "" {
		return nil
	}
	return value
}

func text(row betterauth.Record, field string) string {
	value, _ := row[field].(string)
	return value
}

func texts(row betterauth.Record, field string) []string {
	switch values := row[field].(type) {
	case []string:
		return values
	case []any:
		result := make([]string, 0, len(values))
		for _, value := range values {
			if item, ok := value.(string); ok {
				result = append(result, item)
			}
		}
		return result
	}
	return nil
}

func date(row betterauth.Record, field string) time.Time {
	switch value := row[field].(type) {
	case time.Time:
		return value.UTC()
	case *time.Time:
		if value != nil {
			return value.UTC()
		}
	}
	return time.Time{}
}

// metadata reads the text values of a verification row.
func metadata(row betterauth.Record) map[string]string {
	result := map[string]string{}
	switch value := row["metadata"].(type) {
	case map[string]string:
		return value
	case betterauth.Record:
		for key, item := range value {
			result[key], _ = item.(string)
		}
	case map[string]any:
		for key, item := range value {
			result[key], _ = item.(string)
		}
	}
	return result
}
