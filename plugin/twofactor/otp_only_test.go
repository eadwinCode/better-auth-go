package twofactor

import (
	"context"
	"crypto/rand"
	"database/sql"
	"encoding/json"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	betterauth "github.com/eadwinCode/better-auth-go"
	"github.com/eadwinCode/better-auth-go/adapter/memory"
	mongoadapter "github.com/eadwinCode/better-auth-go/adapter/mongodb"
	postgresadapter "github.com/eadwinCode/better-auth-go/adapter/postgresql"
	sqliteadapter "github.com/eadwinCode/better-auth-go/adapter/sqlite"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/stdlib"
	"go.mongodb.org/mongo-driver/v2/mongo"
	"go.mongodb.org/mongo-driver/v2/mongo/options"
)

// databases are the adapters the sign-in tests run on.
var databases = map[string]func(*testing.T) betterauth.DatabaseAdapter{
	"memory":     func(*testing.T) betterauth.DatabaseAdapter { return memory.New() },
	"sqlite":     newSQLite,
	"postgresql": newPostgres,
	"mongodb":    newMongo,
}

func newSQLite(t *testing.T) betterauth.DatabaseAdapter {
	t.Helper()
	database, err := sql.Open("sqlite", "file:"+filepath.Join(t.TempDir(), "twofactor.db"))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = database.Close() })
	adapter, err := sqliteadapter.New(database)
	if err != nil {
		t.Fatal(err)
	}
	return adapter
}

// newPostgres gives each test its own PostgreSQL schema in POSTGRES_DSN.
func newPostgres(t *testing.T) betterauth.DatabaseAdapter {
	t.Helper()
	dsn := os.Getenv("POSTGRES_DSN")
	if dsn == "" {
		t.Skip("POSTGRES_DSN is not set")
	}
	config, err := pgx.ParseConfig(dsn)
	if err != nil {
		t.Fatal(err)
	}
	name := "two_factor_" + strings.ToLower(rand.Text())
	config.RuntimeParams["search_path"] = name
	database := stdlib.OpenDB(*config)
	if _, err := database.ExecContext(t.Context(), `CREATE SCHEMA "`+name+`"`); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		_, _ = database.ExecContext(context.Background(), `DROP SCHEMA "`+name+`" CASCADE`)
		_ = database.Close()
	})
	adapter, err := postgresadapter.New(database)
	if err != nil {
		t.Fatal(err)
	}
	return adapter
}

// newMongo needs a replica set in MONGODB_URI, because the plugin uses
// transactions.
func newMongo(t *testing.T) betterauth.DatabaseAdapter {
	t.Helper()
	uri := os.Getenv("MONGODB_URI")
	if uri == "" {
		t.Skip("MONGODB_URI is not set")
	}
	client, err := mongo.Connect(options.Client().ApplyURI(uri))
	if err != nil {
		t.Fatal(err)
	}
	database := client.Database("two_factor_" + strings.ToLower(rand.Text()))
	t.Cleanup(func() {
		_ = database.Drop(context.Background())
		_ = client.Disconnect(context.Background())
	})
	adapter, err := mongoadapter.New(mongoadapter.Config{Database: database})
	if err != nil {
		t.Fatal(err)
	}
	return adapter
}

// newTestServerOn is newTwoFactorTestServer on another database.
func newTestServerOn(
	t *testing.T,
	open func(*testing.T) betterauth.DatabaseAdapter,
	configure func(*Config),
) (http.Handler, betterauth.DatabaseAdapter, fixedClock, *string) {
	t.Helper()
	database := open(t)
	// The real time, because MongoDB deletes expired rows by its own clock.
	clock := fixedClock{now: time.Now().UTC().Truncate(time.Second)}
	handler, _, _, _, delivered := newTwoFactorTestServerWith(t, configure, func(config *betterauth.Config) {
		config.Database, config.Clock = database, clock
		server, err := betterauth.New(*config)
		if err != nil {
			t.Fatal(err)
		}
		switch adapter := database.(type) {
		case interface {
			Migrate(context.Context, betterauth.Schema) error
		}:
			err = adapter.Migrate(t.Context(), server.Schema())
		case interface {
			EnsureIndexes(context.Context, betterauth.Schema) error
		}:
			err = adapter.EnsureIndexes(t.Context(), server.Schema())
		}
		if err != nil {
			t.Fatal(err)
		}
		if configurable, ok := database.(betterauth.SchemaConfigurableAdapter); ok {
			if database, err = configurable.WithSchema(server.Schema()); err != nil {
				t.Fatal(err)
			}
		}
		if database, err = betterauth.WrapDatabaseAdapter(database, server.Schema()); err != nil {
			t.Fatal(err)
		}
	})
	return handler, database, clock, delivered
}

func enableOTP(t *testing.T, browser *testBrowser) {
	t.Helper()
	response := browser.request(t, http.MethodPost, "/two-factor/enable", map[string]any{
		"password": ownerPassword, "method": "otp",
	}, true)
	if response.Code != http.StatusOK {
		t.Fatalf("enable OTP: %d %s", response.Code, response.Body.String())
	}
}

func postTwoFactor(
	t *testing.T, browser *testBrowser, path string, body map[string]any, csrf bool, want int,
) {
	t.Helper()
	response := browser.request(t, http.MethodPost, "/two-factor/"+path, body, csrf)
	if response.Code != want {
		t.Fatalf("%s: got %d, want %d: %s", path, response.Code, want, response.Body.String())
	}
}

func wrongCode(code string) string {
	if code == "000000" {
		return "111111"
	}
	return "000000"
}

func assertSignedIn(t *testing.T, browser *testBrowser) {
	t.Helper()
	session := browser.request(t, http.MethodGet, "/get-session", nil, false)
	user, _ := decodeBody(t, session)["user"].(map[string]any)
	if user["twoFactorEnabled"] != true {
		t.Fatalf("no signed-in user with two-factor on: %s", session.Body.String())
	}
}

// A user who turned on emailed codes only has no twoFactor row. The code must
// still sign them in, as in Better Auth.
func TestOTPOnlyUserSignsInWithDeliveredCode(t *testing.T) {
	for name, open := range databases {
		t.Run(name, func(t *testing.T) { testOTPOnlySignIn(t, open) })
	}
}

func testOTPOnlySignIn(t *testing.T, open func(*testing.T) betterauth.DatabaseAdapter) {
	handler, database, _, delivered := newTestServerOn(t, open, nil)
	browser := newTestBrowser(handler)
	signUp(t, browser)
	enableOTP(t, browser)

	// The same user can also check a code while signed in.
	postTwoFactor(t, browser, "send-otp", map[string]any{}, true, http.StatusOK)
	session := browser.cookies["__Host-better_auth_session"].Value
	postTwoFactor(t, browser, "verify-otp", map[string]any{"code": *delivered}, true, http.StatusOK)
	if browser.cookies["__Host-better_auth_session"].Value != session {
		t.Fatal("checking a code replaced the session")
	}
	signOut(t, browser)

	signInChallenge(t, browser)
	postTwoFactor(t, browser, "send-otp", map[string]any{}, false, http.StatusOK)
	postTwoFactor(t, browser, "verify-otp",
		map[string]any{"code": wrongCode(*delivered)}, false, http.StatusUnauthorized)
	if browser.cookies["__Host-better_auth_session"] != nil {
		t.Fatal("a wrong code gave a session")
	}
	body := map[string]any{"code": *delivered, "trustDevice": true}
	postTwoFactor(t, browser, "verify-otp", body, false, http.StatusOK)
	assertSignedIn(t, browser)
	if browser.cookies[defaultTrustedCookie] == nil {
		t.Fatal("trusted-device cookie was not set")
	}

	row, err := database.FindOne(context.Background(), betterauth.FindOneQuery{
		Model: ModelTwoFactor,
		Where: []betterauth.Where{betterauth.Eq("userId", firstUserID(t, database))},
	})
	if err != nil || row != nil {
		t.Fatalf("signing in made a twoFactor row: %#v %v", row, err)
	}
}

// There is no row to count failures on, so the budget of one sign-in is what
// stops guessing.
func TestOTPOnlyChallengeStopsAfterTooManyWrongCodes(t *testing.T) {
	handler, _, _, _, delivered := newTwoFactorTestServer(t, func(config *Config) {
		config.ChallengeMaxAttempts = 2
	})
	browser := newTestBrowser(handler)
	signUp(t, browser)
	enableOTP(t, browser)
	signOut(t, browser)
	signInChallenge(t, browser)

	postTwoFactor(t, browser, "send-otp", map[string]any{}, false, http.StatusOK)
	postTwoFactor(t, browser, "verify-otp",
		map[string]any{"code": wrongCode(*delivered)}, false, http.StatusUnauthorized)
	// A new code does not give new attempts.
	postTwoFactor(t, browser, "send-otp", map[string]any{}, false, http.StatusOK)
	postTwoFactor(t, browser, "verify-otp",
		map[string]any{"code": wrongCode(*delivered)}, false, http.StatusUnauthorized)
	postTwoFactor(t, browser, "verify-otp",
		map[string]any{"code": *delivered}, false, http.StatusUnauthorized)
	postTwoFactor(t, browser, "send-otp", map[string]any{}, false, http.StatusUnauthorized)

	// Only that sign-in is stopped. A new one works.
	signInChallenge(t, browser)
	postTwoFactor(t, browser, "send-otp", map[string]any{}, false, http.StatusOK)
	postTwoFactor(t, browser, "verify-otp",
		map[string]any{"code": *delivered}, false, http.StatusOK)
}

// A signed-in check has no sign-in budget, so the code itself counts guesses.
func TestSignedInCodeStopsAfterTooManyWrongGuesses(t *testing.T) {
	for name, open := range databases {
		t.Run(name, func(t *testing.T) { testSignedInGuesses(t, open) })
	}
}

func testSignedInGuesses(t *testing.T, open func(*testing.T) betterauth.DatabaseAdapter) {
	handler, _, _, delivered := newTestServerOn(t, open, func(config *Config) {
		config.ChallengeMaxAttempts = 3
	})
	browser := newTestBrowser(handler)
	signUp(t, browser)
	enableOTP(t, browser)

	guess := func(times int) {
		t.Helper()
		for range times {
			postTwoFactor(t, browser, "verify-otp",
				map[string]any{"code": wrongCode(*delivered)}, true, http.StatusUnauthorized)
		}
	}
	postTwoFactor(t, browser, "send-otp", map[string]any{}, true, http.StatusOK)
	guess(2)
	postTwoFactor(t, browser, "verify-otp", map[string]any{"code": *delivered}, true, http.StatusOK)

	postTwoFactor(t, browser, "send-otp", map[string]any{}, true, http.StatusOK)
	guess(3)
	right := map[string]any{"code": *delivered}
	postTwoFactor(t, browser, "verify-otp", right, true, http.StatusTooManyRequests)
	postTwoFactor(t, browser, "verify-otp", right, true, http.StatusUnauthorized)

	postTwoFactor(t, browser, "send-otp", map[string]any{}, true, http.StatusOK)
	postTwoFactor(t, browser, "verify-otp", map[string]any{"code": *delivered}, true, http.StatusOK)
}

// Better Auth: "should reject unverified TOTP during sign-in and allow OTP
// fallback". An unfinished authenticator setup must not lock the user out.
func TestUnfinishedTOTPSetupKeepsOtherFactorsWorking(t *testing.T) {
	for name, open := range databases {
		t.Run(name, func(t *testing.T) { testUnfinishedTOTPSetup(t, open) })
	}
}

func testUnfinishedTOTPSetup(t *testing.T, open func(*testing.T) betterauth.DatabaseAdapter) {
	handler, database, clock, delivered := newTestServerOn(t, open, func(config *Config) {
		config.ChallengeMaxAttempts = 2
		config.AccountMaxFailedAttempts = 2
	})
	browser := newTestBrowser(handler)
	signUp(t, browser)
	enableOTP(t, browser)
	var setup struct {
		TOTPURI     string   `json:"totpURI"`
		BackupCodes []string `json:"backupCodes"`
	}
	enabled := enableTOTP(t, browser)
	secret := totpSecretFrom(t, enabled)
	if err := json.Unmarshal(enabled.Body.Bytes(), &setup); err != nil {
		t.Fatal(err)
	}
	signOut(t, browser)

	methods := signInChallenge(t, browser)["twoFactorMethods"].([]any)
	if len(methods) != 1 || methods[0] != "otp" {
		t.Fatalf("unexpected methods: %#v", methods)
	}
	code, err := totpCode(secret, clock.Now(), 30*time.Second, 6)
	if err != nil {
		t.Fatal(err)
	}
	postTwoFactor(t, browser, "verify-totp", map[string]any{"code": code}, false, http.StatusUnauthorized)
	postTwoFactor(t, browser, "send-otp", map[string]any{}, false, http.StatusOK)
	postTwoFactor(t, browser, "verify-otp", map[string]any{"code": *delivered}, false, http.StatusOK)
	assertSignedIn(t, browser)
	signOut(t, browser)

	signInChallenge(t, browser)
	backup := map[string]any{"code": setup.BackupCodes[0]}
	postTwoFactor(t, browser, "verify-backup-code", backup, false, http.StatusOK)
	assertSignedIn(t, browser)
	if stored := storedTwoFactor(t, database); stored["verified"] != false {
		t.Fatalf("signing in finished the authenticator setup: %#v", stored)
	}
	signOut(t, browser)

	// This user has a row, so the account lock counts their failures.
	signInChallenge(t, browser)
	for range 2 {
		postTwoFactor(t, browser, "send-otp", map[string]any{}, false, http.StatusOK)
		postTwoFactor(t, browser, "verify-otp",
			map[string]any{"code": wrongCode(*delivered)}, false, http.StatusUnauthorized)
	}
	signInChallenge(t, browser)
	postTwoFactor(t, browser, "send-otp", map[string]any{}, false, http.StatusTooManyRequests)
}

// Emailed codes are not a way around the password: without two-factor on,
// nothing is sent and nothing is turned on.
func TestOTPNeedsTwoFactorTurnedOn(t *testing.T) {
	handler, _, _, _, delivered := newTwoFactorTestServer(t, nil)
	browser := newTestBrowser(handler)
	signUp(t, browser)
	postTwoFactor(t, browser, "send-otp", map[string]any{}, true, http.StatusUnauthorized)

	// A sign-in that waits for its code ends when two-factor is turned off.
	enableOTP(t, browser)
	waiting := newTestBrowser(handler)
	signInChallenge(t, waiting)
	postTwoFactor(t, waiting, "send-otp", map[string]any{}, false, http.StatusOK)
	code := *delivered
	postTwoFactor(t, browser, "disable", map[string]any{"password": ownerPassword}, true, http.StatusOK)
	postTwoFactor(t, waiting, "verify-otp", map[string]any{"code": code}, false, http.StatusUnauthorized)
	// The same when a new authenticator setup is open.
	enableTOTP(t, browser)
	postTwoFactor(t, waiting, "verify-otp", map[string]any{"code": code}, false, http.StatusUnauthorized)
	postTwoFactor(t, waiting, "send-otp", map[string]any{}, false, http.StatusUnauthorized)
}
