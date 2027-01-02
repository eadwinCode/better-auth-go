package betterauth_test

import (
	"context"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"slices"
	"strings"
	"sync/atomic"
	"testing"

	betterauth "github.com/eadwinCode/better-auth-go"
)

// brokenSessionWrites is a database that cannot change sessions inside a
// transaction while broken is set.
type brokenSessionWrites struct {
	betterauth.DatabaseAdapter
	broken *bool
}

func (database brokenSessionWrites) Transaction(ctx context.Context, work func(betterauth.DatabaseAdapter) error) error {
	return database.DatabaseAdapter.Transaction(ctx, func(tx betterauth.DatabaseAdapter) error {
		return work(brokenSessionWrites{DatabaseAdapter: tx, broken: database.broken})
	})
}

func (database brokenSessionWrites) UpdateMany(ctx context.Context, query betterauth.UpdateQuery) (int64, error) {
	if *database.broken && query.Model == betterauth.ModelSession {
		return 0, errors.New("database down")
	}
	return database.DatabaseAdapter.UpdateMany(ctx, query)
}

const resetEmail = "reset-order@example.com"

func signUpAndAskForReset(t *testing.T, client *testClient, mailer *captureMailer) (token string) {
	t.Helper()
	if response := client.request(t, http.MethodPost, "/sign-up/email", map[string]any{
		"email": resetEmail, "password": "old-password", "name": "Reset",
	}, false); response.Code != http.StatusOK {
		t.Fatal(response.Body.String())
	}
	client.request(t, http.MethodPost, "/forget-password", map[string]any{"email": resetEmail}, false)
	return mailer.last().Token
}

func resetTo(t *testing.T, client *testClient, token, password string) int {
	t.Helper()
	browser := &testClient{handler: client.handler, database: client.database}
	return browser.request(t, http.MethodPost, "/reset-password", map[string]any{
		"token": token, "newPassword": password,
	}, false).Code
}

func signInWith(t *testing.T, client *testClient, password string) int {
	t.Helper()
	browser := &testClient{handler: client.handler, database: client.database}
	return browser.request(t, http.MethodPost, "/sign-in/email", map[string]any{
		"email": resetEmail, "password": password,
	}, false).Code
}

func TestPasswordResetEndsSessionsBeforeTheHook(t *testing.T) {
	t.Parallel()
	var client *testClient
	ran := 0
	client, mailer := newBlackBoxServerConfig(t, func(config *betterauth.Config) {
		config.EmailPassword.RevokeSessionsOnPasswordReset = true
		config.EmailPassword.OnPasswordReset = func(context.Context, betterauth.User) error {
			ran++
			assertSessionAbsent(t, client)
			return errors.New("the application could not finish its part")
		}
	})
	token := signUpAndAskForReset(t, client, mailer)

	if code := resetTo(t, client, token, "new-password"); code != http.StatusInternalServerError {
		t.Fatalf("reset status %d, want the hook's failure", code)
	}
	if ran != 1 {
		t.Fatalf("the hook ran %d times", ran)
	}
	assertSessionAbsent(t, client)
	if old, now := signInWith(t, client, "old-password"), signInWith(t, client, "new-password"); old != http.StatusUnauthorized || now != http.StatusOK {
		t.Fatalf("sign-in with the old password %d, with the new one %d", old, now)
	}
}

func TestPasswordResetChangesNothingWhenSessionsCannotEnd(t *testing.T) {
	t.Parallel()
	broken, ran := false, 0
	client, mailer := newBlackBoxServerConfig(t, func(config *betterauth.Config) {
		config.Database = brokenSessionWrites{DatabaseAdapter: config.Database, broken: &broken}
		config.EmailPassword.RevokeSessionsOnPasswordReset = true
		config.EmailPassword.OnPasswordReset = func(context.Context, betterauth.User) error { ran++; return nil }
	})
	token := signUpAndAskForReset(t, client, mailer)

	broken = true
	if code := resetTo(t, client, token, "new-password"); code != http.StatusInternalServerError {
		t.Fatalf("reset status %d, want 500: the link is not at fault", code)
	}
	if old, now := signInWith(t, client, "old-password"), signInWith(t, client, "new-password"); old != http.StatusOK || now != http.StatusUnauthorized {
		t.Fatalf("sign-in with the old password %d, with the new one %d", old, now)
	}
	if ran != 0 {
		t.Fatal("the hook ran for a reset that did not happen")
	}

	// The link still works once the database does.
	broken = false
	if code := resetTo(t, client, token, "new-password"); code != http.StatusOK || ran != 1 {
		t.Fatalf("second try status %d, hook ran %d times", code, ran)
	}
	assertSessionAbsent(t, client)
}

// lateSignIn holds back a new session until a reset has committed.
type lateSignIn struct {
	betterauth.DatabaseAdapter
	*lateSignInState
}

type lateSignInState struct {
	armed                     atomic.Bool
	waiting, committed, saved chan struct{}
}

func (database lateSignIn) Create(ctx context.Context, query betterauth.CreateQuery) (betterauth.Record, error) {
	if query.Model != betterauth.ModelSession || !database.armed.CompareAndSwap(true, false) {
		return database.DatabaseAdapter.Create(ctx, query)
	}
	close(database.waiting)
	<-database.committed
	defer close(database.saved)
	return database.DatabaseAdapter.Create(ctx, query)
}

func (database lateSignIn) Transaction(ctx context.Context, work func(betterauth.DatabaseAdapter) error) error {
	err := database.DatabaseAdapter.Transaction(ctx, work)
	select {
	case <-database.waiting:
		close(database.committed)
		<-database.saved
	default:
	}
	return err
}

func TestPasswordResetEndsASignInThatOverlapsIt(t *testing.T) {
	t.Parallel()
	state := &lateSignInState{waiting: make(chan struct{}), committed: make(chan struct{}), saved: make(chan struct{})}
	client, mailer := newBlackBoxServerConfig(t, func(config *betterauth.Config) {
		config.Database = lateSignIn{DatabaseAdapter: config.Database, lateSignInState: state}
		config.EmailPassword.RevokeSessionsOnPasswordReset = true
	})
	token := signUpAndAskForReset(t, client, mailer)

	state.armed.Store(true)
	thief := &testClient{handler: client.handler, database: client.database}
	signedIn := make(chan int)
	go func() {
		signedIn <- thief.request(t, http.MethodPost, "/sign-in/email", map[string]any{
			"email": resetEmail, "password": "old-password",
		}, false).Code
	}()
	<-state.waiting
	if code := resetTo(t, client, token, "new-password"); code != http.StatusOK {
		t.Fatalf("reset status %d", code)
	}
	if code := <-signedIn; code != http.StatusOK {
		t.Fatalf("the overlapping sign-in got %d, so this test shows nothing", code)
	}
	assertSessionAbsent(t, thief)
}

func TestPasswordResetRunsTheHookWhenAPluginFailsAfterTheCommit(t *testing.T) {
	t.Parallel()
	failing, ran := false, 0
	client, mailer := newBlackBoxServerConfig(t, func(config *betterauth.Config) {
		config.EmailPassword.RevokeSessionsOnPasswordReset = true
		config.EmailPassword.OnPasswordReset = func(_ context.Context, user betterauth.User) error {
			if user.Email != resetEmail {
				t.Errorf("the hook got %q", user.Email)
			}
			ran++
			return nil
		}
		config.Plugins = append(config.Plugins, betterauth.Plugin{ID: "audit", DatabaseHooks: []betterauth.DatabaseHook{{
			Model: betterauth.ModelSession, Operations: []betterauth.DatabaseOperation{betterauth.DatabaseUpdateMany},
			After: func(context.Context, *betterauth.DatabaseHookContext) error {
				if failing {
					return errors.New("audit log down")
				}
				return nil
			},
		}}})
	})
	token := signUpAndAskForReset(t, client, mailer)

	failing = true
	if code := resetTo(t, client, token, "new-password"); code != http.StatusInternalServerError {
		t.Fatalf("reset status %d, want the plugin's failure", code)
	}
	if ran != 1 {
		t.Fatalf("the hook ran %d times", ran)
	}
	assertSessionAbsent(t, client)
	if code := signInWith(t, client, "new-password"); code != http.StatusOK {
		t.Fatalf("sign-in with the new password %d", code)
	}
}

// A password change writes the account and then the sessions. In the other
// order, a reset at the same moment could deadlock with it.
func TestPasswordResetWritesTheAccountBeforeTheSessions(t *testing.T) {
	t.Parallel()
	var written []string
	client, mailer := newBlackBoxServerConfig(t, func(config *betterauth.Config) {
		config.EmailPassword.RevokeSessionsOnPasswordReset = true
		config.Plugins = append(config.Plugins, betterauth.Plugin{ID: "order", DatabaseHooks: []betterauth.DatabaseHook{{
			Model: "*",
			Before: func(_ context.Context, state *betterauth.DatabaseHookContext) error {
				written = append(written, state.Model)
				return nil
			},
		}}})
	})
	token := signUpAndAskForReset(t, client, mailer)
	written = nil
	if code := resetTo(t, client, token, "new-password"); code != http.StatusOK {
		t.Fatalf("reset status %d", code)
	}
	account, session := slices.Index(written, betterauth.ModelAccount), slices.Index(written, betterauth.ModelSession)
	if account < 0 || session < account {
		t.Fatalf("written in this order: %v", written)
	}
}

// hangUp cancels the request as soon as a reset has committed.
type hangUp struct {
	betterauth.DatabaseAdapter
	cancel *context.CancelFunc
}

func (database hangUp) Transaction(ctx context.Context, work func(betterauth.DatabaseAdapter) error) error {
	err := database.DatabaseAdapter.Transaction(ctx, work)
	if *database.cancel != nil {
		(*database.cancel)()
	}
	return err
}

func (database hangUp) UpdateMany(ctx context.Context, query betterauth.UpdateQuery) (int64, error) {
	if err := ctx.Err(); err != nil {
		return 0, err
	}
	return database.DatabaseAdapter.UpdateMany(ctx, query)
}

func TestPasswordResetFinishesWhenTheBrowserIsGone(t *testing.T) {
	t.Parallel()
	var cancel context.CancelFunc
	ran := 0
	client, mailer := newBlackBoxServerConfig(t, func(config *betterauth.Config) {
		config.Database = hangUp{DatabaseAdapter: config.Database, cancel: &cancel}
		config.EmailPassword.RevokeSessionsOnPasswordReset = true
		config.EmailPassword.OnPasswordReset = func(ctx context.Context, _ betterauth.User) error {
			ran++
			if _, limited := ctx.Deadline(); !limited {
				t.Error("the hook has no time limit")
			}
			return ctx.Err()
		}
	})
	token := signUpAndAskForReset(t, client, mailer)

	ctx, stop := context.WithCancel(context.Background())
	defer stop()
	cancel = stop
	request := httptest.NewRequestWithContext(ctx, http.MethodPost, "https://auth.example.com/api/auth/reset-password",
		strings.NewReader(`{"token":"`+token+`","newPassword":"new-password"}`))
	request.Header.Set("Origin", "https://app.example.com")
	request.Header.Set("Content-Type", "application/json")
	recorder := httptest.NewRecorder()
	client.handler.ServeHTTP(recorder, request)
	if ctx.Err() == nil {
		t.Fatal("the request was not canceled, so this test shows nothing")
	}
	if recorder.Code != http.StatusOK || ran != 1 {
		t.Fatalf("reset status %d %s, hook ran %d times", recorder.Code, recorder.Body.String(), ran)
	}
}

func TestPasswordResetBlamesTheLinkOnlyWhenItIsBad(t *testing.T) {
	t.Parallel()
	failing := false
	client, mailer := newBlackBoxServerConfig(t, func(config *betterauth.Config) {
		config.Plugins = append(config.Plugins, betterauth.Plugin{ID: "lookup", DatabaseHooks: []betterauth.DatabaseHook{{
			Model: betterauth.ModelAccount, Operations: []betterauth.DatabaseOperation{betterauth.DatabaseUpdate},
			Before: func(context.Context, *betterauth.DatabaseHookContext) error {
				if failing {
					return fmt.Errorf("the plugin's own row: %w", betterauth.ErrNotFound)
				}
				return nil
			},
		}}})
	})
	token := signUpAndAskForReset(t, client, mailer)

	failing = true
	if code := resetTo(t, client, token, "new-password"); code != http.StatusInternalServerError {
		t.Fatalf("a plugin's failure gave %d, want 500", code)
	}
	failing = false
	if code := resetTo(t, client, token, "new-password"); code != http.StatusOK {
		t.Fatalf("the link did not work afterwards: %d", code)
	}
	if code := resetTo(t, client, token, "new-password"); code != http.StatusBadRequest {
		t.Fatalf("a used link gave %d, want 400", code)
	}
}

func TestPasswordResetForADeletedUserIsABadLink(t *testing.T) {
	t.Parallel()
	client, mailer := newBlackBoxServerConfig(t, nil)
	token := signUpAndAskForReset(t, client, mailer)
	if err := client.database.Delete(context.Background(), betterauth.DeleteQuery{
		Model: betterauth.ModelUser, Where: []betterauth.Where{betterauth.Eq("email", resetEmail)},
	}); err != nil {
		t.Fatal(err)
	}
	if code := resetTo(t, client, token, "new-password"); code != http.StatusBadRequest {
		t.Fatalf("reset status %d, want 400", code)
	}
}

func TestPasswordResetSaysWhenThePasswordWasChanged(t *testing.T) {
	t.Parallel()
	client, mailer := newBlackBoxServerConfig(t, func(config *betterauth.Config) {
		config.EmailPassword.OnPasswordReset = func(context.Context, betterauth.User) error { return errors.New("down") }
	})
	token := signUpAndAskForReset(t, client, mailer)
	response := client.request(t, http.MethodPost, "/reset-password", map[string]any{
		"token": token, "newPassword": "new-password",
	}, false)
	if response.Code != http.StatusInternalServerError || !strings.Contains(response.Body.String(), "The password was changed") {
		t.Fatalf("got %d %s", response.Code, response.Body.String())
	}
}

// The order matters for the same reason as in
// TestPasswordResetWritesTheAccountBeforeTheSessions.
func TestDeletingAUserWritesTheAccountBeforeTheSessions(t *testing.T) {
	t.Parallel()
	var deleted []string
	client, mailer := newBlackBoxServerConfig(t, func(config *betterauth.Config) {
		config.User.DeleteUserEnabled = true
		config.Plugins = append(config.Plugins, betterauth.Plugin{ID: "order", DatabaseHooks: []betterauth.DatabaseHook{{
			Model: "*", Operations: []betterauth.DatabaseOperation{betterauth.DatabaseDeleteMany},
			Before: func(_ context.Context, state *betterauth.DatabaseHookContext) error {
				deleted = append(deleted, state.Model)
				return nil
			},
		}}})
	})
	signUpAndAskForReset(t, client, mailer)
	deleted = nil
	if response := client.request(t, http.MethodPost, "/delete-user", map[string]any{"password": "old-password"}, true); response.Code != http.StatusOK {
		t.Fatalf("delete status %d %s", response.Code, response.Body.String())
	}
	if !slices.Equal(deleted, []string{betterauth.ModelAccount, betterauth.ModelSession}) {
		t.Fatalf("deleted in this order: %v", deleted)
	}
}
