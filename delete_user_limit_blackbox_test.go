package betterauth_test

import (
	"net/http"
	"testing"

	betterauth "github.com/eadwinCode/better-auth-go"
)

// Someone with an open session must not guess the password without a limit.
func TestDeletingAUserCountsWrongPasswords(t *testing.T) {
	t.Parallel()
	limiter := &recordingRateLimiter{}
	client, mailer := newBlackBoxServerConfig(t, func(config *betterauth.Config) {
		config.RateLimiter = limiter
		config.User.DeleteUserEnabled = true
	})
	signUpAndAskForReset(t, client, mailer)
	try := func(password string) int {
		return client.request(t, http.MethodPost, "/delete-user", map[string]any{"password": password}, true).Code
	}
	for range 3 {
		if code := try("wrong-password"); code != http.StatusBadRequest {
			t.Fatalf("wrong password status %d", code)
		}
	}
	if count := limiter.count("delete-user"); count != 3 {
		t.Fatalf("counted %d of 3 wrong passwords", count)
	}

	// Over the limit, the right password gets the same answer as a wrong one,
	// and the user stays.
	limiter.setDeny(true)
	for _, password := range []string{"wrong-password", "old-password"} {
		if code := try(password); code != http.StatusTooManyRequests {
			t.Fatalf("status over the limit %d, want 429", code)
		}
	}
	limiter.setDeny(false)
	if code := signInWith(t, client, "old-password"); code != http.StatusOK {
		t.Fatalf("sign-in afterwards %d", code)
	}
}
