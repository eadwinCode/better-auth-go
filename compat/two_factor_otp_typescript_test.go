package betterauth_test

import (
	"net/http"
	"testing"

	betterauth "github.com/eadwinCode/better-auth-go"
	"github.com/eadwinCode/better-auth-go/plugin/twofactor"
)

// TestBetterAuthV177TwoFactorOTPSignInCompatibility checks that emailed codes
// and backup codes sign a user in without a verified authenticator.
func TestBetterAuthV177TwoFactorOTPSignInCompatibility(t *testing.T) {
	cipher, err := betterauth.NewAESGCMTokenCipher([]byte("0123456789abcdef0123456789abcdef"))
	if err != nil {
		t.Fatal(err)
	}
	var goCode string
	manager, err := twofactor.NewManager(twofactor.Config{
		Issuer: "Compatibility", Cipher: cipher,
		DeliverOTP: func(_ *betterauth.HookContext, _ betterauth.User, code string) error {
			goCode = code
			return nil
		},
	})
	if err != nil {
		t.Fatal(err)
	}
	goClient, _ := newBlackBoxServerConfig(t, func(config *betterauth.Config) {
		config.Plugins = []betterauth.Plugin{manager.Plugin()}
	})
	ts := newTypeScriptOracle(t).clone(t)
	ts.basePath += "-2fa-otp"
	email := uniqueCompatibilityEmail("two-factor-otp")
	signupCompatibilityUser(t, goClient, ts, email, "Two Factor", compatibilityPassword)

	post := func(step, path string, goBody, tsBody map[string]any, csrf bool, want int) (oracleResponse, oracleResponse) {
		t.Helper()
		goResult := goResponse(goClient.request(t, http.MethodPost, path, goBody, csrf))
		tsResult := ts.request(t, http.MethodPost, path, tsBody, "")
		assertBothStatus(t, step, goResult, tsResult, want)
		return goResult, tsResult
	}
	same := func(step, path string, body map[string]any, csrf bool, want int) (oracleResponse, oracleResponse) {
		t.Helper()
		return post(step, path, body, body, csrf, want)
	}
	challenge := func(step string) {
		t.Helper()
		same(step+": sign out", "/sign-out", map[string]any{}, true, http.StatusOK)
		goResult, tsResult := same(step+": sign in", "/sign-in/email",
			map[string]any{"email": email, "password": compatibilityPassword}, false, http.StatusOK)
		for implementation, result := range map[string]oracleResponse{"Go": goResult, "TypeScript": tsResult} {
			body := decodeObject(t, result.body)
			methods, _ := body["twoFactorMethods"].([]any)
			if body["twoFactorRedirect"] != true || len(methods) != 1 || methods[0] != "otp" {
				t.Fatalf("%s %s: unexpected challenge: %s", step, implementation, result.body)
			}
		}
	}
	signedIn := func(step string) {
		t.Helper()
		for implementation, result := range map[string]oracleResponse{
			"Go":         goResponse(goClient.request(t, http.MethodGet, "/get-session", nil, false)),
			"TypeScript": ts.request(t, http.MethodGet, "/get-session", nil, ""),
		} {
			user, _ := decodeObject(t, result.body)["user"].(map[string]any)
			if user["email"] != email || user["twoFactorEnabled"] != true {
				t.Fatalf("%s: %s has no session: %s", step, implementation, result.body)
			}
		}
	}
	emailedCode := func(step string) {
		t.Helper()
		same(step+": send", "/two-factor/send-otp", map[string]any{}, false, http.StatusOK)
		tsCode := ts.latestMail(t, "two-factor", email).Token
		wrong := "000000"
		if goCode == wrong || tsCode == wrong {
			wrong = "111111"
		}
		if goCode == wrong || tsCode == wrong {
			wrong = "222222"
		}
		same(step+": wrong code", "/two-factor/verify-otp",
			map[string]any{"code": wrong}, false, http.StatusUnauthorized)
		post(step+": right code", "/two-factor/verify-otp",
			map[string]any{"code": goCode}, map[string]any{"code": tsCode}, false, http.StatusOK)
		signedIn(step)
	}

	same("enable", "/two-factor/enable",
		map[string]any{"password": compatibilityPassword, "method": "otp"}, true, http.StatusOK)
	challenge("emailed codes only")
	emailedCode("emailed codes only")

	goSetup, tsSetup := same("start authenticator setup", "/two-factor/enable",
		map[string]any{"password": compatibilityPassword}, true, http.StatusOK)
	challenge("unfinished setup")
	emailedCode("unfinished setup")

	backupCode := func(result oracleResponse) map[string]any {
		t.Helper()
		codes, _ := decodeObject(t, result.body)["backupCodes"].([]any)
		if len(codes) == 0 {
			t.Fatalf("no backup codes: %s", result.body)
		}
		return map[string]any{"code": codes[0]}
	}
	challenge("backup code")
	post("backup code", "/two-factor/verify-backup-code",
		backupCode(goSetup), backupCode(tsSetup), false, http.StatusOK)
	signedIn("backup code")
}
