package oauthprovider

import (
	"crypto/aes"
	"crypto/cipher"
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"errors"
)

const (
	replayKeyInfo = "better-auth-go/oauth-provider/rotation-replay-key/v1"
	replayAAD     = "better-auth-go/oauth-provider/rotation-replay/v1"
)

// replay is the answer to a refresh, kept for RefreshTokenReuseInterval.
type replay struct {
	Scopes    []string      `json:"scopes"`
	Resources []string      `json:"resources"`
	Response  tokenResponse `json:"response"`
}

// Better Auth encrypts the kept answer with the server secret. Go uses a key
// made from the refresh token itself, which is stored only as a hash. So the
// database and the secret together still cannot open it.
func replayAEAD(refreshToken string) (cipher.AEAD, error) {
	mac := hmac.New(sha256.New, []byte(refreshToken))
	mac.Write([]byte(replayKeyInfo))
	block, err := aes.NewCipher(mac.Sum(nil))
	if err != nil {
		return nil, err
	}
	return cipher.NewGCM(block)
}

func sealReplay(refreshToken string, value replay) (string, error) {
	plain, err := json.Marshal(value)
	if err != nil {
		return "", err
	}
	aead, err := replayAEAD(refreshToken)
	if err != nil {
		return "", err
	}
	nonce := make([]byte, aead.NonceSize())
	if _, err := rand.Read(nonce); err != nil {
		return "", err
	}
	return base64.RawURLEncoding.EncodeToString(aead.Seal(nonce, nonce, plain, []byte(replayAAD))), nil
}

func openReplay(refreshToken, sealed string) (*replay, error) {
	payload, err := base64.RawURLEncoding.DecodeString(sealed)
	if err != nil {
		return nil, err
	}
	aead, err := replayAEAD(refreshToken)
	if err != nil {
		return nil, err
	}
	if len(payload) < aead.NonceSize() {
		return nil, errors.New("oauthprovider: kept answer is too short")
	}
	plain, err := aead.Open(nil, payload[:aead.NonceSize()], payload[aead.NonceSize():], []byte(replayAAD))
	if err != nil {
		return nil, err
	}
	value := &replay{}
	return value, json.Unmarshal(plain, value)
}
