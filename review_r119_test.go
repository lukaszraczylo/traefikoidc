package traefikoidc

import (
	"errors"
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/stretchr/testify/require"
)

// The rotated refresh token is persisted even when claims extraction of the new ID token fails.
func TestRefreshToken_PersistsRotatedRefreshTokenOnClaimsExtractFailure(t *testing.T) {
	sessionManager, err := NewSessionManager(
		"test-encryption-key-32-bytes-long!!",
		false,
		"",
		"",
		0,
		NewLogger("error"),
	)
	require.NoError(t, err)
	defer sessionManager.Shutdown()

	tOidc := &TraefikOidc{
		logger:              NewLogger("error"),
		userIdentifierClaim: "email",
		sessionManager:      sessionManager,
		tokenExchanger: &EnhancedMockTokenExchanger{
			RefreshResponse: &TokenResponse{
				AccessToken:  "new-access-token",
				RefreshToken: "rotated-refresh-token",
				IDToken:      "new-id-token-jwt",
				ExpiresIn:    3600,
			},
		},
		// Verification passes; claims extraction fails.
		tokenVerifier: &EnhancedMockTokenVerifier{},
		extractClaimsFunc: func(token string) (map[string]any, error) {
			return nil, errors.New("claims decode failed")
		},
	}

	req := httptest.NewRequest(http.MethodGet, "/protected", nil)
	rw := httptest.NewRecorder()

	session, err := sessionManager.GetSession(req)
	require.NoError(t, err)
	defer session.returnToPoolSafely()

	session.SetRefreshToken("initial-refresh-token")

	refreshed := tOidc.refreshToken(rw, req, session)
	require.False(t, refreshed, "refreshToken must report failure when claims cannot be extracted")

	got := session.GetRefreshToken()
	require.Equal(t, "rotated-refresh-token", got,
		"rotated refresh token must be salvaged even when claims extraction fails")
}
