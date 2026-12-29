package traefikoidc

import "testing"

// An opaque Azure access token without an ID token fails closed: refresh or re-auth, whatever
// allowOpaqueTokens says.
func TestValidateAzureTokensRS_OpaqueNoIDToken_FailsClosed(t *testing.T) {
	for _, allowOpaque := range []bool{false, true} {
		oidc := &TraefikOidc{allowOpaqueTokens: allowOpaque}

		// No refresh token: force re-authentication.
		rs := &requestState{
			authenticated: true,
			accessToken:   "opaque-access-00000000", // no dots, so opaque
		}
		auth, refresh, expired := oidc.validateAzureTokensRS(rs)
		if auth || refresh || !expired {
			t.Fatalf("allowOpaque=%v, no refresh: want fail-closed (false,false,true), got (auth=%v,refresh=%v,reauth=%v)",
				allowOpaque, auth, refresh, expired)
		}

		// With a refresh token: prefer refresh, still unauthenticated.
		rs2 := &requestState{
			authenticated: true,
			accessToken:   "opaque-access-00000000",
			refreshToken:  "refresh-1111",
		}
		auth, refresh, expired = oidc.validateAzureTokensRS(rs2)
		if auth || !refresh || expired {
			t.Fatalf("allowOpaque=%v, with refresh: want (false,true,false) refresh path, got (auth=%v,refresh=%v,reauth=%v)",
				allowOpaque, auth, refresh, expired)
		}
	}
}
