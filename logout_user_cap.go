package traefikoidc

import (
	"crypto/sha256"
	"encoding/hex"
	"strconv"
	"strings"
	"sync"
	"time"
)

// maxLogoutsPerUser caps the logouts of one user that hold their own records,
// at most 6 each, so that one user cannot fill a revocation store. A logout
// above it moves one cutoff per user name instead.
const maxLogoutsPerUser = 100

// logoutQuota counts each user's live logout records.
type logoutQuota struct {
	held  markerQuota
	until map[string]time.Time // latest expiry of a user's cutoff
	mu    sync.Mutex
}

// cutoffTTL returns how long user's cutoff must live: no shorter than any
// earlier one asked for.
func (q *logoutQuota) cutoffTTL(user string, ttl time.Duration) time.Duration {
	q.mu.Lock()
	defer q.mu.Unlock()
	if q.until == nil {
		q.until = make(map[string]time.Time)
	}
	now := time.Now()
	until := now.Add(ttl)
	if held, ok := q.until[user]; ok && held.After(until) {
		return held.Sub(now)
	}
	q.until[user] = until
	return ttl
}

// logoutCounter is a marker cache that meters logouts per user. The count lives
// with the cache, which every route shares.
type logoutCounter interface {
	AdmitLogout(user, key string, ttl time.Duration) bool
	CutoffTTL(user string, ttl time.Duration) time.Duration
}

// sessionUser names the user of a session for the cutoff: the sub of its ID
// token. Without one it is the identifier, qualified by its claim, because
// routes can read it from different claims.
func (t *TraefikOidc) sessionUser(session *SessionData) (string, string) {
	if t.extractClaimsFunc != nil && session.GetIDToken() != "" {
		claims, err := session.GetIDTokenClaims(t.extractClaimsFunc)
		if sub, ok := claims["sub"].(string); err == nil && ok && sub != "" {
			return "session-sub", sub
		}
	}
	return "session-id:" + strconv.Quote(t.userIdentifierClaim), session.GetUserIdentifier()
}

func addSubject(subs []string, sub string) []string {
	if sub == "" {
		return subs
	}
	for _, held := range subs {
		if held == sub {
			return subs
		}
	}
	return append(subs, sub)
}

// tokenOwner is what a bearer request with a token shows.
type tokenOwner struct {
	sub    string
	iat    int64
	bearer bool // the token can pass the bearer path
}

func (t *TraefikOidc) tokenOwner(token string) tokenOwner {
	if jwt, err := parseJWT(token); err == nil {
		sub, _ := jwt.Claims["sub"].(string)
		iat, _ := jwt.Claims["iat"].(float64)
		return tokenOwner{sub: sub, iat: int64(iat), bearer: t.enableBearerAuth}
	}
	if !t.enableBearerAuth || !t.allowOpaqueTokens || !t.requireTokenIntrospection {
		return tokenOwner{}
	}
	resp, err := t.introspectToken(token)
	if err != nil {
		return tokenOwner{bearer: true}
	}
	return tokenOwner{sub: resp.Sub, iat: resp.Iat, bearer: resp.Active}
}

// recordLogout ends the session's login and revokes its tokens.
func (t *TraefikOidc) recordLogout(session *SessionData, tokens []string) {
	kind, name := t.sessionUser(session)
	var subjects []string
	ttl := t.invalidationTTL()
	now := time.Now().Unix()
	notBefore := now // for bearer tokens, which carry the provider's time
	for _, token := range tokens {
		if token == "" {
			continue
		}
		if d := blacklistDuration(token); d > ttl {
			ttl = d
		}
		if jwt, err := parseJWT(token); err == nil {
			sub, _ := jwt.Claims["sub"].(string)
			subjects = addSubject(subjects, sub)
		}
	}

	user := kind + "|" + name
	counter, ok := t.sessionInvalidationCache.(logoutCounter)
	sum := sha256.Sum256([]byte(strings.Join(tokens, "\n")))
	if !ok || name == "" || counter.AdmitLogout(user, hex.EncodeToString(sum[:]), ttl) {
		t.markSessionLoggedOut(session)
		for _, token := range tokens {
			if token != "" {
				t.RevokeToken(token)
			}
		}
		return
	}

	for _, token := range tokens {
		if token == "" {
			continue
		}
		owner := t.tokenOwner(token)
		// The provider's clock can be ahead of this one.
		if owner.iat > notBefore {
			notBefore = owner.iat
		}
		subjects = addSubject(subjects, owner.sub)
		// A bearer token that shows no sub escapes the cutoff.
		if owner.sub == "" && owner.bearer {
			t.RevokeToken(token)
			continue
		}
		t.dropCachedVerdicts(token)
	}
	// A login that is already refused must not move the cutoff again, or an old
	// cookie could end the user's newer logins.
	if t.sessionMayBeRevoked(session) {
		return
	}
	ttl = counter.CutoffTTL(user, ttl)
	t.logger.Infof("User %s has %d live logouts: ending every earlier login of this user", name, maxLogoutsPerUser)
	// Login times are local, so a provider clock that runs ahead must not
	// reach the session cutoff.
	t.setUserCutoff(kind, name, now, ttl)
	for _, sub := range subjects {
		t.setUserCutoff("sub", sub, notBefore, ttl)
	}
}

// userCutoffKey is scoped by provider alone, as token revocations are.
func (t *TraefikOidc) userCutoffKey(kind, name string) string {
	return "user_cutoff:" + t.providerURL + "|" + kind + ":" + name
}

func (t *TraefikOidc) setUserCutoff(kind, name string, notBefore int64, ttl time.Duration) {
	if name == "" {
		return
	}
	if held := t.userCutoff(kind, name); held > notBefore {
		notBefore = held
	}
	t.sessionInvalidationCache.Set(t.userCutoffKey(kind, name), notBefore, ttl)
}

// userCutoff returns the time up to which the user's logins and tokens are
// refused, or 0.
func (t *TraefikOidc) userCutoff(kind, name string) int64 {
	if t.sessionInvalidationCache == nil || name == "" {
		return 0
	}
	val, found := t.sessionInvalidationCache.Get(t.userCutoffKey(kind, name))
	if !found {
		return 0
	}
	cutoff, _ := sessionInvalidationTime(val)
	return cutoff
}

// userRevocationFloor is revocationFloor raised by the cutoff of one user.
func (t *TraefikOidc) userRevocationFloor(kind, name string) int64 {
	floor := t.revocationFloor()
	if cutoff := t.userCutoff(kind, name); cutoff > floor {
		return cutoff
	}
	return floor
}
