# Changelog

All notable changes to this project are documented in this file.

The format follows [Keep a Changelog](https://keepachangelog.com/en/1.1.0/).

## [Unreleased]

### Fixed

- **A stale session cookie no longer locks a user out.** A cookie that the
  plugin could not decode made the session save fail, so the login callback
  returned 500 until the cookie expired. The save now overwrites that cookie.
  If a stale cookie and a valid cookie have the same name, the plugin reads the
  valid one. With `hostOnlyCookies`, a repeated name is still rejected. Unused
  chunk cookies that the plugin cannot decode stay until they expire, so forged
  cookies cannot inflate the response.

### Security

- **Introspection rejects other token kinds.** A refresh token or ID token that
  the provider reported as active passed as an access token. A response with a
  `token_use` or `typ` of `id`, `id_token`, `refresh`, `refresh_token`,
  `offline`, `logout` or `logout+jwt` (any case) is now rejected.
- **Rejected refresh grants no longer stop refresh for all users.** Three
  `invalid_grant` answers for single users opened the shared refresh circuit
  breaker. It now ignores client errors other than `408` and `429`.
- **Caches do not cross TLS trust settings.** An instance with strict TLS used
  the metadata, keys and token verdicts that an instance with
  `insecureSkipVerify` or another CA bundle fetched. Cache keys now contain a
  fingerprint of these settings. Instances with the default settings keep their
  keys.
- **Logout by the identity provider reaches routes with another audience.**
  Back-channel and front-channel logout records were scoped by audience, so a
  sibling route with the same provider and client did not see them. Records now
  have the scope of the provider URL and the client. Records of earlier
  releases stay valid on the audience that wrote them. During a rolling upgrade,
  a replica of an earlier release with a custom `audience` does not see new
  records.
- **A revoked token no longer passes with another signature text.** The
  blacklist named a JWT by its raw string. Other base64url text for the same
  signature, or the second ECDSA signature, passed again. A revocation now
  names the header and payload. Records of earlier releases stay valid.
- **Allow lists fold ASCII letters only.** Unicode case folding maps `İ`
  (U+0130) to `i` and the Kelvin sign (U+212A) to `k`, so another account could
  match an `allowedUsers` or `allowedUserDomains` entry. An entry with a
  non-ASCII letter now matches only the same case of that letter.
- **A claim value with a delimiter no longer adds header list entries.** A list
  value such as `dev,admin` reached upstream as two groups through a header
  template. Templates now receive claims without list values and map keys that
  contain `,`, `;` or `|`, and without such scalar `groups` or `roles` claims.
  This also removes distinguished names, such as LDAP group names, from these
  headers. A template that writes every value through `toJson` keeps all values.
- **`allowedUserDomains` trusts only `sub` for bearer tokens.** The domain rule
  matched any claim that `bearerIdentifierClaim` named, including claims that a
  user can edit. With another claim than `sub`, list the bearer identifiers in
  `allowedUsers`, or bearer requests get `403`.
- **Authentication bypass on excluded paths (GHSA-cmqq-2cp6-g7x9).** A path
  such as `/favicon/..%3b/admin` matched an excluded prefix, but some
  upstreams resolve it to a protected resource. A path with a `.` or `..`
  segment (also before `;`), an empty name before `;`, `\`, a leftover `%`
  or an encoded `/` now needs authentication. This also applies to harmless
  paths such as `/public/./page`.
- **New `hostOnlyCookies` option against cookie tossing (default off).**
  Session cookies carry a `Domain`, so another host under the parent domain
  can plant cookies with the same names. With the option, cookies use the
  `__Host-` prefix without a `Domain`, and repeated names are ignored. Without
  it, nothing changes.
- **Outbound redirects are checked.** Requests to the provider followed any
  redirect. Every hop now has the rules of a discovered endpoint, and a
  redirect from https to http is refused. A request with client credentials
  (token, revocation, introspection, registration) does not follow a redirect
  to another host or port. A provider that relies on such a redirect needs its
  final URL in the configuration or discovery document.
- **A cross-site request no longer logs a user out.** A link or redirect on
  another site ended the session. A request to `logoutURL` with
  `Sec-Fetch-Site: cross-site` now gets `403`. A logout link on another site,
  such as an identity provider portal, stops working. Use front-channel or
  back-channel logout for that case. Requests without the header still work.
- **`stripAuthCookies` applies to every forwarded request.** Excluded paths,
  SSE, WebSocket and CORS preflight requests still carried the session cookies
  to the backend. Backends on those paths no longer receive them.
- **Session cookie chunks are bound to one save.** Chunks of different saves
  could be combined. Every chunk now carries a save id and a digest of the
  full payload, and chunks with different stamps reject the session.
  Decompression above the size cap now fails instead of truncating. Cookies
  without the stamp pass the gzip checksum until they expire
  (`sessionMaxAge`). An older replica, during a rolling upgrade or after a
  rollback, saves new data under the old stamp. In this release a digest
  mismatch is therefore accepted when all stamps are equal, and only the gzip
  checksum protects such a set. One case still ends the session: an older
  replica saves a stamped session with more chunks than before, so the new
  chunks have no stamp. The user then signs in again.
- **More path spellings need authentication on excluded paths.** This applies
  to a segment of only dots and spaces (`..%20`, `...`), control bytes,
  invalid UTF-8 and Unicode lookalikes of `.`, `/`, `\`, `%` and `;`. A file
  extension now extends an excluded path only on the last segment, so
  `/public` still covers `/public.json` but not `/public.x/admin` or
  `/public.x/`.
- A request that skips authentication (excluded path or CORS preflight) no
  longer forwards a client value for a header named in `headers`.
- **Other spellings of owned headers are removed.** A header such as
  `X_User_Groups` or `X.Forwarded.User` reached upstreams that read it as
  `X-User-Groups`. Every forwarding path now removes all spellings of the
  identity headers and of the names in `headers`, in headers and in request
  trailers. `Authorization` is not affected.
- **SSE and WebSocket requests verify the session tokens.** A logged-out
  cookie opened streams. The request now gets `401` when a session token is
  revoked, or when its signature, issuer or audience is wrong. An expired token
  still passes. These requests now wait for provider initialization, and get
  `503` while provider metadata is unavailable. The wait comes
  before the session checks, so dynamic client registration can set the client
  id first.
- **Logout now holds against refresh and older cookie copies.** The refresh
  grant used a logged-out refresh token and restored the session. An older copy
  of the cookie also kept working. The middleware now refuses a revoked refresh
  token and rejects every copy of a logged-out login. Without Redis, this
  applies only to the replica that handled the logout.
- **A token refresh no longer evades back-channel or front-channel logout.**
  The logout time was compared with the `iat` of the current ID token, which a
  refresh renews. The middleware now compares it with the login time of the
  session and checks before it refreshes.
- **A session belongs to one OIDC setup.** Instances that shared
  `sessionEncryptionKey` and `cookiePrefix` accepted each other's sessions, and
  could send a refresh token to the wrong provider. Login now records the
  provider URL, client id, audience and user identifier claim, and another
  setup rejects the session. Routes with an identical setup still share
  sessions. Sessions from an earlier release rely on token verification.
- **Redis no longer holds raw tokens in key names, and its cached results are
  not trusted.** Revocation and introspection keys are SHA-256 digests.
  Verified token claims and provider metadata stay in the memory of each
  replica, so a Redis writer cannot plant them. The shared refresh result is
  encrypted and authenticated with a key from `sessionEncryptionKey`. During a
  rolling upgrade, new replicas read the revocations of old replicas (with a
  delay of up to 30 s), but old replicas do not see the revocations of new
  replicas. Finish the rollout quickly. New replicas ignore refresh results
  from old replicas.
- **Revocation records are no longer evicted for capacity.** New logouts
  removed the records of older ones, so a logged-out token or cookie worked
  again. Each of the two stores now holds up to 50000 live records per
  process and removes only expired ones. When a store is full and no shared
  backend takes the record, the middleware refuses every login and token made
  up to that moment. Users then sign in again.
- **One user cannot fill the revocation stores.** A JWT revocation now writes
  no record under the raw token. A user holds records for at most 100 live
  logouts per process. A further logout ends every earlier login with the same
  `sub`. A session without a `sub` is matched by its identifier and
  `userIdentifierClaim`, so users who share that value share the cutoff. A
  login in the same second is refused too. With a shared Redis and several replicas, each replica counts its own 100.
- **Forged bearer tokens no longer drain the verification rate limit.** The
  limiter was charged before the signature check, so invalid tokens caused
  `401` for valid ones. It now counts only tokens that verify. The per-source
  failure limit also holds for concurrent requests: one source runs at most
  `bearerFailureThreshold` uncached verifications at once, and the rest wait.
- **Anonymous front-channel logout requests cannot remove logout records.**
  A flood from many addresses pushed out the records of other users. A full
  quota now refuses the new record with `503` instead. A request with the
  session cookie for its `sid` needs no quota. A `sid` over 512 bytes gets
  `400`. Without `trustedProxies` there is no per-client cap, so one client can
  fill the 10000 records of a process and block cookie-less front-channel
  logout until they expire. The middleware logs a warning at start. With
  `trustedProxies`, each client holds at most 500, so it takes 20 client
  sources.

### Added
- **`tmbSessionURL` (default unset).** Token-mediating backend endpoint for
  single-page apps (draft-ietf-oauth-browser-based-apps). Setting a path
  enables it, authenticated by the session cookie: `GET` returns the user,
  groups, roles, the claims named in `tmbClaims` (default none) and the
  access token; `POST` forces a refresh first. See [TMB.md](docs/TMB.md).
- **`allowUnauthenticatedPreflight` (default `false`).** Every `OPTIONS`
  request needs authentication by default, as in the last release. Set the
  option to `true` to let a genuine CORS preflight reach the backend
  without a session. Only an `OPTIONS` request that carries both `Origin`
  and `Access-Control-Request-Method` bypasses authentication, and the
  plugin discards the backend's response body for it, because a browser
  never reads a preflight body (`settings.go`, `middleware.go`, FIX-02).
  See the option table in [CONFIGURATION.md](docs/CONFIGURATION.md).
- **`streamingRefresh` (default `false`).** SSE and WebSocket requests do
  not check the token expiry, so a session stays usable for streaming until
  the session cookie expires. Set the option to `true` to refresh an expired
  token on these requests. If the IdP rejects the refresh with
  `invalid_grant`, the request gets `401`. If the IdP cannot be reached, the
  request is forwarded as before. The request waits for the full refresh, so
  a rotated refresh token is never lost (`middleware.go`).
- **`trustedProxies` (default empty).** A list of CIDRs or IPs of the
  reverse proxies in front of Traefik. When the peer address is in the
  list, the per-source login limiter, the bearer failure throttle and the
  front-channel logout quota take the client address from
  `X-Forwarded-For`. The walk goes right to left and skips trusted hops. A
  hop with a port (`1.2.3.4:5678`) counts as its address. A hop that does
  not parse ends the walk, and the last parsed address is throttled, not
  exempt. If the first hop does not parse, that address is the proxy's
  own. List only proxies that always append `X-Forwarded-For`: a request
  from a trusted proxy without the header counts as the proxy itself and
  is exempt from the login limiter. With the option set, the login limiter
  no longer exempts internal
  sources. With the option empty, every key is the `RemoteAddr`, as in the
  last release (`client_source.go`).

### Changed
- **A boxed bearer source still passes with a known-good token.** When a
  source address is in the bearer failure penalty box, a request whose
  token already has a cached positive verdict enters the normal validation
  path. Blacklist, expiry, audience and logout checks still run. Unknown
  tokens from that source still get `429` before any verification. Such a
  request neither clears nor extends the penalty (`bearer_auth.go`).
- **Front-channel logout markers are counted per source.** This needs
  `trustedProxies`, and a client address that is not a proxy. An IPv4 source
  is one address. An IPv6 source is one /48, so clients inside one /48 share a
  quota. A signed back-channel logout for the same `sid` removes the marker
  from the quota. The limits are under Security above (`logout.go`).
- **Each distinct Redis configuration gets its own cache manager.** The
  last release built one process-wide cache manager from the first
  middleware instance. A later route with a different Redis address, DB,
  key prefix, password, TLS or pool setting silently used the first
  route's Redis. Each distinct configuration now has its own manager,
  with its own connection pool and cleanup goroutine. Each middleware
  instance holds a reference to its Redis manager and drops it when
  Traefik cancels the instance's context on a reload. A Redis manager
  with no references closes 5 minutes later, unless a new instance takes
  it first. So a Redis setting changed by a reload closes the old
  manager after 5 minutes. Closing a manager never deletes data in
  Redis. The in-memory manager stays until Traefik restarts. The plugin logs the registry size when it adds or closes a
  manager and warns above 8 entries, at the `info` log level
  (`cache_manager.go`, `universal_cache_singleton.go`).
- **Per-instance keys for jti, token-type and refresh-result cache
  entries.** These keys now start with the instance namespace
  (`issuer|clientID|audience`). jti values are unique only per issuer, so
  a shared Redis let one route's logout block another route's tokens.
  Raw-token blacklist keys keep their old form, because a raw token is
  unique. The plugin still reads unscoped jti entries that older versions
  wrote (`token_manager.go`).
- **Instances in one Traefik process share one DCR client.** Traefik builds
  one middleware instance per route and rebuilds every instance on each
  config reload. Each instance used to register its own client at the IdP,
  and with `persistCredentials: false`, the default, every reload
  registered a new client per route. Instances that have the same provider,
  client metadata, registration endpoint, initial access token and
  `sessionEncryptionKey` now register once and share the result. An
  instance that already holds the shared client and asks again, for
  example after its secret expired, still gets a new client. Routes whose
  registration requests are identical now share one client, as they
  already did with `persistCredentials: true`. To keep two routes apart,
  give each its own `clientMetadata.client_name` or redirect URI. Replicas in separate
  processes still register separately unless they share a store
  (`dcr_flight.go`).

- The Redis backend's `Clear` returns `ErrClearWithoutPrefix` when the key
  prefix is empty. It used to run `FLUSHDB` on the whole database. The
  plugin always sets the prefix `traefikoidc:` when none is configured, so
  only a caller that builds its own backend can see the error
  (`internal/cache/backends/redis.go`).
- **Opaque bearer tokens when all three bearer flags are set.** A deployment
  that sets `enableBearerAuth`, `requireTokenIntrospection` and
  `allowOpaqueTokens` now accepts opaque bearer tokens after RFC 7662
  introspection. The last release rejected every non-JWT bearer token. The
  plugin binds an accepted opaque token to the client through `client_id` or
  `aud`. It also applies the identifier, token-age, logout, revocation and
  `nbf` checks (`bearer_auth.go`).
- **Sessions created before this upgrade can omit `post_logout_redirect_uri`
  on their first logout.** The plugin now builds that parameter only from the
  redirect-URI origin recorded at login, never from the logout request's
  host. Older sessions have no recorded origin, so those users stay on the
  IdP's logout page once (`helpers.go`).
- **Shutdown waits up to 5 seconds for a token refresh in progress.** On
  shutdown, for example a Traefik reload, the refresh coordinator lets a
  refresh that already reached the IdP deliver its tokens, then returns
  (`shutdownRefreshDrainTimeout`, `refresh_coordinator.go`). A refresh that
  has not started does not start after shutdown.
- **A panic after the request reaches the backend now aborts the
  connection.** The plugin re-panics it, for example the reverse proxy's
  `http.ErrAbortHandler` when an upstream drops the connection mid-body. Go's
  HTTP server then aborts the connection. Before, the plugin recovered the
  panic, so a truncated response could reach the client as a complete 200. A
  panic before the request reaches the backend still returns 500
  (`middleware.go`).
- **private_key_jwt now rejects RSA signing keys under 2048 bits.**
  `validateAlgKeyMatch` stops `New()` with an error when a configured
  `private_key_jwt` RS\*/PS\* key is smaller than 2048 bits (RFC 7518 §3.3).
  A smaller key signs locally, but a conformant IdP rejects it at token
  exchange with `invalid_client`, so the plugin now fails at construction
  instead of at every runtime exchange. There is no override: deployments
  using an RSA key under 2048 bits must generate a 2048-bit-or-larger key
  before upgrading. The rejection returns a matchable `ErrRSAKeyTooSmall`
  sentinel (`client_assertion.go`).
- **A discovered `http://` endpoint is now dropped when `providerURL` is
  `https://`.** `validateDiscoveredEndpoint` refuses to accept an
  authorization, token, jwks_uri, revocation, end_session, introspection, or
  registration endpoint served over plaintext HTTP when the operator
  configured an HTTPS provider (R146): using it as-is would send a client
  secret or token over an unauthenticated channel. There is no configuration
  flag to disable this check. A dropped endpoint logs an `ERROR` line; a
  dropped `token`, `jwks_uri`, or `authorization` endpoint — the three
  every login needs — additionally logs a `SECURITY:`-prefixed line naming
  the endpoint, the dropped URL, and the fact that there is no override, so
  the failure is diagnosable instead of surfacing only as a broken login.
  See [Discovered Endpoint
  Validation](docs/CONFIGURATION.md#discovered-endpoint-validation)
  (`url_helpers.go`, `main.go`).
- **Blacklist entries in Redis use the `blacklist:` key prefix.** The
  blacklist cache now has its own cache type (`CacheTypeBlacklist`), so its
  Redis keys move from the shared `token:` prefix to `blacklist:` (R128).
  A cached token entry and a revocation marker for the same raw token can
  no longer overwrite each other. For one release, a blacklist miss also
  reads the legacy `token:<key>` entry and treats it as revoked only when
  the stored value is boolean `true` (`checkLegacyBlacklistMarker` in
  `universal_cache.go`, FIX-16). The fallback works in one direction only:
  during a rolling deploy, a replica that runs the previous version does
  not see revocations that an upgraded replica writes under `blacklist:`.
  A blacklist miss checks the legacy `token:` entry at most once per key in
  each 30 seconds, so the fallback adds little Redis traffic.
- **Claim validation accepts four previously-rejected or silently-dropped
  claim shapes.** Each change below is intentional, matches a production
  change, and is pinned by an existing regression test.
  - `iat` (issued-at) is optional in `jwt.Verify`, per RFC 7519 §4.1.6. A
    token that omits it is validated on `iss`/`aud`/`exp`/`nbf` alone,
    instead of being rejected (`jwt.go`, R126). The lenient-audience
    access-token path (`accessTokenUnexpired` in `token_validation_rs.go`)
    applies the same rule, because both paths call `verifyTimeClaims`
    (`jwt.go`, FIX-27). Bearer-token auth still rejects a token with no
    `iat`: it returns `"missing iat claim"` (`enforceIatAge` in
    `bearer_auth.go`), because `maxTokenAgeSeconds` always applies — `0`
    falls back to a 24h default (`main.go`).
  - A numeric `sub` (bearer-auth identifier) claim is stringified instead of
    rejected, so an IdP that emits a numeric subject still authenticates
    (`bearer_auth.go` `resolveBearerIdentifier`, R102).
  - A `groups`/`roles` claim that is neither a string nor an array (for
    example a bare number or `null`) is treated as an empty list instead of
    failing claim extraction outright, so a malformed claim on one side does
    not suppress a valid claim on the other (`token_manager.go`
    `extractGroupsAndRolesFromClaims`, R96).
  - A numeric element inside a `groups`/`roles` array is stringified into
    the list instead of being silently dropped, so a numeric group ID
    survives extraction and can match an `allowedRolesAndGroups` entry
    (`token_manager.go` `stringListFromClaim`, `utilities.go`
    `claimScalarString`, R105).

- **`overrideScopes: true` now also turns off `scopes_supported`
  filtering.** With the option set and a non-empty `scopes` list, the
  configured scopes are sent without filtering against the discovery
  `scopes_supported`, which need not list every accepted scope (OpenID
  Connect Discovery 1.0 §3). The last release filtered the override list
  too and silently dropped accepted-but-unadvertised scopes, such as an API
  scope. Possible regression: a scope dropped before is now sent, and a
  provider that rejects unknown scopes fails the authorization request, for
  example `offline_access` in an override list against self-hosted GitLab.
  Remove such a scope from `scopes`. Without `overrideScopes`, filtering is
  unchanged (`url_helpers.go`).

### Fixed
- **Dynamic Client Registration credentials are authenticated and
  per-instance.** The persisted record was keyed by provider URL only, so a
  second instance with different client metadata adopted the first
  instance's `client_id` and `client_secret`. A local user could also plant
  a record at the default `/tmp/oidc-client-credentials*.json` path, and
  the temporary file and the legacy file followed a pre-placed symlink. The
  storage key now includes a hash of the registration request. Each record
  carries an HMAC-SHA256 MAC keyed from `sessionEncryptionKey`, and the
  middleware ignores a record with a missing or invalid MAC. Writes use a
  random temporary file and an atomic rename. Reads refuse symlinks and
  non-regular files. Records from older versions have no MAC, so each
  instance registers one more client after the upgrade and overwrites its
  record. Replicas that share a record must share `sessionEncryptionKey`
  and the same client metadata (`dcr_integrity.go`, `internal/dcrstorage`).
- **Provider metadata now recovers without a request (#147).** A discovery
  response of `404`, `429` or `5xx` is now retried during startup. Traefik
  answers `404` while the router of an IdP behind the same Traefik is not
  loaded yet. During these retries, requests wait up to 30 s for
  initialization, as they already do when the provider cannot be reached.
  If startup discovery still fails, each middleware instance
  retries in the background (5 s, doubling up to 60 s) until the provider
  answers or the instance closes. Before this change, an instance stayed
  broken until a request reached it. Background attempts log at ERROR for
  the first three and then for every tenth, and at DEBUG otherwise. The
  `503` served while metadata is unavailable or initialization times out
  now carries `Retry-After: 10`. The startup error log names the
  middleware.
- SSE and WebSocket requests now get the configured `headers`, as normal
  requests do. The last release sent only `X-Forwarded-User` on these
  requests, so a backend that checks a shared-secret header answered `401`
  on WebSocket upgrades. The same requests now also honor back-channel and
  front-channel logout (`middleware.go`, #162).
- The opaque bearer path rejects a token that `RevokeToken` added to the
  blacklist, for example at logout. It also rejects an opaque token whose
  `nbf` is in the future (`bearer_auth.go`).
- The backchannel-logout replay check treats a Redis error reply such as
  `READONLY`, `OOM` or `MISCONF` as a failure, not as an unknown outcome. A
  replayed logout token is now rejected while Redis refuses writes
  (`internal/cache/backends/redis.go`).
- After a failed cache write, a replica no longer ignores a newer value that
  another replica wrote, such as a later logout. The preference for the local
  value expires after 5 seconds (`backendStaleMarkTTL`, `universal_cache.go`).
- The token circuit breaker treats HTTP 408 from the token endpoint as a
  transient failure, the same as 429 (`error_recovery.go`).
- With `allowUnauthenticatedPreflight` enabled, a preflight response no longer
  carries a stale `Content-Length` when the backend writes a body without
  calling `WriteHeader` (`middleware.go`).
- A dropped `http://` revocation, end-session or introspection endpoint logs
  the `SECURITY:` line when its override (`revocationURL`, `oidcEndSessionURL`
  or `introspectionURL`) is not configured (`main.go`).

### Upgrade and rollback notes
- **Findings 8, 10 and 11 of the December 2026 security review stay open
  by default behind a proxy.** Without `trustedProxies`, every client
  behind one load balancer or NAT shares one source address. The login
  limiter then exempts that address when it is internal, and the bearer
  penalty box and the front-channel quota treat all those clients as one
  source. Set `trustedProxies` to fix this.
- **Dynamic Client Registration creates new IdP clients.** Each instance
  registers once after the upgrade, because old records have no MAC. A
  change of `sessionEncryptionKey` also makes each instance register again.
  The plugin does not delete the superseded clients at the IdP, and it does
  not delete the old records. Delete both by hand. Instances in one
  Traefik process share one client. Replicas in separate processes that
  start together on an empty store can each register a client, as in the
  last release.
- **Behaviour that changes with no config edit.** A Redis cache manager
  closes 5 minutes after its last instance releases it, unless a new
  instance takes it first. Closing it never deletes data in Redis. Front-channel logout markers from IPv6 clients are grouped per
  /48 instead of per /64, and the /48 is fixed. With DCR, instances in
  one Traefik process that send the same registration request share one
  IdP client, also across reloads, so a reload no longer registers a new
  client per route.
- **Rollback.** An older release does not read the new DCR records, so it
  registers again or uses its own old record. It does not read the scoped
  jti replay markers or token-type entries, and old and new replicas do not
  share refresh-result entries for up to 5 seconds during a rolling
  upgrade. Raw-token revocations stay visible to the previous release.
