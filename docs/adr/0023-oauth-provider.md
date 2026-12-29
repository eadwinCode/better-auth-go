# ADR 0023: OAuth provider plugin for MCP clients

- Status: Accepted
- Date: 2026-12-29
- Better Auth reference: `packages/oauth-provider` and `packages/cimd`, read at
  commit `6c89bb18f` (`v1.7.7-42`), and compared by test with the published
  1.7.7 packages.
- Specifications: MCP authorization `2026-07-28`, OAuth 2.1 draft, RFC 7009,
  RFC 7636, RFC 8252, RFC 8414, RFC 8707, RFC 9207, and the Client ID Metadata
  Document draft.

## Context

An application wants AI apps (Claude, ChatGPT, Grok and others) to act for a
signed-in user over MCP. Those apps need this server to be an OAuth
authorization server. They are public clients: they have no secret, and they
name themselves with the address of a small public JSON document.

Better Auth does this with `oauth-provider` and `cimd`. This repository is a
port ([ADR 0022](./0022-v1.7.7-compatibility.md)), so the Go plugin follows them
and does not have a design of its own.

## Decision

1. Port the authorization code flow with PKCE, refresh tokens, revocation and
   client documents to `plugin/oauthprovider`. Routes, bodies, error codes,
   error texts, defaults, page parameters and table names are Better Auth's.
2. Leave out what public MCP clients do not use. The list is below.
3. Keep a difference only for safety or for an existing Go rule. Each one is
   listed below.
4. `TestBetterAuthV177OAuthProviderCompatibility` runs the same steps against
   Go and the published TypeScript packages and compares the answers.

## Not covered

OpenID Connect (ID tokens, `userinfo`, `claims`, logout), JWT access tokens,
introspection over HTTP, client registration, client secrets,
`private_key_jwt`, DPoP, client credentials, device codes, the consent and
client management endpoints, `public-client-prelogin`, protected-resource
metadata, token prefixes, and custom token storage. The tables for clients,
resources and assertions do not exist.

## Differences

For safety:

- **Clients are a fixed list.** An address that is not in `Config.Clients` is
  never fetched, so a stranger cannot make the server call an address of their
  choice. Better Auth fetches any address that passes `cimd`'s checks, and asks
  for a transport that filters private addresses after the name lookup. Go does
  not need that filter because the application picks every address.
- **Acting as another user.** A session made by impersonation cannot connect an
  app. A disabled user cannot connect, refresh or use a token.
- **CSRF.** `consent` and `continue` need the `X-CSRF-Token` header, like every
  other Go route that changes something.
- **Revoking an unknown token** answers 200, as RFC 7009 asks. Better Auth's
  source means to do the same, but 1.7.7 answers 400.
- **The kept answer** of `RefreshTokenReuseInterval` is encrypted with a key
  made from the refresh token itself, which is stored only as a hash. Better
  Auth uses the server secret.
- **A refresh is one transaction.** The request that loses a race leaves no
  tokens behind.
- **Tokens need their consent.** If the consent was removed, a code or a refresh
  token is refused. Each exchange writes `updatedAt` of the consent, so that a
  disconnect at the same moment cannot miss the new tokens.
- **`http` return addresses** are accepted only for this machine.

Because Go differs elsewhere:

- `Config.Secret` signs the page query. The kernel gives plugins no secret.
- `Config.Scopes` is required. Better Auth's default list is `openid`,
  `profile`, `email` and `offline_access`, and most of it is OpenID Connect.
- Without `ErrorURL` a problem is a JSON error. Go has no built-in error page.
- A social sign-in keeps the signed query in the `verification` table, and a
  short-lived `__Host-` cookie holds its key, because the Go OAuth state has no
  room for plugin data. A provider that returns with a cross-site POST (Apple)
  does not send the cookie, so the user has to start again from the app.
- `VerifyAccessToken`, `Disconnect`, `DisconnectUser` and `DeleteExpired` are
  Go methods. They stand in for introspection and the consent endpoints.
- Clients are kept in memory and fetched again after a restart.
- The token endpoint does not fetch the client document, so an outage of the
  client's site does not end its connections.
- A document that names `private_key_jwt` is accepted if it also lists `none`
  in `token_endpoint_auth_methods_supported`. ChatGPT's does. A request that
  carries a secret or an assertion is refused, not ignored.
- A refresh that asks for fewer scopes narrows only that access token.
- After sign-out, tokens made by a refresh are not tied to the ended session.
- Every listed client may use every resource, as with
  `enforcePerClientResources: false`.

Extras that are off by default: `OnTokensRevoked`, and the `data` field of the
consent request with `FlowContext.Consenting`.

## Consequences

- No kernel change was needed.
- The MongoDB adapter now returns nested documents as plain maps. Before, it
  returned the driver's `bson.D`, so `verification.metadata` read as empty.
- The SQL adapters now check the conditions of a one-row change again after it
  waited for another change to the same row. Before, two requests at the same
  moment could both rotate one refresh token or one session on PostgreSQL.
- Better Auth's `oauthProviderClient` browser plugin fits the pages. The page
  only has to add the CSRF header.
- The plugin cannot see a password reset. Applications call
  `Manager.DisconnectUser` from `EmailPasswordConfig.OnPasswordReset`.
- The default token limit is 20 requests a minute for one address, as in Better
  Auth. A hosted AI app calls for all its users from few addresses, so an
  application with many users should raise it or turn it off.
- Browser-only clients are not supported: the token endpoint sends no CORS
  headers.
