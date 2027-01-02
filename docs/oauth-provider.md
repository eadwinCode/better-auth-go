# OAuth provider

`plugin/oauthprovider` lets other apps act for your users. It ports the parts
of Better Auth's `oauth-provider` and `cimd` plugins that MCP clients such as
Claude and ChatGPT use. [ADR 0023](./adr/0023-oauth-provider.md) lists what is
left out and what differs. It is experimental.

## Set up

```go
oauth, err := oauthprovider.NewManager(oauthprovider.Config{
	Secret:      secret, // At least 32 random bytes, the same on every instance.
	LoginPage:   "/login",
	ConsentPage: "/consent",
	Clients: []string{
		"https://claude.ai/oauth/mcp-oauth-client-metadata",
		"https://claude.ai/oauth/claude-code-client-metadata",
		"https://chatgpt.com/oauth/client.json",
	},
	Resources: []string{"https://app.example.com/mcp"},
	// offline_access gives out refresh tokens. Without it a connection ends
	// after one hour.
	Scopes: []string{"notes:read", "notes:write", "offline_access"},
})

server, err := betterauth.New(betterauth.Config{
	// ...
	Plugins: []betterauth.Plugin{oauth.Plugin()},
})

mux.Handle("/.well-known/oauth-authorization-server/api/auth", oauth.MetadataHandler())
```

The metadata address ends with the path of the issuer. The issuer is the base
URL of the server, such as `https://app.example.com/api/auth`, unless you set
`Config.Issuer`.

Create the tables `oauthRefreshToken`, `oauthAccessToken` and `oauthConsent`
with your adapter's `Migrate` or `EnsureIndexes` and `server.Schema()`.

## Routes

| Route                              | Called by        | What it does                               |
| ---------------------------------- | ---------------- | ------------------------------------------ |
| `GET`, `POST /oauth2/authorize`    | browser          | checks the request, then opens a page      |
| `GET /oauth2/public-client`        | your page        | says which app asks                        |
| `POST /oauth2/consent`             | your page        | takes Allow or Deny                        |
| `POST /oauth2/continue`            | your page        | goes on after one of the extra pages       |
| `POST /oauth2/token`               | the app's server | trades a code or a refresh token           |
| `POST /oauth2/revoke`              | the app's server | gives a token back                         |

## The pages

Each page is opened with the whole request as a signed query. Send that query
back as `oauth_query`. It works for `CodeExpiresIn`.

Send only the signed values. If the page address has its own, such as
`?lang=en`, the signature does not match and the answer is `invalid_signature`.
`ba_param` lists the signed names:

```js
const page = new URLSearchParams(location.search);
const signed = new Set([...page.getAll("ba_param"), "sig"]);
const oauthQuery = new URLSearchParams(
  [...page].filter(([name]) => signed.has(name)),
).toString();
```

Better Auth's `oauthProviderClient` does the same.

**Login page.** Add `oauth_query` to the usual sign-in or sign-up request:

```json
{ "email": "...", "password": "...", "oauth_query": "client_id=...&sig=..." }
```

The answer signs the user in and is `{"redirect": true, "url": "..."}`. Open
that `url`. With `/sign-in/social` the user comes back to the right place by
themselves.

With two-factor, the password step does not sign the user in yet. Keep the
query and send `oauth_query` again with the last step, such as
`/two-factor/verify-totp`. That answer has the `url`. Do not open
`/oauth2/authorize` yourself after the last step: an app that asks for a new
login would send the user back to the login page each time.

**Consent page.** Read `client_id`, `scope`, `resource` and `redirect_uri` from
the query, and the app's name from `/oauth2/public-client?client_id=...`. Then
send, with the `X-CSRF-Token` header:

```json
{ "accept": true, "scope": "notes:read offline_access", "oauth_query": "..." }
```

Leave `scope` out to allow everything that was asked. Open the `url` from the
answer in the same tab.

Any program on the user's computer can call itself Claude Code and return to
`localhost`. Show the return address, so the user can notice.

A user who already allowed the same scopes and resources is not asked again,
unless the app sends `prompt=consent`.

**Extra pages.** `Signup`, `SelectAccount` and `PostLogin` add steps before the
consent page, for example to verify an email or choose a team. Send
`{"created": true}`, `{"selected": true}` or `{"postLogin": true}` with
`oauth_query` to `/oauth2/continue` when a step is done. The server checks
again, so a page cannot skip its own step.

An app can ask for a new account with `prompt=create`. After the sign-up, the
`url` in the answer is the sign-up page again, as in Better Auth. Do not show
it. Take the signed query from that `url`, send it with `{"created": true}` to
`/oauth2/continue`, and open the `url` you get back.

`PostLogin.ConsentReferenceID` returns a value that is kept with the consent
and every token, such as a team ID. While the user's Allow is handled,
`FlowContext.Consenting` is true and `FlowContext.Data` holds the `data` object
of the request. Nothing in it is checked, so check it there.

## Settings to think about

| Setting                     | Default    | Note                                                       |
| --------------------------- | ---------- | ---------------------------------------------------------- |
| `CodeExpiresIn`             | 10 minutes | Also the time a user has on the login and consent pages.   |
| `AccessTokenExpiresIn`      | 1 hour     |                                                            |
| `RefreshTokenExpiresIn`     | 30 days    | Starts again with every refresh.                           |
| `RefreshTokenReuseInterval` | 0          | At 0, an app that lost our answer must be connected again. |
| `RateLimits.Token`          | 20 / min   | Per address. Hosted AI apps share few addresses.           |
| `ValidateRedirectURI`       | none       | Can refuse more, such as `[::1]`, or allow more.           |

Rate limits only work if the server has a `RateLimiter`.

## Check a token

```go
access, err := oauth.VerifyAccessToken(ctx, database, bearer, "https://app.example.com/mcp")
switch {
case errors.Is(err, oauthprovider.ErrInvalidToken):
	// 401 with a WWW-Authenticate header
case err != nil:
	// 503: the check itself failed
}
```

`database` must be set up the way the server does it: `WithSchema` first if the
adapter has it, then `betterauth.WrapDatabaseAdapter`, both with
`server.Schema()`.

A token works only for a resource the app asked for with `resource`. MCP
clients always send it.

Check `access.Scopes` for each action. A scope says what the user let the app
do. It does not say what the user may do, so check that too.

## End access

- `Disconnect` removes one consent and its tokens, `DisconnectUser` all of a
  user's. Read the `oauthConsent` table to show a list of connected apps.
- Call `DisconnectUser` from `EmailPasswordConfig.OnPasswordReset`, and return
  its error. The password is changed and, with `RevokeSessionsOnPasswordReset`,
  the sessions are ended by then, so the error undoes neither.
- Signing out ends the access tokens made in that session, and codes that were
  not used yet. An app with a refresh token gets a new one and stays connected.
- `/refresh-session` and `/change-password` replace the session, so they do the
  same. Without `offline_access` the user has to connect the app again.
- An app that gives back its refresh token also ends the access token made with
  it. An older access token, from before the last refresh, works until it runs
  out: at most `AccessTokenExpiresIn`. Better Auth does the same. Use
  `Disconnect` to end everything at once.
- A disabled or deleted user stops at once.
- A refresh token that comes back after its use ends all tokens of that user
  and app. A code that comes back ends the tokens made from it.
  `OnTokensRevoked` reports both.
- Run `DeleteExpired` now and then to remove old rows.
