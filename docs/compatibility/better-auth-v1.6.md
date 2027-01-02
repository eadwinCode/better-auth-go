# Better Auth v1.6 Compatibility Contract

This document tracks behavioral compatibility between Better Auth TypeScript
v1.6 and `better-auth-go`. It is a living release gate, not a claim that Go and
TypeScript APIs are source-compatible.

Reference snapshot audited on 2026-08-09:

- Better Auth documentation version: v1.6;
- upstream repository: `better-auth/better-auth`;
- built-in provider export:
  `packages/core/src/social-providers/index.ts`;
- database adapter contract:
  `packages/core/src/db/adapter/index.ts`.

## Compatibility principles

1. Preserve default base path and endpoint names where the server contract is
   runtime-independent.
2. Preserve core model and field semantics for user, session, account, and
   verification records.
3. Preserve provider IDs and provider-specific identity semantics.
4. Preserve adapter operations, predicate vocabulary, capability declarations,
   transactions, atomic consumption, and guarded increments.
5. Provide Go interfaces for Better Auth hooks and plugins rather than emulating
   JavaScript objects.
6. Prefer native Go security formats for new data. Better Auth password/session
   formats are opt-in migration bridges.
7. Security fixes may intentionally differ and must be documented.

## v1.6.26 delta

| Upstream change | better-auth-go status |
| --- | --- |
| Delete user sessions from secondary storage | Primary database sessions are transactionally deleted and multi-session deletion is tested. Secondary storage is not implemented; its cleanup contract is tracked in ADR 0020. |
| Skip corrupt secondary-storage session entries | Deferred with the absent secondary-storage contract; a future batch lookup must skip only the corrupt/missing entry and preserve valid results. |
| Email OTP enumeration, generator purpose, and reset retry fixes | Deferred with the missing email-OTP plugin; the three route-level acceptance requirements are frozen in ADR 0020 and the feature-gap register. |
| Transaction-scoped JWT key minting | The generic adapter suite now certifies commit, rollback, and nested use of the callback-scoped adapter. JWT remains missing, so JWK-specific behavior and MySQL evidence are deferred. |
| Database rate-limit cleanup without a background handler | The Go server retains its injected limiter port and has no database limiter storage. Any future implementation must await cleanup when no handler is configured. |
| Redis `SCAN`-based list and clear | Redis storage is not implemented. A future adapter must use cursor-based `SCAN`, literal-prefix matching, deduplicated lists, and paged non-empty deletes. |
| Preserve Apple `form_post` user data through OAuth proxy | Deferred with the missing OAuth-proxy plugin; the preserved, safely parsed payload contract is tracked. |
| Stable namespaced `placeholder.invalid` emails | Implemented by `CreatePlaceholderEmail`; invalid components fail explicitly and equal identifiers remain isolated by namespace. |

The TypeScript-only `jwtClient`/`oneTapClient` inference corrections and the
Next.js `next/headers` import-promise optimization are intentionally excluded.

## Core endpoint map

| Better Auth endpoint | better-auth-go | Status |
| --- | --- | --- |
| `POST /sign-up/email` | same | implemented |
| `POST /sign-in/email` | same | implemented |
| `POST /sign-in/social` | same | implemented |
| `GET\|POST /callback/:provider` | `/callback/{provider}` | implemented |
| `POST /sign-out` | same | implemented |
| `GET /get-session` | same | implemented |
| `POST /refresh-session` | same | implemented Go rotation endpoint |
| `GET /list-sessions` | same | implemented; returns session IDs, never bearer tokens |
| `POST /revoke-session` | same | implemented; accepts an owned session ID |
| `POST /revoke-other-sessions` | same | implemented |
| `POST /revoke-sessions` | same | implemented |
| `POST /update-session` | same | implemented for schema input fields |
| `POST /update-user` | same | implemented |
| `POST /change-email` | same | implemented; opt-in |
| `POST /delete-user` | same | implemented; opt-in direct or emailed-verification flow |
| `GET /delete-user/callback` | same | implemented; authenticated, single-use and redirect-allowlisted |
| `POST /change-password` | same | implemented |
| `GET /list-accounts` | same | implemented with credential/token redaction |
| `POST /link-social` | same | implemented |
| `POST /unlink-account` | same | implemented |
| `POST /get-access-token` | same | implemented with account ownership binding |
| `POST /refresh-token` | same | implemented for refresh-capable providers |
| `POST /request-password-reset` | same | implemented; `redirectTo` is allowlisted |
| pre-1.6 Go `/forget-password` | same alias | retained for backward compatibility |
| `GET /reset-password/:token` | `/reset-password/{token}` | implemented allowlisted callback redirect |
| `POST /reset-password` | same | implemented |
| `POST /send-verification-email` | same | implemented |
| `GET /verify-email` | same | implemented |
| `POST /admin/impersonate-user` | same | implemented |
| `POST /admin/stop-impersonating` | same | implemented |

The Go server uses stable session IDs for session-management requests because
raw bearer tokens are hash-at-rest and never returned after issuance. A client
compatibility test suite freezes exact JSON, status, cookie, and redirect
behavior.

Core user and session responses use Better Auth's camelCase field vocabulary,
including a nullable `image` field. Public HTTP errors use top-level `code` and
`message` fields; exact authentication, trusted-origin, password-bound, and
default duplicate-signup codes are differentially certified. Remaining
route-specific error codes are tracked in `PROGRESS.md`. ADR 0009 records the
core wire contract, and ADR 0010 records the email/password option and
enumeration-protection contract. ADR 0011 records recovery, verification, and
session-management differential certification.

## Email/password option contract

`Config.EmailPassword` and `Config.EmailVerification` implement the pinned
v1.6.26 behavior for `disableSignUp`, `autoSignIn`,
`requireEmailVerification`, `revokeSessionsOnPasswordReset`, `sendOnSignUp`,
`sendOnSignIn`, `autoSignInAfterVerification`, `onPasswordReset`,
`onExistingUserSignUp`, `customSyntheticUser`, and the before/after
verification callbacks. One part follows v1.7.7 instead: a password reset
revokes the sessions before `onPasswordReset` runs (see
[ADR 0010](../adr/0010-email-password-option-contract.md)).

- `autoSignIn` defaults to `true`; `rememberMe:false` uses a 24-hour signup
  session.
- Required verification and disabled automatic sign-in suppress signup session
  creation.
- Required verification sends a hash-at-rest, single-use message and blocks
  credential sign-in until consumption.
- Duplicate signup returns the upstream 422 error by default and a synthetic
  success under either enumeration-protection mode.
- Reset and verification lifetimes default to one hour.
- Reset does not create a session and only revokes sessions when configured.
- The canonical reset-request message, reset callback, invalid-token and replay
  behavior are differentially certified against 1.6.26.
- Ordinary email verification returns `{"status":true,"user":null}` and
  authenticated resend errors match the upstream public codes. Go deliberately
  rejects verification-token replay because verification tokens are
  single-use and hash-at-rest.
- Optional account-deletion verification defaults to a 24-hour single-use
  token, supports the callback and token-in-POST forms, and runs configured
  before/after deletion hooks. Go stores the token only as a hash.
- Change-email supports old-inbox confirmation and immediate unverified-email
  replacement. Both modes retain callback allowlisting, hash-at-rest
  single-use tokens, and enumeration-resistant destination checks.

## OAuth account-linking and callback contract

`Config.Account` implements the pinned account-linking controls for enabling
linking, disabling implicit same-email linking, static or request-resolved
trusted provider IDs, verified local email, different-email explicit links,
unlinking the final account, and non-identity profile updates. Pointer-valued
enable/local-verification options preserve the upstream true defaults while
remaining immutable after `New`.
The account-level `UpdateAccountOnSignIn` option separately controls whether a
returning provider refreshes stored provider tokens and also defaults to true.

OAuth success, error and new-user destinations plus `requestSignUp` are stored
inside single-use hash-at-rest state. Provider identity pairs are globally
unique. Same-user links are idempotent and refresh tokens; another user's
identity returns `ACCOUNT_ALREADY_LINKED_TO_DIFFERENT_USER`. Implicit same-email
linking requires verified provider evidence and, by default, a verified local
email. Profile updates can copy name/image but never user ID, email, or email
verification state.

When the migration-only `RequireLocalEmailVerified:false` option is selected,
verified provider evidence for the exact same normalized email promotes the
local email to verified after the implicit link, matching v1.6.26. Optional
name/image profile synchronization remains unable to change identity fields.

The v1.6.26 generic OAuth provider-error branch is a deliberate difference: it
runs before parsing state, redirects to the global error URL, reflects
`error_description`, and leaves state reusable. Go consumes and provider-binds
state before handling every error, redirects only to the state-owned
allowlisted URL, and emits only a bounded public error code.

## Bounded admin impersonation options

`Config.Admin` adds the v1.6.26 administrator-selection inputs needed by the
existing impersonation surface: default/admin roles, explicit admin user IDs,
a request-scoped role resolver, and `AllowImpersonatingAdmins`. The existing
application authorizer remains mandatory and additive. Role-based selection
without a resolver fails construction; resolver errors fail the request
closed. Administrator targets are denied by default. Sessions remain capped at
one hour, rotated on entry/exit, and paired with durable audits.

User CRUD, roles, bans, arbitrary session administration, and permission
endpoints belong to the full admin plugin backlog; they are not claimed by the
bounded core impersonation certification.

The Go password policy measures bytes to place a deterministic upper bound on
password-hashing work. Better Auth uses JavaScript UTF-16 string length, so
non-ASCII boundary cases remain an accepted runtime-specific difference.

## Adapter map

| Upstream adapter operation | Go operation |
| --- | --- |
| `create` | `Create` |
| `findOne` | `FindOne` |
| `findMany` | `FindMany` |
| `count` | `Count` |
| `update` | `Update` |
| `updateMany` | `UpdateMany` |
| `delete` | `Delete` |
| `deleteMany` | `DeleteMany` |
| `consumeOne` | `ConsumeOne` |
| `incrementOne` | `IncrementOne` |
| `transaction` | `Transaction` |

The Go conformance suite checks empty-where safety, projections, sorting,
pagination, AND/OR predicates, case sensitivity, joins where advertised, atomic
single-use consumption, guarded counters, and rollback.

## Built-in social provider IDs

The following provider IDs are release-gated:

- apple
- atlassian
- cognito
- discord
- dropbox
- facebook
- figma
- github
- gitlab
- google
- huggingface
- kakao
- kick
- line
- linear
- linkedin
- microsoft
- naver
- notion
- paybin
- paypal
- polar
- railway
- reddit
- roblox
- salesforce
- slack
- spotify
- tiktok
- twitch
- twitter
- vercel
- vk
- wechat
- zoom

The generic OAuth/OIDC provider API is also release-gated, so providers outside
this list do not require a library release. Explicit OAuth endpoints use
`social.New`; issuer discovery uses `social.NewOIDC`.

All 35 IDs above have deterministic authorization, scope, PKCE, token-auth, and
representative profile-mapping fixtures pinned to 1.6.26. Generic OAuth covers
client-secret body/basic and public clients, refresh, custom mapping, error
redaction, redirect rejection, and response bounds. Generic OIDC additionally
certifies discovery, issuer/audience/nonce/expiry/algorithm checks, JWKS
rotation, deterministic clocks, and private-literal endpoint rejection. Live
credential interoperability remains an integration responsibility for each
release because provider payloads and policies can change independently.

## Deliberate differences

- Native password hashes are Argon2id. Better Auth scrypt verification is an
  optional migration bridge with rehash-on-success.
- Session cookies contain opaque random tokens and persistence contains only
  token hashes.
- OAuth state and one-time credentials are hashed at rest and consumed
  atomically.
- Provider-declared OAuth errors consume state before redirect and never
  reflect an untrusted provider description.
- Automatic email account linking requires a verified-email assertion and an
  explicit local policy.
- Anonymous sign-out requires the same trusted-origin/double-submit CSRF
  evidence as other mutations; after a valid CSRF cookie exists, repeated
  sign-out is idempotent.
- Cross-site `SameSite=None` cookie mode is not enabled by default and requires a
  future security ADR.
- Adapter fallbacks may not weaken an enabled feature's required atomicity.

## Experimental packages outside the first v1 stability gate

Feature plugins outside the stable core scope—such as username, magic links,
anonymous users, SSO, SCIM, and API keys—use the server kernel tracked in
[the plugin compatibility checklist](./plugin-kernel.md). Their full endpoint
implementations are tracked in the [feature gap register](./missing-features.md)
as separate parity milestones. Existing packages below `plugin/` are
experimental and outside the first v1 compatibility guarantee until a
promotion ADR records their complete evidence.

Passkeys/WebAuthn are specified in ADR 0004 and implemented as the first
dedicated high-risk plugin PR.

Two-factor authentication is specified in ADR 0005 and implemented as the
second dedicated high-risk plugin PR.

Organizations are specified in ADR 0006. Their organization/member/invitation/
team/role HTTP runtime, server-only member manager, session rotation, hooks,
audits, validators, and adapter-independent storage are implemented.

Enterprise SSO is specified in ADRs 0007 and 0015. Provider management,
OIDC/PKCE/JWKS and verified-domain identity completion, SAML metadata/ACS,
signed assertion correlation and replay protection, domain verification,
provisioning hooks, and bounded SAML logout are implemented. Deterministic OIDC
and locally signed SAML black-box protocol fixtures pass.

SCIM is specified in ADR 0008. Its connection-management and complete User
provisioning runtime are implemented with hash-only bearer credentials,
bounded filters and PATCH operations, standard metadata, ownership isolation,
session-revoking deactivation, and tenant-safe deprovisioning. The committed
black-box RFC 7644 security matrix passes; pinned TypeScript and live directory
interoperability remain promotion evidence.

## Passkey plugin endpoint map

| Better Auth endpoint | better-auth-go | Status |
| --- | --- | --- |
| `GET /passkey/generate-register-options` | same | implemented |
| `POST /passkey/verify-registration` | same | implemented |
| `GET /passkey/generate-authenticate-options` | same | implemented |
| `POST /passkey/verify-authentication` | same | implemented |
| `GET /passkey/list-user-passkeys` | same | implemented |
| `POST /passkey/update-passkey` | same | implemented |
| `POST /passkey/delete-passkey` | same | implemented |

The Go model preserves Better Auth's public passkey fields and adds a private
opaque user handle, full verifier record, and update timestamp. The challenge
cookie uses a host-only `__Host-` name and persistence contains only its hash.
User verification defaults to `required`; Better Auth's `preferred` behavior is
an explicit compatibility option. Registration user resolution, optional
sessionless enrollment, authenticator selection, extensions, schema mapping,
and post-verification hooks have Go request-scoped equivalents.

## Two-factor plugin endpoint map

| Better Auth endpoint | better-auth-go | Status |
| --- | --- | --- |
| `POST /two-factor/enable` | same | implemented |
| `POST /two-factor/disable` | same | implemented |
| `POST /two-factor/get-totp-uri` | same | implemented |
| `POST /two-factor/verify-totp` | same | implemented |
| `POST /two-factor/send-otp` | same | implemented |
| `POST /two-factor/verify-otp` | same | implemented |
| `POST /two-factor/generate-backup-codes` | same | implemented |
| `POST /two-factor/verify-backup-code` | same | implemented |
| server-only backup-code viewing | `twofactor.Manager.ViewBackupCodes` | implemented |

The plugin also enriches user-bearing sign-up, sign-in, session, refresh, and
verification responses with `twoFactorEnabled`. Credential sign-in returns
`twoFactorRedirect` and the available `twoFactorMethods`, while revoking the
provisional first-factor session before response commit.

Native Go differences are security-hardening choices: encryption is mandatory,
backup codes cannot be stored in plaintext, secret-bearing management requires
a fresh session and CSRF, pending/trusted bearer values are hash-only at rest,
and backup-code viewing has no HTTP route.
