import { Database } from "bun:sqlite";
import { cimd } from "@better-auth/cimd";
import { oauthProvider } from "@better-auth/oauth-provider";
import { betterAuth } from "better-auth";
import type { BetterAuthPlugin } from "better-auth";
import {
  admin,
  genericOAuth,
  oneTimeToken,
  twoFactor,
} from "better-auth/plugins";
import type { GenericOAuthConfig } from "better-auth/plugins";
import { referenceConfig } from "./config.ts";

export type CapturedMail = {
  kind:
    | "password-reset"
    | "email-verification"
    | "account-deletion"
    | "two-factor";
  email: string;
  token: string;
  url: string;
};

export const capturedMails: CapturedMail[] = [];

export const database = new Database(referenceConfig.databasePath, {
  create: true,
});

const createAuth = (
  basePath: string,
  verifyAccountDeletion: boolean,
  allowImpersonatingAdmins = false,
  trustedOrigins:
    | string[]
    | ((request?: Request) => (string | undefined | null)[]) =
    referenceConfig.trustedOrigins,
  extra: {
    plugins?: BetterAuthPlugin[];
    sessionExpiresIn?: number;
    oauthProviders?: GenericOAuthConfig[];
  } = {},
) =>
  betterAuth({
  appName: "better-auth-go compatibility oracle",
  secret: referenceConfig.secret,
  baseURL: referenceConfig.baseURL,
  basePath,
  trustedOrigins,
  database,
  emailAndPassword: {
    enabled: true,
    autoSignIn: true,
    requireEmailVerification: false,
    async sendResetPassword({ user, url, token }) {
      capturedMails.push({
        kind: "password-reset",
        email: user.email,
        token,
        url,
      });
    },
  },
  emailVerification: {
    async sendVerificationEmail({ user, url, token }) {
      capturedMails.push({
        kind: "email-verification",
        email: user.email,
        token,
        url,
      });
    },
  },
  user: {
    changeEmail: {
      enabled: true,
    },
    deleteUser: {
      enabled: true,
      ...(verifyAccountDeletion
        ? {
            async sendDeleteAccountVerification({ user, url, token }) {
              capturedMails.push({
                kind: "account-deletion" as const,
                email: user.email,
                token,
                url,
              });
            },
          }
        : {}),
    },
  },
  account: {
    accountLinking: {
      allowDifferentEmails: true,
    },
  },
  databaseHooks: {
    user: {
      create: {
        async before(user) {
          return {
            data: {
              ...user,
              role: user.name === "Admin" ? "admin" : "user",
            },
          };
        },
      },
    },
  },
  session: {
    ...(extra.sessionExpiresIn
      ? { expiresIn: extra.sessionExpiresIn, updateAge: 0 }
      : {}),
    additionalFields: {
      label: {
        type: "string",
        required: false,
        input: true,
      },
    },
  },
  advanced: {
    useSecureCookies: referenceConfig.secureCookies,
  },
  plugins: [
    admin({
      impersonationSessionDuration: 60 * 60,
      allowImpersonatingAdmins,
    }),
    genericOAuth({
      config: [
        {
          providerId: "test",
          clientId: "test-client",
          clientSecret: "test-secret",
          authorizationUrl:
            referenceConfig.baseURL + "/__better_auth_test/oauth/authorize",
          tokenUrl: referenceConfig.baseURL + "/__better_auth_test/oauth/token",
          authentication: "post",
          scopes: ["openid", "profile"],
          async getUserInfo(tokens) {
            const fixtureCode = tokens.accessToken?.startsWith(
              "fixture-access-token:",
            )
              ? tokens.accessToken.slice("fixture-access-token:".length)
              : "default";
            const identity = fixtureCode.replace(/[^a-zA-Z0-9_-]/g, "-");
            return {
              id: "test-provider-user-" + identity,
              email: "provider-" + identity.toLowerCase() + "@example.com",
              emailVerified: true,
              name: "Provider Fixture " + identity,
            };
          },
        },
        ...(extra.oauthProviders ?? []),
      ],
    }),
    ...(extra.plugins ?? []),
  ],
  });

export const auth = createAuth(referenceConfig.basePath, false);
export const deletionVerificationAuth = createAuth(
  referenceConfig.basePath + "-delete",
  true,
);
export const adminImpersonationAuth = createAuth(
  referenceConfig.basePath + "-admin-allow",
  false,
  true,
);
export const wildcardOriginsAuth = createAuth(
  referenceConfig.basePath + "-origin-wildcard",
  false,
  false,
  ["https://*.example.com"],
);
export const dynamicOriginsAuth = createAuth(
  referenceConfig.basePath + "-origin-dynamic",
  false,
  false,
  (request) => [request?.headers.get("x-tenant-origin")],
);

const ottAuth = (suffix: string, extra: Parameters<typeof createAuth>[4]) =>
  createAuth(
    referenceConfig.basePath + suffix,
    false,
    false,
    referenceConfig.trustedOrigins,
    extra,
  );

// One-time-token instances. Each one isolates a single plugin option so the
// Go differential suite can compare the option's HTTP effect on its own.
export const oneTimeTokenAuths: Record<string, ReturnType<typeof createAuth>> =
  {
    "-ott": ottAuth("-ott", { plugins: [oneTimeToken()] }),
    "-ott-hashed": ottAuth("-ott-hashed", {
      plugins: [oneTimeToken({ storeToken: "hashed" })],
    }),
    "-ott-no-cookie": ottAuth("-ott-no-cookie", {
      plugins: [oneTimeToken({ disableSetSessionCookie: true })],
    }),
    "-ott-server-only": ottAuth("-ott-server-only", {
      plugins: [oneTimeToken({ disableClientRequest: true })],
    }),
    "-ott-header": ottAuth("-ott-header", {
      plugins: [oneTimeToken({ setOttHeaderOnNewSession: true })],
    }),
    // One second, so the suite can wait for real expiry.
    "-ott-short-token": ottAuth("-ott-short-token", {
      plugins: [oneTimeToken({ expiresIn: 1 / 60 })],
    }),
    "-ott-short-session": ottAuth("-ott-short-session", {
      plugins: [oneTimeToken()],
      sessionExpiresIn: 2,
    }),
  };

// Two-factor instances. "-2fa" uses the defaults, so a TOTP enrollment stays
// pending until verified. "-2fa-skip" marks it verified at once. "-2fa-otp"
// sends codes by email; the suite reads them from the captured mail.
export const twoFactorAuths: Record<string, ReturnType<typeof createAuth>> = {
  "-2fa": ottAuth("-2fa", { plugins: [twoFactor()] }),
  "-2fa-skip": ottAuth("-2fa-skip", {
    plugins: [twoFactor({ skipVerificationOnEnable: true })],
  }),
  "-2fa-otp": ottAuth("-2fa-otp", {
    plugins: [
      twoFactor({
        otpOptions: {
          async sendOTP({ user, otp }) {
            capturedMails.push({
              kind: "two-factor",
              email: user.email,
              token: otp,
              url: "",
            });
          },
        },
      }),
    ],
  }),
};

// Two generic OAuth providers that return the same subject for the same code.
// Better Auth 1.7.3+ keys accounts by (providerId, accountId), so they make two
// separate account rows.
export const twoProvidersAuth = createAuth(
  referenceConfig.basePath + "-two-providers",
  false,
  false,
  referenceConfig.trustedOrigins,
  {
    oauthProviders: [
      {
        providerId: "test-alt",
        clientId: "test-client",
        clientSecret: "test-secret",
        authorizationUrl:
          referenceConfig.baseURL + "/__better_auth_test/oauth/authorize",
        tokenUrl: referenceConfig.baseURL + "/__better_auth_test/oauth/token",
        authentication: "post",
        scopes: ["openid", "profile"],
        async getUserInfo(tokens) {
          const fixtureCode = tokens.accessToken?.startsWith(
            "fixture-access-token:",
          )
            ? tokens.accessToken.slice("fixture-access-token:".length)
            : "default";
          const identity = fixtureCode.replace(/[^a-zA-Z0-9_-]/g, "-");
          return {
            id: "test-provider-user-" + identity,
            email: "provider-" + identity.toLowerCase() + "@example.com",
            emailVerified: true,
            name: "Provider Fixture " + identity,
          };
        },
      },
    ],
  },
);

// OAuth provider instances. Two fixed client documents take the place of real
// sites. Opaque tokens, like the Go port.
export const oauthClientDocuments: Record<string, object> = Object.fromEntries(
  [
    ["https://app.example.com/client.json", "https://app.example.com/callback"],
    ["https://cli.example.com/client.json", "http://localhost/callback"],
  ].map(([id, redirectURI]) => [
    id,
    {
      client_id: id,
      client_name: "Test App",
      client_uri: new URL(id!).origin,
      redirect_uris: [redirectURI],
      grant_types: ["authorization_code", "refresh_token"],
      response_types: ["code"],
      token_endpoint_auth_method: "none",
    },
  ]),
);

const oauthProviderAuth = (
  suffix: string,
  options: Partial<Parameters<typeof oauthProvider>[0]> = {},
) =>
  ottAuth(suffix, {
    plugins: [
      oauthProvider({
        loginPage: "/login",
        consentPage: "/connect",
        scopes: ["sites:read", "forms:read", "offline_access"],
        resources: [
          "https://auth.example.com/mcp",
          "https://auth.example.com/other",
        ],
        // The Go port lets every listed client use every resource.
        enforcePerClientResources: false,
        disableJwtPlugin: true,
        silenceWarnings: { oauthAuthServerConfig: true },
        ...options,
      }),
      cimd({
        async fetchClientMetadataResource(input) {
          const document =
            oauthClientDocuments[
              input instanceof Request ? input.url : String(input)
            ];
          return document
            ? Response.json(document)
            : new Response("not found", { status: 404 });
        },
      }),
    ],
  });

export const oauthProviderAuths: Record<
  string,
  ReturnType<typeof createAuth>
> = {
  "-oauth": oauthProviderAuth("-oauth"),
  "-oauth-replay": oauthProviderAuth("-oauth-replay", {
    refreshTokenReuseInterval: 60,
  }),
};
