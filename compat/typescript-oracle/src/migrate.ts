import { getMigrations } from "better-auth/db/migration";
import {
  auth,
  database,
  oauthProviderAuths,
  twoFactorAuths,
} from "./auth.ts";

try {
  const { toBeCreated, toBeAdded, runMigrations } = await getMigrations(
    auth.options,
  );
  console.log(
    JSON.stringify({
      tablesToCreate: toBeCreated.length,
      columnsToAdd: toBeAdded.length,
    }),
  );
  await runMigrations();
  // The two-factor plugin adds its own table and user column.
  const twoFactorMigrations = await getMigrations(
    twoFactorAuths["-2fa"]!.options,
  );
  await twoFactorMigrations.runMigrations();
  const oauthProviderMigrations = await getMigrations(
    oauthProviderAuths["-oauth"]!.options,
  );
  await oauthProviderMigrations.runMigrations();
  // The plugin reads its tables when it starts. Let that end before the
  // database closes.
  await Promise.allSettled(
    Object.values(oauthProviderAuths).map((instance) => instance.$context),
  );
} finally {
  database.close();
}
