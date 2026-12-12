import dotenv from 'dotenv';
import {
  assertPersistenceConfiguration,
  closeDb,
  getRuntimeStatus,
  verifyDatabaseConnection,
} from '../src/server/db/database.ts';
import {
  ALL_PROVIDER_ADAPTERS,
  getFreeTierRestrictionMessage,
  isProviderRestrictedByFreeTier,
} from '../src/server/providers/registry.ts';
import { verifySupabaseStorageConnection } from '../src/server/services/supabaseStorageService.ts';
import type { IntegrationConfigDTO } from '../src/shared/types.ts';

dotenv.config();

interface EnvCredentialSpec {
  token?: string;
  config: IntegrationConfigDTO;
}

function getEnvCredentials(providerId: string): EnvCredentialSpec {
  const e = process.env;
  switch (providerId) {
    case 'aquilax':
      return {
        token: e.AQUILAX_API_KEY,
        config: { organization: e.AQUILAX_ORG_ID, groupId: e.AQUILAX_GROUP_ID },
      };
    case 'gitguardian':
      return { token: e.GITGUARDIAN_API_KEY, config: {} };
    case 'aikido': {
      const token =
        e.AIKIDO_ACCESS_TOKEN ||
        (e.AIKIDO_CLIENT_ID && e.AIKIDO_CLIENT_SECRET ? `${e.AIKIDO_CLIENT_ID}:${e.AIKIDO_CLIENT_SECRET}` : undefined);
      return {
        token,
        config: { domainId: e.AIKIDO_DOMAIN_ID, containerRepoId: e.AIKIDO_CONTAINER_REPO_ID },
      };
    }
    case 'probely':
      return { token: e.PROBELY_API_KEY, config: { targetId: e.PROBELY_TARGET_ID } };
    case 'beaglesecurity':
      return {
        token: e.BEAGLE_ACCESS_TOKEN,
        config: { applicationToken: e.BEAGLE_APPLICATION_TOKEN },
      };
    case 'snyk':
      return { token: e.SNYK_TOKEN, config: { organization: e.SNYK_ORG_ID } };
    case 'semgrep':
      return { token: e.SEMGREP_APP_TOKEN, config: { deploymentSlug: e.SEMGREP_DEPLOYMENT_SLUG } };
    case 'sonarcloud':
      return {
        token: e.SONAR_TOKEN,
        config: { organization: e.SONAR_ORG_KEY, projectKey: e.SONAR_PROJECT_KEY },
      };
    case 'stackhawk':
      return { token: e.STACKHAWK_API_KEY, config: { organization: e.STACKHAWK_ORG_ID } };
    case 'github':
      return {
        token: e.GITHUB_TOKEN,
        config: { repoOwner: e.GITHUB_REPO_OWNER, repoName: e.GITHUB_REPO_NAME },
      };
    default:
      return { config: {} };
  }
}

async function main() {
  console.log('=== STP Runtime Persistence Check ===');
  const runtime = getRuntimeStatus();
  console.log(JSON.stringify(runtime, null, 2));

  if (runtime.supabaseDbConfigured) {
    await verifyDatabaseConnection();
    console.log('Supabase PostgreSQL connection: VERIFIED (SELECT 1 succeeded)');
  } else {
    console.log('Supabase PostgreSQL connection: UNVERIFIED (SUPABASE_DB_URL not set)');
  }

  if (runtime.supabaseStorageConfigured) {
    await verifySupabaseStorageConnection();
    console.log(`Supabase Storage connection: VERIFIED (bucket: ${runtime.storageBucket})`);
  } else {
    console.log('Supabase Storage connection: UNVERIFIED (SUPABASE_URL / SUPABASE_SERVICE_ROLE_KEY not set)');
  }

  if (process.env.NODE_ENV === 'production') {
    assertPersistenceConfiguration();
  }

  console.log('\n=== STP Provider Live Verification ===');
  for (const adapter of ALL_PROVIDER_ADAPTERS) {
    if (isProviderRestrictedByFreeTier(adapter.id)) {
      console.log(`[${adapter.id}] (${adapter.capabilityMode}) BLOCKED BY FREE-ONLY POLICY -> ${getFreeTierRestrictionMessage(adapter.name)}`);
      continue;
    }

    if (!adapter.requiresToken) {
      const check = await adapter.validateConnection('', {});
      console.log(`[${adapter.id}] (${adapter.capabilityMode}) PUBLIC FEED -> ${check.status}: ${check.message}`);
      continue;
    }

    const creds = getEnvCredentials(adapter.id);
    if (!creds.token?.trim()) {
      const probeConfig: IntegrationConfigDTO =
        adapter.id === 'beaglesecurity'
          ? { applicationToken: 'invalid_probe_app' }
          : adapter.id === 'github'
          ? { repoOwner: 'octocat', repoName: 'Hello-World' }
          : creds.config;
      const probe = await adapter.validateConnection('invalid_probe_token', probeConfig);
      console.log(
        `[${adapter.id}] (${adapter.capabilityMode}) UNVERIFIED (no credentials in env) | Live endpoint probe -> ${probe.status}: ${probe.message}`
      );
      continue;
    }

    const authCheck = await adapter.validateConnection(creds.token, creds.config);
    console.log(`[${adapter.id}] (${adapter.capabilityMode}) CREDENTIALS PRESENT -> ${authCheck.status}: ${authCheck.message}`);
  }

  await closeDb();
}

main().catch((err) => {
  console.error('Verification error:', err);
  process.exit(1);
});
