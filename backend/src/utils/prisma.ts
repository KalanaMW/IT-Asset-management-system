import { PrismaClient } from '@prisma/client';

/**
 * Policy 8.6: Enforce bounded database connection pool and statement timeout
 * defaults on PostgreSQL URLs to prevent slow/runaway queries from exhausting
 * shared database connections.
 */
export function buildSafeDatabaseUrl(rawUrl?: string): string | undefined {
  if (!rawUrl) return undefined;
  try {
    const parsed = new URL(rawUrl);
    if (!parsed.searchParams.has('connection_limit')) parsed.searchParams.set('connection_limit', '15');
    if (!parsed.searchParams.has('pool_timeout')) parsed.searchParams.set('pool_timeout', '10');
    if (!parsed.searchParams.has('connect_timeout')) parsed.searchParams.set('connect_timeout', '5');
    if (!parsed.searchParams.has('statement_timeout')) parsed.searchParams.set('statement_timeout', '10000');
    return parsed.toString();
  } catch {
    return rawUrl;
  }
}

const safeUrl = buildSafeDatabaseUrl(process.env.DATABASE_URL);
const prisma = safeUrl
  ? new PrismaClient({ datasources: { db: { url: safeUrl } } })
  : new PrismaClient();

export async function checkDatabaseConnection(): Promise<void> {
  try {
    await prisma.$connect();
  } catch {
    console.error('\n❌ Database is not running.');
    console.error('   Start it with: docker-compose up -d');
    console.error('   Then restart the backend.\n');
    process.exit(1);
  }
}

export default prisma;
