import { execFileSync } from 'node:child_process';
import { existsSync, rmSync } from 'node:fs';
import { dirname, resolve } from 'node:path';
import { fileURLToPath } from 'node:url';

const root = resolve(dirname(fileURLToPath(import.meta.url)), '..');
const spec = process.env.KIELO_OPENAPI_SPEC
  ? resolve(process.env.KIELO_OPENAPI_SPEC)
  : resolve(root, '../docs/api/v3/openapi.json');
if (!existsSync(spec)) {
  console.error(`OpenAPI spec not found at ${spec}. Run inside the kielo-backend-next monorepo or set KIELO_OPENAPI_SPEC.`);
  process.exit(1);
}
const out = resolve(root, 'ts/api/generated');
rmSync(out, { recursive: true, force: true });
// Same generator and pins as `OPENAPI_TS` in the monorepo Makefile (api-client-codegen), client-fetch, learner spec only.
execFileSync(
  'npx',
  ['--yes', '-p', 'typescript@6.0.3', '-p', '@hey-api/openapi-ts@0.97.1', 'openapi-ts', '-i', spec, '-o', out, '-c', '@hey-api/client-fetch'],
  { cwd: root, stdio: 'inherit' },
);
