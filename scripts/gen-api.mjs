import { execFileSync } from 'node:child_process';
import { existsSync, rmSync } from 'node:fs';
import { dirname, resolve } from 'node:path';
import { fileURLToPath } from 'node:url';

const root = resolve(dirname(fileURLToPath(import.meta.url)), '..');
// Run exactly as the monorepo Makefile (api-client-codegen) does: from the
// monorepo root with the relative spec path. The generator derives a type from
// that path, so an absolute path makes check-api-clients report drift.
const monorepo = resolve(root, '..');
const spec = 'docs/api/v3/openapi.json';
if (!existsSync(resolve(monorepo, spec))) {
  console.error(`OpenAPI spec not found at ${resolve(monorepo, spec)}. Run inside the kielo-backend-next monorepo.`);
  process.exit(1);
}
const out = resolve(root, 'ts/api/generated');
rmSync(out, { recursive: true, force: true });
// Same generator and pins as `OPENAPI_TS` in the monorepo Makefile, client-fetch, learner spec only.
execFileSync(
  'npx',
  ['--yes', '-p', 'typescript@6.0.3', '-p', '@hey-api/openapi-ts@0.97.1', 'openapi-ts', '-i', spec, '-o', 'kielo-shared/ts/api/generated', '-c', '@hey-api/client-fetch'],
  { cwd: monorepo, stdio: 'inherit' },
);
