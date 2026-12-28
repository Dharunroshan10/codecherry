import fs from 'node:fs';
import path from 'node:path';

/**
 * Loads key=value pairs from `.env` in `cwd` into `process.env` without
 * overwriting already-set environment variables. Never called inside unit tests.
 */
export function loadDotEnv(cwd = process.cwd()): number {
  const envPath = path.join(cwd, '.env');
  let raw = '';
  try {
    raw = fs.readFileSync(envPath, 'utf8');
  } catch {
    return 0;
  }

  let loaded = 0;
  for (const line of raw.split(/\r?\n/)) {
    const trimmed = line.trim();
    if (!trimmed || trimmed.startsWith('#')) continue;
    const eqIdx = trimmed.indexOf('=');
    if (eqIdx <= 0) continue;
    const key = trimmed.slice(0, eqIdx).trim();
    let val = trimmed.slice(eqIdx + 1).trim();
    if (
      (val.startsWith('"') && val.endsWith('"')) ||
      (val.startsWith("'") && val.endsWith("'"))
    ) {
      val = val.slice(1, -1);
    }
    if (!(key in process.env) || !process.env[key]) {
      process.env[key] = val.replace(/\\n/g, '\n');
      loaded++;
    }
  }
  return loaded;
}
