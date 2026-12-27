// Canonical local checks; live emulator tests report their own skips.
import { readdirSync } from 'node:fs';
import { spawnSync } from 'node:child_process';
const files = readdirSync('tests').filter(n => /^test_.*\.cjs$/.test(n)).sort().map(n => 'tests/' + n);
let failed = false;
for (const [exe, args] of [[process.execPath, ['--test', ...files]],
  [process.env.PYTHON || 'python3', ['-m', 'unittest', 'discover', '-s', 'tests', '-p', 'test_*.py']]]) {
  const result = spawnSync(exe, args, { stdio: 'inherit' });
  if (result.error) console.error(result.error.message);
  if (result.status !== 0) failed = true;
}
process.exitCode = failed ? 1 : 0;
