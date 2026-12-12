#!/usr/bin/env node
import { spawn, spawnSync } from 'node:child_process';
import { existsSync } from 'node:fs';
import { dirname, join, resolve } from 'node:path';
import { fileURLToPath } from 'node:url';

const rootDir = resolve(dirname(fileURLToPath(import.meta.url)), '..');
const appDir = join(rootDir, 'app');
const relayBinName = process.platform === 'win32' ? 'cocoon-relay.exe' : 'cocoon-relay';
const relayBin = join(rootDir, 'target', 'release', relayBinName);
const npmCmd = process.platform === 'win32' ? 'npm.cmd' : 'npm';

function runSync(cmd, args, cwd) {
  const res = spawnSync(cmd, args, { cwd, stdio: 'inherit', shell: process.platform === 'win32' });
  if (res.status !== 0) process.exit(res.status ?? 1);
}

if (!existsSync(join(appDir, 'node_modules'))) {
  runSync(npmCmd, ['install'], appDir);
}
if (!existsSync(join(appDir, 'dist', 'index.html'))) {
  runSync(npmCmd, ['run', 'build'], appDir);
}
if (!existsSync(relayBin)) {
  runSync('cargo', ['build', '-p', 'cocoon-relay', '--release'], rootDir);
}

const extraArgs = process.argv.slice(2);
const child = spawn(relayBin, ['--open', ...extraArgs], {
  cwd: rootDir,
  stdio: 'inherit',
  env: { ...process.env, STATIC_DIR: join(appDir, 'dist') },
});
const shutdown = () => child.kill('SIGTERM');
process.on('SIGINT', shutdown);
process.on('SIGTERM', shutdown);
child.on('exit', (code) => process.exit(code ?? 0));
