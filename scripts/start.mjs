#!/usr/bin/env node
import { spawn, spawnSync } from 'node:child_process';
import { existsSync } from 'node:fs';
import { dirname, join, resolve } from 'node:path';
import { fileURLToPath } from 'node:url';

const rootDir = resolve(dirname(fileURLToPath(import.meta.url)), '..');
const serverDir = join(rootDir, 'server');
const appDir = join(rootDir, 'app');
const npmCmd = process.platform === 'win32' ? 'npm.cmd' : 'npm';
const mode = process.argv.includes('--dev') ? 'dev' : 'start';

function runSync(cmd, args, cwd) {
  const res = spawnSync(cmd, args, { cwd, stdio: 'inherit', shell: process.platform === 'win32' });
  if (res.status !== 0) {
    process.exit(res.status ?? 1);
  }
}

if (!existsSync(join(serverDir, 'node_modules'))) {
  console.log('[cocoon] Installing relay dependencies...');
  runSync(npmCmd, ['install'], serverDir);
}
if (!existsSync(join(appDir, 'node_modules'))) {
  console.log('[cocoon] Installing web app dependencies...');
  runSync(npmCmd, ['install'], appDir);
}

if (mode === 'start') {
  if (!existsSync(join(appDir, 'dist', 'index.html'))) {
    console.log('[cocoon] Building web app (one-time)...');
    runSync(npmCmd, ['run', 'build'], appDir);
  }
  if (!existsSync(join(serverDir, 'dist', 'relay.js'))) {
    console.log('[cocoon] Building relay server (one-time)...');
    runSync(npmCmd, ['run', 'build'], serverDir);
  }
  const port = process.env.PORT ?? '8787';
  console.log(`\n  COCOON v3 is starting on http://localhost:${port}`);
  console.log(`  Open that URL, click "Enter", then click "Open Paired Tab" to chat P2P.\n`);
  const child = spawn(process.execPath, [join(serverDir, 'dist', 'relay.js')], {
    cwd: serverDir,
    stdio: 'inherit',
    env: { ...process.env, PORT: port, STATIC_DIR: join(appDir, 'dist') },
  });
  child.on('exit', (code) => process.exit(code ?? 0));
} else {
  console.log('\n  COCOON v3 dev mode — starting relay (:8787) + web app (:5173) in one terminal...\n');
  const relay = spawn(npmCmd, ['run', 'dev'], {
    cwd: serverDir,
    stdio: 'inherit',
    shell: process.platform === 'win32',
  });
  const app = spawn(npmCmd, ['run', 'dev'], {
    cwd: appDir,
    stdio: 'inherit',
    shell: process.platform === 'win32',
  });
  const shutdown = () => {
    relay.kill();
    app.kill();
    process.exit(0);
  };
  process.on('SIGINT', shutdown);
  process.on('SIGTERM', shutdown);
  relay.on('exit', (code) => { if (code) process.exit(code); });
  app.on('exit', (code) => { if (code) process.exit(code); });
}
