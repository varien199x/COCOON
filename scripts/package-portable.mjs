#!/usr/bin/env node
/**
 * Builds a self-contained, flash-drive-ready COCOON v4 portable distribution in `dist-portable/`:
 *   - Single native Rust relay binary (`cocoon-relay.exe` / `cocoon-relay`)
 *   - Static Rust/WASM browser client (`client/`)
 *   - One-click launchers for Windows (`start-cocoon.bat`) and Linux/macOS (`start-cocoon.sh`)
 *   - SHA-256 checksums (`SHA256SUMS.txt`)
 *   - CycloneDX-style dependency manifest / SBOM (`SBOM.json`)
 *   - Measured artifact sizes (`MEASUREMENTS.json`)
 */
import { createHash } from 'node:crypto';
import {
  cpSync,
  existsSync,
  mkdirSync,
  readdirSync,
  readFileSync,
  rmSync,
  statSync,
  writeFileSync,
} from 'node:fs';
import { dirname, join, relative, resolve } from 'node:path';
import { fileURLToPath } from 'node:url';
import { gzipSync } from 'node:zlib';

const rootDir = resolve(dirname(fileURLToPath(import.meta.url)), '..');
const outDir = join(rootDir, 'dist-portable');
const clientSrc = join(rootDir, 'app', 'dist');
const binName = process.platform === 'win32' ? 'cocoon-relay.exe' : 'cocoon-relay';
const relaySrc = join(rootDir, 'target', 'release', binName);

if (!existsSync(join(clientSrc, 'index.html'))) {
  console.error('Missing app/dist/index.html — run `npm --prefix app run build` first.');
  process.exit(1);
}
if (!existsSync(relaySrc)) {
  console.error(`Missing ${relaySrc} — run \`cargo build -p cocoon-relay --release\` first.`);
  process.exit(1);
}

rmSync(outDir, { recursive: true, force: true });
mkdirSync(outDir, { recursive: true });
cpSync(clientSrc, join(outDir, 'client'), { recursive: true });
cpSync(relaySrc, join(outDir, binName));

writeFileSync(
  join(outDir, 'start-cocoon.bat'),
  [
    '@echo off',
    'setlocal',
    'set STATIC_DIR=%~dp0client',
    'if defined COCOON_RELEASE_PUBKEY_FILE (',
    '  "%~dp0cocoon-relay.exe" --verify-key "%COCOON_RELEASE_PUBKEY_FILE%" --open %*',
    ') else if defined COCOON_RELEASE_PUBKEY_B64 (',
    '  "%~dp0cocoon-relay.exe" --verify-key "%COCOON_RELEASE_PUBKEY_B64%" --open %*',
    ') else (',
    '  "%~dp0cocoon-relay.exe" --verify --open %*',
    ')',
    '',
  ].join('\r\n'),
  'utf8',
);

writeFileSync(
  join(outDir, 'start-cocoon.sh'),
  [
    '#!/usr/bin/env sh',
    'set -eu',
    'DIR="$(CDPATH= cd -- "$(dirname -- "$0")" && pwd)"',
    'export STATIC_DIR="$DIR/client"',
    'if [ -n "${COCOON_RELEASE_PUBKEY_FILE:-}" ]; then',
    '  exec "$DIR/cocoon-relay" --verify-key "$COCOON_RELEASE_PUBKEY_FILE" --open "$@"',
    'elif [ -n "${COCOON_RELEASE_PUBKEY_B64:-}" ]; then',
    '  exec "$DIR/cocoon-relay" --verify-key "$COCOON_RELEASE_PUBKEY_B64" --open "$@"',
    'else',
    '  exec "$DIR/cocoon-relay" --verify --open "$@"',
    'fi',
    '',
  ].join('\n'),
  'utf8',
);

writeFileSync(
  join(outDir, 'README-PORTABLE.txt'),
  [
    'COCOON v4 — Portable Disposable Encrypted Rooms',
    '================================================',
    '',
    'Open COCOON. Your browser opens automatically. No accounts, no installation.',
    '',
    'Quick Start (Local-Only Loopback by Default):',
    '  Windows       : Double-click start-cocoon.bat',
    '  macOS / Linux : ./start-cocoon.sh',
    '',
    'Integrity vs. Release Authenticity (Important):',
    '  - Running start-cocoon with no verification key checks SHA256SUMS.txt (corruption',
    '    check only). Checksums alone do NOT protect against a compromised download host.',
    '  - To verify publisher authenticity, run a PREVIOUSLY TRUSTED or independently built',
    '    cocoon-relay binary against a downloaded bundle using an out-of-band ML-DSA-87',
    '    public key (a compromised executable cannot vouch for itself):',
    '      trusted-cocoon-relay --verify-only --bundle-dir <new-bundle> \\',
    '        --verify-key <out-of-band-pub.key> --expect-version 4.0.0 \\',
    '        --min-build-time <previous_built_at_ms>',
    '  - Setting COCOON_RELEASE_PUBKEY_FILE or COCOON_RELEASE_PUBKEY_B64 causes the',
    '    launcher to enforce ML-DSA-87 signature verification (never falls back to checksums).',
    '',
    'Networking & Privacy:',
    '  - Binds to 127.0.0.1 (this computer only) and picks an available port automatically.',
    '  - Localhost invite links only work on this computer. To invite people on your LAN or',
    '    remote networks, run with --network (e.g., start-cocoon.bat --network) or point',
    '    clients at a reachable compatible wss:// relay under Advanced.',
    '  - Press Ctrl+C in the launcher window to stop cleanly and wipe all ephemeral memory.',
    '  - Running from removable media avoids installing COCOON, but does not prevent OS or',
    '    browser-level forensic traces (memory swap, browser caches, or extensions).',
    '',
  ].join('\n'),
  'utf8',
);

function walkFiles(dir) {
  const results = [];
  for (const entry of readdirSync(dir)) {
    const full = join(dir, entry);
    const st = statSync(full);
    if (st.isDirectory()) results.push(...walkFiles(full));
    else results.push(full);
  }
  return results.sort();
}

// Compute sizes (raw & gzipped static client)
const clientFiles = walkFiles(join(outDir, 'client'));
let clientRawBytes = 0;
let clientGzipBytes = 0;
for (const f of clientFiles) {
  const buf = readFileSync(f);
  clientRawBytes += buf.byteLength;
  clientGzipBytes += gzipSync(buf, { level: 9 }).byteLength;
}
const relayBytes = statSync(join(outDir, binName)).size;

// Build minimal verifiable SBOM from Cargo.lock + app/package-lock.json
const cargoLock = readFileSync(join(rootDir, 'Cargo.lock'), 'utf8');
const rustPackages = [];
const pkgBlocks = cargoLock.split('[[package]]').slice(1);
for (const block of pkgBlocks) {
  const name = /name = "([^"]+)"/.exec(block)?.[1];
  const version = /version = "([^"]+)"/.exec(block)?.[1];
  const checksum = /checksum = "([^"]+)"/.exec(block)?.[1];
  if (name && version) {
    rustPackages.push({ ecosystem: 'cargo', name, version, ...(checksum ? { sha256: checksum } : {}) });
  }
}
const appPkg = JSON.parse(readFileSync(join(rootDir, 'app', 'package.json'), 'utf8'));
const sbom = {
  format: 'cocoon-sbom-v4',
  version: '4.0.0',
  generatedAt: new Date().toISOString(),
  rustCratesCount: rustPackages.length,
  jsRuntimeDependencies: appPkg.dependencies,
  rustCrates: rustPackages,
};
writeFileSync(join(outDir, 'SBOM.json'), JSON.stringify(sbom, null, 2), 'utf8');

const totalPortableBytes = walkFiles(outDir).reduce((acc, f) => acc + statSync(f).size, 0);
const measurements = {
  staticClientRawBytes: clientRawBytes,
  staticClientGzipBytes: clientGzipBytes,
  relayBinaryBytes: relayBytes,
  totalPortableBytes,
  targets: {
    compressedStaticClientUnder2MiB: clientGzipBytes < 2 * 1024 * 1024,
    portableDistributionUnder50MiB: totalPortableBytes < 50 * 1024 * 1024,
  },
};
writeFileSync(join(outDir, 'MEASUREMENTS.json'), JSON.stringify(measurements, null, 2), 'utf8');

// Generate SHA256SUMS.txt covering every file in dist-portable
const allFiles = walkFiles(outDir).filter((f) => !f.endsWith('SHA256SUMS.txt'));
const lines = allFiles.map((f) => {
  const hash = createHash('sha256').update(readFileSync(f)).digest('hex');
  const rel = relative(outDir, f).replace(/\\/g, '/');
  return `${hash}  ${rel}`;
});
writeFileSync(join(outDir, 'SHA256SUMS.txt'), `${lines.join('\n')}\n`, 'utf8');

console.log(JSON.stringify(measurements, null, 2));
