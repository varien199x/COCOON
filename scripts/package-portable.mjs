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
  `@echo off\r\nsetlocal\r\nset STATIC_DIR=%~dp0client\r\nif "%PORT%"=="" set PORT=8787\r\necho Starting COCOON v4 on http://127.0.0.1:%PORT% ...\r\n"%~dp0cocoon-relay.exe"\r\n`,
  'utf8',
);

writeFileSync(
  join(outDir, 'start-cocoon.sh'),
  `#!/usr/bin/env sh\nset -eu\nDIR="$(CDPATH= cd -- "$(dirname -- "$0")" && pwd)"\nexport STATIC_DIR="$DIR/client"\nexport PORT="\${PORT:-8787}"\necho "Starting COCOON v4 on http://127.0.0.1:$PORT ..."\nexec "$DIR/cocoon-relay"\n`,
  'utf8',
);

writeFileSync(
  join(outDir, 'README-PORTABLE.txt'),
  [
    'COCOON v4 — Portable Rust + WebAssembly Disposable Encrypted Rooms',
    '==================================================================',
    '',
    'Zero installation. Zero accounts. Zero database. Zero telemetry.',
    '',
    'Quick Start:',
    '  Windows : Double-click start-cocoon.bat (or run cocoon-relay.exe)',
    '  macOS / Linux : ./start-cocoon.sh',
    '  Then open http://127.0.0.1:8787 in any modern browser.',
    '',
    'Offline Verification:',
    '  Verify SHA256SUMS.txt before launching on another machine.',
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
