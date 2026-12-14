#!/usr/bin/env node

import { createHash } from 'node:crypto';
import { execFileSync } from 'node:child_process';
import { existsSync, mkdirSync, readFileSync, statSync, writeFileSync } from 'node:fs';
import { dirname, join, resolve } from 'node:path';
import { fileURLToPath } from 'node:url';

const repositoryRoot = resolve(dirname(fileURLToPath(import.meta.url)), '..');
const windowsInstallerDir = join(repositoryRoot, 'installer/windows');
const defaultOutputPath = join(repositoryRoot, 'dist', 'YetiRemoteShellSetup.exe');

/** Kompiluje manifest asInvoker i informacje o wersji Win32, a następnie buduje YetiRemoteShellSetup.exe w Go 1.26.12. */
export function buildWindowsInstaller(options = {}) {
  const outputPath = resolve(
    options.outputPath ?? process.env.YETI_WINDOWS_INSTALLER_OUT ?? defaultOutputPath,
  );
  const goCache = options.goCache ?? process.env.GOCACHE;
  const goModCache = options.goModCache ?? process.env.GOMODCACHE;
  if (!goCache || !goModCache) {
    throw new Error('Set GOCACHE and GOMODCACHE to fresh, isolated directories.');
  }
  process.env.SOURCE_DATE_EPOCH ??= '0';
  if (!/^\d+$/.test(process.env.SOURCE_DATE_EPOCH)) {
    throw new Error('SOURCE_DATE_EPOCH must be a non-negative integer.');
  }

  mkdirSync(dirname(outputPath), { recursive: true });
  mkdirSync(goCache, { recursive: true });
  mkdirSync(goModCache, { recursive: true });

  const sysoPath = join(windowsInstallerDir, 'rsrc_windows_amd64.syso');
  const goVersion = execFileSync('go', ['version'], { encoding: 'utf8' }).trim();
  if (!/\bgo1\.26\.12\b/.test(goVersion)) {
    throw new Error('Go 1.26.12 is required; found: ' + goVersion);
  }
  execFileSync('x86_64-w64-mingw32-windres', ['-i', 'resource.rc', '-O', 'coff', '-o', sysoPath], {
    cwd: windowsInstallerDir,
    stdio: 'inherit',
  });

  if (!existsSync(sysoPath)) {
    throw new Error('Brak wygenerowanego pliku zasobów rsrc_windows_amd64.syso.');
  }

  execFileSync(
    'go',
    ['build', '-trimpath', '-buildvcs=false', '-ldflags', '-s -w -H=windowsgui', '-o', outputPath, '.'],
    {
      cwd: windowsInstallerDir,
      stdio: 'inherit',
      env: {
        ...process.env,
        GOOS: 'windows',
        GOARCH: 'amd64',
        CGO_ENABLED: '0',
        GOCACHE: goCache,
        GOMODCACHE: goModCache,
        GOPROXY: 'off',
        GOSUMDB: 'off',
        GOTOOLCHAIN: 'local',
        GOFLAGS: '-mod=readonly',
      },
    },
  );

  const bytes = readFileSync(outputPath);
  const sha256 = createHash('sha256').update(bytes).digest('hex');
  const sizeBytes = statSync(outputPath).size;
  writeFileSync(`${outputPath}.sha256`, `${sha256}  YetiRemoteShellSetup.exe\n`, 'utf8');
  return { outputPath, sha256, sizeBytes };
}

if (process.argv[1] && resolve(process.argv[1]) === fileURLToPath(import.meta.url)) {
  const outArgIndex = process.argv.indexOf('--out');
  const outputPath = outArgIndex >= 0 ? process.argv[outArgIndex + 1] : undefined;
  const result = buildWindowsInstaller({ outputPath });
  console.log(JSON.stringify({ ok: true, ...result }));
}
