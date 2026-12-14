#!/usr/bin/env node

import { createHash } from 'node:crypto';
import { execFileSync } from 'node:child_process';
import { readFileSync, statSync, writeFileSync } from 'node:fs';
import { dirname, join, resolve } from 'node:path';
import { fileURLToPath } from 'node:url';

const repositoryRoot = resolve(dirname(fileURLToPath(import.meta.url)), '..');
const artifactPath = resolve(
  process.argv[2] ?? join(repositoryRoot, 'dist', 'YetiRemoteShellSetup.exe'),
);
const digestPath = artifactPath + '.sha256';
const manifestPath = join(dirname(artifactPath), 'build-manifest.json');
const sourceRepo = 'patrol114/yeti-remote-shell-windows-installer';
const required = ['GITHUB_SHA', 'GITHUB_RUN_ID', 'GITHUB_REPOSITORY', 'GITHUB_WORKFLOW', 'GITHUB_SERVER_URL', 'SOURCE_DATE_EPOCH'];

for (const name of required) {
  if (!process.env[name]) {
    throw new Error('Missing GitHub build provenance variable: ' + name);
  }
}

if (!/^\d+$/.test(process.env.SOURCE_DATE_EPOCH)) {
  throw new Error('Invalid SOURCE_DATE_EPOCH in build provenance.');
}

if (!/^[a-f0-9]{40}$/i.test(process.env.GITHUB_SHA)) {
  throw new Error('Invalid full Git commit hash in build provenance.');
}

if (process.env.GITHUB_SERVER_URL !== 'https://github.com') {
  throw new Error('Unexpected GitHub server in build provenance.');
}

if (process.env.GITHUB_REPOSITORY !== sourceRepo) {
  throw new Error('Unexpected repository provenance: ' + process.env.GITHUB_REPOSITORY);
}

const artifact = readFileSync(artifactPath);
const sha256 = createHash('sha256').update(artifact).digest('hex');
const expected = readFileSync(digestPath, 'utf8').trim().split(/\s+/)[0];
if (expected !== sha256) {
  throw new Error('Artifact SHA-256 does not match the builder checksum file.');
}

const source = readFileSync(join(repositoryRoot, 'installer/windows/core.go'), 'utf8');
const version = source.match(/InstallerVersion\s*=\s*"([^"]+)"/)?.[1];
if (!version) {
  throw new Error('Cannot determine the installer version from source.');
}

const goVersion = execFileSync('go', ['version'], { encoding: 'utf8' }).trim();
const nodeVersion = execFileSync('node', ['--version'], { encoding: 'utf8' }).trim();
if (!/\bgo1\.26\.12\b/.test(goVersion)) {
  throw new Error('Unexpected Go toolchain: ' + goVersion);
}
if (nodeVersion !== 'v22.24.0') {
  throw new Error('Unexpected Node.js build driver: ' + nodeVersion);
}

const runUrl =
  process.env.GITHUB_SERVER_URL + '/' + sourceRepo + '/actions/runs/' + process.env.GITHUB_RUN_ID;
const serverHost = process.env.GITHUB_SERVER_URL.replace(/^https?:\/\//, '');
const manifest = {
  schemaVersion: 1,
  product: 'Yeti Remote Shell Windows Installer',
  installerVersion: version,
  target: 'windows/amd64',
  sourceRepository: 'https://' + serverHost + '/' + sourceRepo,
  sourceCommit: process.env.GITHUB_SHA,
  workflow: process.env.GITHUB_WORKFLOW,
  workflowRunId: process.env.GITHUB_RUN_ID,
  workflowRunAttempt: process.env.GITHUB_RUN_ATTEMPT ?? '1',
  workflowRunUrl: runUrl,
  sourceDateEpoch: Number(process.env.SOURCE_DATE_EPOCH),
  runnerImage: (process.env.ImageOS ?? 'unknown') + ' ' + (process.env.ImageVersion ?? 'unknown'),
  goVersion,
  nodeVersion,
  windresVersion: execFileSync('x86_64-w64-mingw32-windres', ['--version'], {
    encoding: 'utf8',
  })
    .split('\n')[0]
    .trim(),
  binutilsPackageVersion: '2.41.90.20240122-1ubuntu1+11.4',
  artifact: 'YetiRemoteShellSetup.exe',
  artifactSizeBytes: statSync(artifactPath).size,
  artifactSha256: sha256,
  authenticode: 'unsigned-test-only',
};

writeFileSync(manifestPath, JSON.stringify(manifest, null, 2) + '\n', 'utf8');
console.log(JSON.stringify({ ok: true, manifestPath, artifactSha256: sha256 }));
