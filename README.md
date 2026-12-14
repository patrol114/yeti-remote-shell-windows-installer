# Yeti Remote Shell Windows Installer

This public repository contains only the Windows x64 installer wrapper for Yeti Remote Shell. It does not contain the Device Agent, Relay, dashboard, PowerShell installer, production configuration, or private repository history.

## What the installer does

The installer is a Windows GUI application. It retrieves the current release manifest and Agent archive from remote.yetiai.pl, checks the Ed25519 manifest signature and the archive SHA-256 before extraction. It requests identity encoding and preserves the archive response bytes; a missing Content-Encoding or a single gzip value is accepted only when the signed SHA-256 matches. Other or repeated encodings fail closed. It can install, repair, update, or uninstall the separately distributed Agent. The Agent is proprietary and is not included in this repository or its releases. On the standard GUI path, if no explicit NODE_BIN override is supplied and no compatible system or managed Node.js runtime is available, the installer downloads the pinned runtime from nodejs.org and verifies its SHA-256 before installation. An invalid explicit override or an existing invalid managed runtime fails closed instead of falling back to another download.

The Agent version is selected by the signed release manifest at install time. The Go application reports installer version 1.0.33-preview, while the embedded Windows file-version resource is 1.0.33.0. Neither value is a claim that the downloaded Agent is version 0.5.2. The preview uses the Windows system application icon because separate rights for the Yeti icon asset have not been established; the window footer reads exactly by patrol114. The embedded manifest requests asInvoker, and the GUI defaults to per-user installation paths without administrator elevation.

The installer itself makes network requests to retrieve the artifacts explicitly needed for the requested install action. The separately installed Agent is proprietary and handles account and device data under the Yeti Remote Shell privacy policy: https://remote.yetiai.pl/privacy/. That Agent source and its terms are outside the license and source scope of this repository.

## Downloads

Any binary published here is an unsigned test preview for build and eligibility review only. It is not a production installer. Do not use it to install the Agent on a real device. The preview release includes the MIT license, Go third-party notice, a SHA-256 file, and a build manifest linking the artifact to its source commit and GitHub Actions run.

- [Download the unsigned YetiRemoteShellSetup.exe test preview](https://github.com/patrol114/yeti-remote-shell-windows-installer/releases/download/v1.0.33-unsigned-test/YetiRemoteShellSetup.exe)
- [Open the unsigned preview release and its provenance files](https://github.com/patrol114/yeti-remote-shell-windows-installer/releases/tag/v1.0.33-unsigned-test)
## Build and test

The build is configured for Go 1.26.12, Node.js 22.24.0, Ubuntu 24.04, and the Ubuntu 24.04 x86-64 MinGW binutils package version 2.41.90.20240122-1ubuntu1+11.4. The GitHub Actions workflow uses fresh Go caches for each run, does not restore dependency caches, verifies the source allowlist and SHA-256 manifest, runs the Go tests, builds the Windows x64 GUI executable twice with fresh caches and requires byte-for-byte identical output before uploading the unsigned artifact with its provenance manifest.

There are no third-party Go module dependencies. The installer source uses the Go standard library and Windows system APIs. Build and test commands on Ubuntu 24.04:

~~~sh
sudo apt-get update
sudo apt-get install --no-install-recommends binutils-mingw-w64-x86-64=2.41.90.20240122-1ubuntu1+11.4
export GOCACHE="$(mktemp -d)"
export GOMODCACHE="$(mktemp -d)"
node scripts/build-windows-installer.mjs
cd installer/windows
GOCACHE="$(mktemp -d)" GOMODCACHE="$(mktemp -d)" GOTOOLCHAIN=local GOPROXY=off GOSUMDB=off go test ./...
~~~

The build script requires explicit Go cache paths and the pinned Go toolchain. For a local build, use newly created cache directories as shown above; CI creates temporary caches for each run and does not restore prior caches. Generated output is kept under dist/ and is excluded from source control.

## Code signing policy

See CODE_SIGNING_POLICY.md. No SignPath subscription, certificate, or signed release is currently claimed. Any unsigned preview is clearly marked as test-only.

## License scope

The files in this repository are licensed under MIT, except the Go runtime and standard-library portions embedded in the binary, which retain their upstream license described in THIRD-PARTY-NOTICES.md. This license does not cover the separately downloaded proprietary Agent or the separately downloaded Node.js runtime.
