package main

import (
	"archive/tar"
	"archive/zip"
	"bytes"
	"compress/gzip"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha256"
	"crypto/x509"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"encoding/pem"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
)

func buildTestTarGz(t *testing.T, entries map[string]string, symlinkName string) (string, string) {
	t.Helper()
	var buf bytes.Buffer
	gz := gzip.NewWriter(&buf)
	tw := tar.NewWriter(gz)
	for name, content := range entries {
		hdr := &tar.Header{
			Name:     name,
			Mode:     0o644,
			Size:     int64(len(content)),
			Typeflag: tar.TypeReg,
		}
		if err := tw.WriteHeader(hdr); err != nil {
			t.Fatal(err)
		}
		if _, err := tw.Write([]byte(content)); err != nil {
			t.Fatal(err)
		}
	}
	if symlinkName != "" {
		hdr := &tar.Header{
			Name:     symlinkName,
			Linkname: "/etc/passwd",
			Typeflag: tar.TypeSymlink,
		}
		if err := tw.WriteHeader(hdr); err != nil {
			t.Fatal(err)
		}
	}
	if err := tw.Close(); err != nil {
		t.Fatal(err)
	}
	if err := gz.Close(); err != nil {
		t.Fatal(err)
	}
	archivePath := filepath.Join(t.TempDir(), "agent.tar.gz")
	if err := os.WriteFile(archivePath, buf.Bytes(), 0o600); err != nil {
		t.Fatal(err)
	}
	sum := sha256.Sum256(buf.Bytes())
	return archivePath, hex.EncodeToString(sum[:])
}

func buildTestNodeZip(t *testing.T, entries map[string]string) string {
	t.Helper()
	var buf bytes.Buffer
	zw := zip.NewWriter(&buf)
	for name, content := range entries {
		entry, err := zw.Create(name)
		if err != nil {
			t.Fatal(err)
		}
		if _, err := entry.Write([]byte(content)); err != nil {
			t.Fatal(err)
		}
	}
	if err := zw.Close(); err != nil {
		t.Fatal(err)
	}
	zipPath := filepath.Join(t.TempDir(), "node.zip")
	if err := os.WriteFile(zipPath, buf.Bytes(), 0o600); err != nil {
		t.Fatal(err)
	}
	return zipPath
}

func makeSignedManifest(t *testing.T, version, shaHex string) (string, string) {
	t.Helper()
	pub, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	der, err := x509.MarshalPKIXPublicKey(pub)
	if err != nil {
		t.Fatal(err)
	}
	pubPEM := string(pem.EncodeToMemory(&pem.Block{Type: "PUBLIC KEY", Bytes: der}))
	payload := []byte(ReleaseSignatureContext + "\n" + ReleaseKeyID + "\n" + version + "\n" + shaHex + "\n")
	sig := base64.StdEncoding.EncodeToString(ed25519.Sign(priv, payload))
	raw, err := json.Marshal(ReleaseManifest{
		KeyID:     ReleaseKeyID,
		Version:   version,
		SHA256:    shaHex,
		Signature: sig,
	})
	if err != nil {
		t.Fatal(err)
	}
	manifestPath := filepath.Join(t.TempDir(), "latest.json")
	if err := os.WriteFile(manifestPath, raw, 0o600); err != nil {
		t.Fatal(err)
	}
	return manifestPath, pubPEM
}

func TestVerifyRealProductionManifestV051(t *testing.T) {
	raw := []byte(`{"key_id":"yeti-ed25519-v1","version":"0.5.1","sha256":"413a818e13c025f2ea2c913320083fa70188cee726ef273bdfda6ab714427b16","signature":"Lzj8eswQGyaTfP5tgBoJpgYr/l/HsxmfQpDL8wrZt6NKfWLaGUXqx4Epn+BRO3rWV3hERNEyT7LXfi2MgkqqBA=="}`)
	manifest, err := VerifyManifestJSON(raw, ReleasePublicKeyPEM)
	if err != nil {
		t.Fatalf("expected valid v0.5.1 manifest, got error: %v", err)
	}
	if manifest.Version != "0.5.1" {
		t.Fatalf("expected version 0.5.1, got %s", manifest.Version)
	}

	tampered := bytes.ReplaceAll(raw, []byte("0.5.1"), []byte("0.5.2"))
	if _, err := VerifyManifestJSON(tampered, ReleasePublicKeyPEM); err == nil {
		t.Fatal("expected tampered manifest to fail Ed25519 verification")
	}
}

func TestFetchReleaseArchivePreservesRawBytesForIdentityAndGzipHeader(t *testing.T) {
	archivePath, expectedSHA := buildTestTarGz(t, map[string]string{
		"package/bin/cli.mjs": "ok",
		"package/dist/cli.js": "ok",
	}, "")
	rawArchive, err := os.ReadFile(archivePath)
	if err != nil {
		t.Fatal(err)
	}

	for _, contentEncoding := range []string{"", "gzip"} {
		t.Run("Content-Encoding="+contentEncoding, func(t *testing.T) {
			server := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				if got := r.Header.Get("Accept-Encoding"); got != "identity" {
					t.Errorf("expected Accept-Encoding identity, got %q", got)
				}
				if contentEncoding != "" {
					w.Header().Set("Content-Encoding", contentEncoding)
				}
				_, _ = w.Write(rawArchive)
			}))
			defer server.Close()

			transport := server.Client().Transport.(*http.Transport).Clone()
			transport.DisableCompression = true
			client := &http.Client{Transport: transport}
			got, err := fetchReleaseArchiveWithClient(client, server.URL, MaxArchiveBytes)
			if err != nil {
				t.Fatalf("fetchReleaseArchiveWithClient() error = %v", err)
			}
			if !bytes.Equal(got, rawArchive) {
				t.Fatal("downloaded archive bytes changed during HTTP transport")
			}

			gotPath := filepath.Join(t.TempDir(), "agent.tar.gz")
			if err := os.WriteFile(gotPath, got, 0o600); err != nil {
				t.Fatal(err)
			}
			if _, err := VerifyFileSHA256(gotPath, expectedSHA); err != nil {
				t.Fatalf("raw archive did not match the signed SHA-256: %v", err)
			}
		})
	}
}

func TestFetchReleaseArchiveRejectsInvalidEncodingAndRecompressedBytes(t *testing.T) {
	archivePath, expectedSHA := buildTestTarGz(t, map[string]string{
		"package/bin/cli.mjs": "ok",
		"package/dist/cli.js": "ok",
	}, "")
	rawArchive, err := os.ReadFile(archivePath)
	if err != nil {
		t.Fatal(err)
	}

	doubleCompressed := new(bytes.Buffer)
	gz := gzip.NewWriter(doubleCompressed)
	if _, err := gz.Write(rawArchive); err != nil {
		t.Fatal(err)
	}
	if err := gz.Close(); err != nil {
		t.Fatal(err)
	}

	tests := []struct {
		name      string
		headers   []string
		body      []byte
		verifySHA bool
	}{
		{name: "unsupported encoding", headers: []string{"br"}, body: rawArchive},
		{name: "multiple encodings", headers: []string{"gzip", "br"}, body: rawArchive},
		{name: "comma separated encodings", headers: []string{"gzip, gzip"}, body: rawArchive},
		{name: "recompressed payload", headers: []string{"gzip"}, body: doubleCompressed.Bytes(), verifySHA: true},
	}

	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			server := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				for _, value := range test.headers {
					w.Header().Add("Content-Encoding", value)
				}
				_, _ = w.Write(test.body)
			}))
			defer server.Close()

			transport := server.Client().Transport.(*http.Transport).Clone()
			transport.DisableCompression = true
			client := &http.Client{Transport: transport}
			got, err := fetchReleaseArchiveWithClient(client, server.URL, MaxArchiveBytes)
			if test.verifySHA {
				if err != nil {
					t.Fatalf("raw archive fetch failed before SHA verification: %v", err)
				}
				gotPath := filepath.Join(t.TempDir(), "agent.tar.gz")
				if err := os.WriteFile(gotPath, got, 0o600); err != nil {
					t.Fatal(err)
				}
				if _, err := VerifyFileSHA256(gotPath, expectedSHA); err == nil {
					t.Fatal("recompressed bytes unexpectedly matched the signed archive SHA-256")
				}
				return
			}
			if err == nil {
				t.Fatal("invalid Content-Encoding unexpectedly passed")
			}
			if got != nil {
				t.Fatal("failed download returned usable bytes")
			}
		})
	}
}

func TestFetchReleaseArchiveRejectsOversizedResponse(t *testing.T) {
	server := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		_, _ = w.Write([]byte("123456"))
	}))
	defer server.Close()

	transport := server.Client().Transport.(*http.Transport).Clone()
	transport.DisableCompression = true
	client := &http.Client{Transport: transport}
	got, err := fetchReleaseArchiveWithClient(client, server.URL, 5)
	if err == nil {
		t.Fatal("oversized response unexpectedly passed")
	}
	if got != nil {
		t.Fatal("oversized response returned usable bytes")
	}
}

func TestSaveVerifiedArchiveChecksHashBeforeCreatingFile(t *testing.T) {
	tempDir := t.TempDir()
	t.Setenv("TMPDIR", tempDir)
	t.Setenv("TMP", tempDir)
	t.Setenv("TEMP", tempDir)

	archivePath, expectedSHA := buildTestTarGz(t, map[string]string{
		"package/bin/cli.mjs": "ok",
		"package/dist/cli.js": "ok",
	}, "")
	rawArchive, err := os.ReadFile(archivePath)
	if err != nil {
		t.Fatal(err)
	}

	savedPath, err := saveVerifiedArchive(rawArchive, expectedSHA)
	if err != nil {
		t.Fatalf("valid archive could not be saved: %v", err)
	}
	savedBytes, err := os.ReadFile(savedPath)
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(savedBytes, rawArchive) {
		t.Fatal("saved archive bytes differ from the verified bytes")
	}
	if err := os.Remove(savedPath); err != nil {
		t.Fatal(err)
	}

	wrongSHA := "0" + expectedSHA[1:]
	if _, err := saveVerifiedArchive(rawArchive, wrongSHA); err == nil {
		t.Fatal("archive with an incorrect signed SHA-256 unexpectedly saved")
	}
	entries, err := os.ReadDir(tempDir)
	if err != nil {
		t.Fatal(err)
	}
	if len(entries) != 0 {
		t.Fatalf("failed verification left a usable temporary archive: %v", entries)
	}
}

func TestSafeExtractBlocksTraversalAndSymlinks(t *testing.T) {
	badTraversal, _ := buildTestTarGz(t, map[string]string{
		"package/../evil.txt": "nope",
		"package/bin/cli.mjs": "ok",
		"package/dist/cli.js": "ok",
	}, "")
	if err := SafeExtractAgentTarGz(badTraversal, t.TempDir()); err == nil {
		t.Fatal("expected path traversal archive to fail")
	}

	badSymlink, _ := buildTestTarGz(t, map[string]string{
		"package/bin/cli.mjs": "ok",
		"package/dist/cli.js": "ok",
	}, "package/link")
	if err := SafeExtractAgentTarGz(badSymlink, t.TempDir()); err == nil {
		t.Fatal("expected symlink archive to fail")
	}
}

func TestSafeExtractAgentTarGzEnforcesPerFileAndTotalLimits(t *testing.T) {
	perFileArchive, _ := buildTestTarGz(t, map[string]string{
		"package/bin/cli.mjs": "four",
		"package/dist/cli.js": "ok",
	}, "")
	perFileDest := t.TempDir()
	if err := safeExtractAgentTarGzWithLimits(perFileArchive, perFileDest, 3, 32); err == nil {
		t.Fatal("entry larger than the per-file limit unexpectedly extracted")
	}
	if _, err := os.Stat(filepath.Join(perFileDest, "bin", "cli.mjs")); !os.IsNotExist(err) {
		t.Fatal("oversized entry left a partially extracted file")
	}

	totalArchive, _ := buildTestTarGz(t, map[string]string{
		"package/bin/cli.mjs": "four",
		"package/dist/cli.js": "four",
	}, "")
	totalDest := t.TempDir()
	if err := safeExtractAgentTarGzWithLimits(totalArchive, totalDest, 4, 6); err == nil {
		t.Fatal("entries exceeding the aggregate limit unexpectedly extracted")
	}
	var extractedBytes int64
	if err := filepath.Walk(totalDest, func(_ string, info os.FileInfo, err error) error {
		if err != nil {
			return err
		}
		if !info.IsDir() {
			extractedBytes += info.Size()
		}
		return nil
	}); err != nil {
		t.Fatal(err)
	}
	if extractedBytes > 6 {
		t.Fatalf("extracted %d bytes past the aggregate limit", extractedBytes)
	}
}

func TestSafeExtractAgentTarGzRejectsTruncatedEntry(t *testing.T) {
	var compressed bytes.Buffer
	gz := gzip.NewWriter(&compressed)
	tw := tar.NewWriter(gz)
	if err := tw.WriteHeader(&tar.Header{
		Name:     "package/bin/cli.mjs",
		Mode:     0o644,
		Size:     10,
		Typeflag: tar.TypeReg,
	}); err != nil {
		t.Fatal(err)
	}
	if _, err := tw.Write([]byte("short")); err != nil {
		t.Fatal(err)
	}
	if err := gz.Close(); err != nil {
		t.Fatal(err)
	}
	archivePath := filepath.Join(t.TempDir(), "truncated.tar.gz")
	if err := os.WriteFile(archivePath, compressed.Bytes(), 0o600); err != nil {
		t.Fatal(err)
	}

	dest := t.TempDir()
	if err := SafeExtractAgentTarGz(archivePath, dest); err == nil {
		t.Fatal("truncated tar entry unexpectedly extracted")
	}
	if _, err := os.Stat(filepath.Join(dest, "bin", "cli.mjs")); !os.IsNotExist(err) {
		t.Fatal("truncated entry left a partial file")
	}
}

func TestSafeExtractNodeZipEnforcesPerFileAndTotalLimits(t *testing.T) {
	perFileArchive := buildTestNodeZip(t, map[string]string{
		"node-test/bin/node.exe": "four",
		"node-test/README.txt":   "ok",
	})
	perFileDest := t.TempDir()
	if err := safeExtractNodeZipWithLimits(perFileArchive, "node-test", perFileDest, 3, 32); err == nil {
		t.Fatal("Node ZIP entry larger than the per-file limit unexpectedly extracted")
	}
	if _, err := os.Stat(filepath.Join(perFileDest, "bin", "node.exe")); !os.IsNotExist(err) {
		t.Fatal("oversized Node ZIP entry left a partially extracted file")
	}

	totalArchive := buildTestNodeZip(t, map[string]string{
		"node-test/bin/node.exe": "four",
		"node-test/README.txt":   "four",
	})
	totalDest := t.TempDir()
	if err := safeExtractNodeZipWithLimits(totalArchive, "node-test", totalDest, 4, 6); err == nil {
		t.Fatal("Node ZIP entries exceeding the aggregate limit unexpectedly extracted")
	}
	var extractedBytes int64
	if err := filepath.Walk(totalDest, func(_ string, info os.FileInfo, err error) error {
		if err != nil {
			return err
		}
		if !info.IsDir() {
			extractedBytes += info.Size()
		}
		return nil
	}); err != nil {
		t.Fatal(err)
	}
	if extractedBytes > 6 {
		t.Fatalf("extracted %d Node ZIP bytes past the aggregate limit", extractedBytes)
	}
}

func TestUninstallReportsFailureWhenLauncherRemovalFails(t *testing.T) {
	installDir := t.TempDir()
	launcherDir := filepath.Join(t.TempDir(), "bin")
	versionsDir := filepath.Join(installDir, "versions")
	if err := os.MkdirAll(versionsDir, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(versionsDir, "old-file"), []byte("agent"), 0o600); err != nil {
		t.Fatal(err)
	}
	blockedLauncher := filepath.Join(launcherDir, "yetishell.cmd")
	if err := os.MkdirAll(filepath.Join(blockedLauncher, "child"), 0o700); err != nil {
		t.Fatal(err)
	}

	report := RunAction(ActionOptions{
		Action:      "uninstall",
		InstallDir:  installDir,
		LauncherDir: launcherDir,
	})
	if report.OK {
		t.Fatal("uninstall reported success after launcher removal failed")
	}
	if report.Error == "" {
		t.Fatal("failed uninstall did not report its error")
	}
	if _, err := os.Stat(versionsDir); !os.IsNotExist(err) {
		t.Fatal("test setup did not confirm the prior version directory was removed")
	}
}

func TestInstallRepairUpdateUninstallPreservesPairing(t *testing.T) {
	archivePath, shaHex := buildTestTarGz(t, map[string]string{
		"package/bin/cli.mjs": "console.log('cli');",
		"package/dist/cli.js": "export const ok = true;",
	}, "")
	manifestPath, pubPEM := makeSignedManifest(t, "0.5.1", shaHex)

	installDir := filepath.Join(t.TempDir(), "YetiRemoteShell")
	launcherDir := filepath.Join(t.TempDir(), "Programs")
	pairingFile := filepath.Join(installDir, "pairing-sentinel.json")
	if err := os.MkdirAll(installDir, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(pairingFile, []byte(`{"paired":true}`), 0o600); err != nil {
		t.Fatal(err)
	}

	installReport := RunAction(ActionOptions{
		Action:        "install",
		InstallDir:    installDir,
		LauncherDir:   launcherDir,
		ManifestFile:  manifestPath,
		ArchiveFile:   archivePath,
		PublicKeyPEM:  pubPEM,
		SkipNodeCheck: true,
	})
	if !installReport.OK || !installReport.SignatureVerified || !installReport.SHA256Verified {
		t.Fatalf("install failed: %+v", installReport)
	}
	cmdBytes, err := os.ReadFile(filepath.Join(launcherDir, "yetishell.cmd"))
	if err != nil || !strings.Contains(string(cmdBytes), "cli.mjs") {
		t.Fatalf("launcher missing or invalid: %v %q", err, string(cmdBytes))
	}
	completionLog := installReport.Logs[len(installReport.Logs)-1]
	if !strings.Contains(completionLog, "\""+installReport.LauncherPath+"\" setup") {
		t.Fatal("install completion log did not provide the actual pairing launcher path")
	}

	repairReport := RunAction(ActionOptions{
		Action:        "repair",
		InstallDir:    installDir,
		LauncherDir:   launcherDir,
		ManifestFile:  manifestPath,
		ArchiveFile:   archivePath,
		PublicKeyPEM:  pubPEM,
		SkipNodeCheck: true,
	})
	if !repairReport.OK {
		t.Fatalf("repair failed: %+v", repairReport)
	}

	// Downgrade musi zostać odrzucony.
	olderManifest, _ := makeSignedManifest(t, "0.4.9", shaHex)
	downgrade := RunAction(ActionOptions{
		Action:        "update",
		InstallDir:    installDir,
		LauncherDir:   launcherDir,
		ManifestFile:  olderManifest,
		ArchiveFile:   archivePath,
		PublicKeyPEM:  pubPEM,
		SkipNodeCheck: true,
	})
	if downgrade.OK {
		t.Fatal("expected downgrade to fail")
	}

	uninstallReport := RunAction(ActionOptions{
		Action:      "uninstall",
		InstallDir:  installDir,
		LauncherDir: launcherDir,
	})
	if !uninstallReport.OK {
		t.Fatalf("uninstall failed: %+v", uninstallReport)
	}
	if _, err := os.Stat(pairingFile); err != nil {
		t.Fatalf("expected pairing config to be preserved after uninstall: %v", err)
	}
	if _, err := os.Stat(filepath.Join(launcherDir, "yetishell.cmd")); !os.IsNotExist(err) {
		t.Fatalf("expected launcher to be removed after uninstall")
	}
}

func TestEnsureRuntimeNodeBootstrapAndSha256Guard(t *testing.T) {
	platform := "win-x64"
	if runtime.GOARCH == "arm64" {
		platform = "win-arm64"
	}
	prefix := "node-v" + RuntimeNodeVersion + "-" + platform
	nodeEntry := prefix + "/node"
	if runtime.GOOS == "windows" {
		nodeEntry = prefix + "/node.exe"
	}

	var buf bytes.Buffer
	zw := zip.NewWriter(&buf)
	hdr := &zip.FileHeader{Name: nodeEntry, Method: zip.Deflate}
	hdr.SetMode(0o755)
	w, err := zw.CreateHeader(hdr)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := w.Write([]byte("#!/bin/sh\necho " + RuntimeNodeVersion + "\n")); err != nil {
		t.Fatal(err)
	}
	if err := zw.Close(); err != nil {
		t.Fatal(err)
	}
	zipPath := filepath.Join(t.TempDir(), "node.zip")
	if err := os.WriteFile(zipPath, buf.Bytes(), 0o600); err != nil {
		t.Fatal(err)
	}
	sum := sha256.Sum256(buf.Bytes())
	zipSHA := hex.EncodeToString(sum[:])

	archivePath, archiveSHA := buildTestTarGz(t, map[string]string{
		"package/bin/cli.mjs": "console.log('cli');",
		"package/dist/cli.js": "export const ok = true;",
	}, "")
	manifestPath, pubPEM := makeSignedManifest(t, "0.5.1", archiveSHA)

	// Zły SHA-256 archiwum Node.js musi zablokować instalację przed rozpakowaniem.
	badReport := RunAction(ActionOptions{
		Action:             "install",
		InstallDir:         filepath.Join(t.TempDir(), "YetiBad"),
		LauncherDir:        filepath.Join(t.TempDir(), "BinBad"),
		ManifestFile:       manifestPath,
		ArchiveFile:        archivePath,
		NodeZipFile:        zipPath,
		NodeZipExpectedSHA: strings.Repeat("0", 64),
		PublicKeyPEM:       pubPEM,
		SkipNodeCheck:      false,
	})
	if badReport.OK {
		t.Fatal("expected Node.js SHA-256 mismatch to fail installation")
	}

	// Poprawny ZIP Node.js + pełna instalacja BEZ SkipNodeCheck.
	installDir := filepath.Join(t.TempDir(), "YetiGood")
	launcherDir := filepath.Join(t.TempDir(), "BinGood")
	goodReport := RunAction(ActionOptions{
		Action:             "install",
		InstallDir:         installDir,
		LauncherDir:        launcherDir,
		ManifestFile:       manifestPath,
		ArchiveFile:        archivePath,
		NodeZipFile:        zipPath,
		NodeZipExpectedSHA: zipSHA,
		PublicKeyPEM:       pubPEM,
		SkipNodeCheck:      false,
	})
	if !goodReport.OK || goodReport.NodeVersion != RuntimeNodeVersion {
		t.Fatalf("expected full install with runtime Node.js bootstrap to succeed, got: %+v", goodReport)
	}
	if !strings.Contains(goodReport.NodePath, filepath.Join("runtime", "node-v"+RuntimeNodeVersion)) {
		t.Fatalf("expected runtime Node.js path, got: %s", goodReport.NodePath)
	}
}
