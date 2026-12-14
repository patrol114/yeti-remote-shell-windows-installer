package main

import (
	"archive/tar"
	"archive/zip"
	"compress/gzip"
	"crypto/ed25519"
	"crypto/sha256"
	"crypto/x509"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"encoding/pem"
	"errors"
	"fmt"
	"io"
	"net/http"
	"os"
	"os/exec"
	"path"
	"path/filepath"
	"regexp"
	"runtime"
	"strconv"
	"strings"
	"time"
)

const (
	InstallerVersion        = "1.0.33-preview"
	DefaultBaseURL          = "https://remote.yetiai.pl"
	ReleaseKeyID            = "yeti-ed25519-v1"
	ReleaseSignatureContext = "YETI_REMOTE_SHELL_RELEASE_V1"
	MinimumReleaseVersion   = "0.3.0"
	MinimumNodeVersion      = "22.12.0"
	RuntimeNodeVersion      = "24.22.3"
	NodeDistBaseURL         = "https://nodejs.org/dist/v24.22.3"
	NodeWinX64SHA256        = "e612af99f626ab415ea225af6bce5c971feb448cb5cae250bb1c3fa50c5f7d9f"
	NodeWinARM64SHA256      = "b3cc74a295b39d4f273271e96f58c06dd2b35757ca12abec64c7d0598b434f14"
	MaxArchiveBytes         = 128 * 1024 * 1024
	MaxExtractedFileBytes   = 128 * 1024 * 1024
	MaxExtractedTotalBytes  = 512 * 1024 * 1024
	MaxExtractedFiles       = 25_000
	ReleasePublicKeyPEM     = "-----BEGIN PUBLIC KEY-----\nMCowBQYDK2VwAyEAORxJb798e5EYcFQzjkOKBKmq/h7gdHoB7Vh/lU67RBg=\n-----END PUBLIC KEY-----\n"
)

var (
	semverRe = regexp.MustCompile(`^(\d+)\.(\d+)\.(\d+)$`)
	sha256Re = regexp.MustCompile(`^[a-f0-9]{64}$`)
)

// ReleaseManifest opisuje podpisany manifest najnowszego wydania agenta.
type ReleaseManifest struct {
	KeyID     string `json:"key_id"`
	Version   string `json:"version"`
	SHA256    string `json:"sha256"`
	Signature string `json:"signature"`
}

// ActionOptions zawiera parametry operacji instalatora (GUI lub --headless).
type ActionOptions struct {
	Action             string
	BaseURL            string
	InstallDir         string
	LauncherDir        string
	ManifestFile       string
	ArchiveFile        string
	NodePath           string
	NodeZipFile        string
	NodeZipExpectedSHA string
	SkipNodeCheck      bool
	PublicKeyPEM       string
	OnLog              func(step int, total int, message string)
}

// ActionReport zwraca ustrukturyzowany wynik wykonania operacji lub --self-check.
type ActionReport struct {
	OK                bool     `json:"ok"`
	Action            string   `json:"action"`
	InstallerVersion  string   `json:"installerVersion"`
	Version           string   `json:"version,omitempty"`
	InstallDir        string   `json:"installDir,omitempty"`
	LauncherPath      string   `json:"launcherPath,omitempty"`
	NodePath          string   `json:"nodePath,omitempty"`
	NodeVersion       string   `json:"nodeVersion,omitempty"`
	PairingPreserved  bool     `json:"pairingPreserved"`
	SignatureVerified bool     `json:"signatureVerified"`
	SHA256Verified    bool     `json:"sha256Verified"`
	Error             string   `json:"error,omitempty"`
	Logs              []string `json:"logs"`
}

// ParseEd25519PublicKey parsuje klucz publiczny Ed25519 w formacie PEM (SPKI).
func ParseEd25519PublicKey(pemData string) (ed25519.PublicKey, error) {
	block, _ := pem.Decode([]byte(pemData))
	if block == nil {
		return nil, errors.New("invalid PEM public key")
	}
	parsed, err := x509.ParsePKIXPublicKey(block.Bytes)
	if err != nil {
		return nil, fmt.Errorf("parse public key: %w", err)
	}
	key, ok := parsed.(ed25519.PublicKey)
	if !ok {
		return nil, errors.New("public key is not Ed25519")
	}
	return key, nil
}

// CompareSemver porównuje dwie trzyczęściowe wersje semver.
func CompareSemver(left, right string) (int, error) {
	a := semverRe.FindStringSubmatch(strings.TrimSpace(left))
	b := semverRe.FindStringSubmatch(strings.TrimSpace(right))
	if a == nil || b == nil {
		return 0, fmt.Errorf("invalid semver: %q vs %q", left, right)
	}
	for i := 1; i <= 3; i++ {
		av, _ := strconv.Atoi(a[i])
		bv, _ := strconv.Atoi(b[i])
		if av < bv {
			return -1, nil
		}
		if av > bv {
			return 1, nil
		}
	}
	return 0, nil
}

// IsCompatibleNodeVersion sprawdza, czy wersja Node.js spełnia wymaganie >= 22.12.0.
func IsCompatibleNodeVersion(version string) bool {
	cleaned := strings.TrimPrefix(strings.TrimSpace(version), "v")
	cmp, err := CompareSemver(cleaned, MinimumNodeVersion)
	return err == nil && cmp >= 0
}

// VerifyManifestJSON weryfikuje strukturę, wersję minimalną oraz podpis Ed25519 manifestu latest.json.
func VerifyManifestJSON(raw []byte, publicKeyPEM string) (ReleaseManifest, error) {
	var manifest ReleaseManifest
	if err := json.Unmarshal(raw, &manifest); err != nil {
		return ReleaseManifest{}, fmt.Errorf("invalid manifest JSON: %w", err)
	}
	if manifest.KeyID != ReleaseKeyID {
		return ReleaseManifest{}, fmt.Errorf("unexpected release key_id: %q", manifest.KeyID)
	}
	if !semverRe.MatchString(manifest.Version) {
		return ReleaseManifest{}, fmt.Errorf("invalid release version: %q", manifest.Version)
	}
	cmp, err := CompareSemver(manifest.Version, MinimumReleaseVersion)
	if err != nil || cmp < 0 {
		return ReleaseManifest{}, fmt.Errorf("release version %q below minimum %s", manifest.Version, MinimumReleaseVersion)
	}
	if !sha256Re.MatchString(manifest.SHA256) {
		return ReleaseManifest{}, errors.New("invalid release sha256")
	}
	sigBytes, err := base64.StdEncoding.DecodeString(manifest.Signature)
	if err != nil || len(sigBytes) != ed25519.SignatureSize || base64.StdEncoding.EncodeToString(sigBytes) != manifest.Signature {
		return ReleaseManifest{}, errors.New("invalid base64 Ed25519 signature")
	}
	if publicKeyPEM == "" {
		publicKeyPEM = ReleasePublicKeyPEM
	}
	pubKey, err := ParseEd25519PublicKey(publicKeyPEM)
	if err != nil {
		return ReleaseManifest{}, err
	}
	payload := []byte(fmt.Sprintf("%s\n%s\n%s\n%s\n", ReleaseSignatureContext, manifest.KeyID, manifest.Version, manifest.SHA256))
	if !ed25519.Verify(pubKey, payload, sigBytes) {
		return ReleaseManifest{}, errors.New("manifest Ed25519 signature verification failed")
	}
	return manifest, nil
}

// VerifyFileSHA256 strumieniowo wylicza i porównuje skrót SHA-256 pliku archiwum.
func VerifyFileSHA256(filePath, expectedHex string) (string, error) {
	if !sha256Re.MatchString(expectedHex) {
		return "", errors.New("expected sha256 is not valid 64-hex")
	}
	f, err := os.Open(filePath)
	if err != nil {
		return "", err
	}
	defer f.Close()
	h := sha256.New()
	if _, err := io.Copy(h, io.LimitReader(f, MaxArchiveBytes+1)); err != nil {
		return "", err
	}
	actual := hex.EncodeToString(h.Sum(nil))
	if actual != expectedHex {
		return actual, fmt.Errorf("archive SHA-256 mismatch: got %s, expected %s", actual, expectedHex)
	}
	return actual, nil
}

// VerifyBytesSHA256 weryfikuje skrót bajtów przed zapisaniem pobranego artefaktu na dysku.
func VerifyBytesSHA256(data []byte, expectedHex string) (string, error) {
	if !sha256Re.MatchString(expectedHex) {
		return "", errors.New("expected sha256 is not valid 64-hex")
	}
	if int64(len(data)) > MaxArchiveBytes {
		return "", errors.New("archive exceeds maximum download size")
	}
	sum := sha256.Sum256(data)
	actual := hex.EncodeToString(sum[:])
	if actual != expectedHex {
		return actual, fmt.Errorf("archive SHA-256 mismatch: got %s, expected %s", actual, expectedHex)
	}
	return actual, nil
}

// saveVerifiedArchive zapisuje tymczasowy plik dopiero po zgodności podpisanej sumy SHA-256.
func saveVerifiedArchive(data []byte, expectedHex string) (string, error) {
	if _, err := VerifyBytesSHA256(data, expectedHex); err != nil {
		return "", err
	}
	file, err := os.CreateTemp("", "yeti-agent-*.tar.gz")
	if err != nil {
		return "", err
	}
	path := file.Name()
	if _, err := file.Write(data); err != nil {
		_ = file.Close()
		_ = os.Remove(path)
		return "", err
	}
	if err := file.Close(); err != nil {
		_ = os.Remove(path)
		return "", err
	}
	return path, nil
}

// validateArchiveEntryPath odrzuca ścieżki spoza package/, path-traversal, dyski i prefiksy UNC.
func validateArchiveEntryPath(name string) (string, error) {
	if name == "" || strings.Contains(name, "\x00") || strings.Contains(name, "\\") {
		return "", fmt.Errorf("unsafe archive path: %q", name)
	}
	if strings.HasPrefix(name, "/") {
		return "", fmt.Errorf("absolute archive path rejected: %q", name)
	}
	if len(name) >= 2 && name[1] == ':' {
		return "", fmt.Errorf("drive-prefixed archive path rejected: %q", name)
	}
	trimmed := strings.TrimSuffix(name, "/")
	if trimmed != "package" && !strings.HasPrefix(trimmed, "package/") {
		return "", fmt.Errorf("unexpected archive prefix: %q", name)
	}
	for _, seg := range strings.Split(trimmed, "/") {
		if seg == "" || seg == "." || seg == ".." {
			return "", fmt.Errorf("path traversal segment rejected: %q", name)
		}
	}
	cleaned := path.Clean(trimmed)
	if cleaned != "package" && !strings.HasPrefix(cleaned, "package/") {
		return "", fmt.Errorf("cleaned archive path escaped package/: %q", name)
	}
	rel := strings.TrimPrefix(cleaned, "package")
	rel = strings.TrimPrefix(rel, "/")
	return rel, nil
}

// SafeExtractAgentTarGz bezpiecznie rozpakowuje agent.tar.gz do destDir, odrzucając symlinki i traversal.
func SafeExtractAgentTarGz(archivePath, destDir string) error {
	return safeExtractAgentTarGzWithLimits(
		archivePath,
		destDir,
		MaxExtractedFileBytes,
		MaxExtractedTotalBytes,
	)
}

func safeExtractAgentTarGzWithLimits(archivePath, destDir string, maxFileBytes, maxTotalBytes int64) error {
	if maxFileBytes <= 0 || maxTotalBytes <= 0 {
		return errors.New("archive extraction limits must be positive")
	}
	f, err := os.Open(archivePath)
	if err != nil {
		return err
	}
	defer f.Close()
	gz, err := gzip.NewReader(io.LimitReader(f, MaxArchiveBytes))
	if err != nil {
		return fmt.Errorf("invalid gzip archive: %w", err)
	}
	defer gz.Close()
	tr := tar.NewReader(gz)
	if err := os.MkdirAll(destDir, 0o700); err != nil {
		return err
	}
	absDest, err := filepath.Abs(destDir)
	if err != nil {
		return err
	}
	fileCount := 0
	var totalExtractedBytes int64
	for {
		hdr, err := tr.Next()
		if errors.Is(err, io.EOF) {
			break
		}
		if err != nil {
			return fmt.Errorf("corrupt tar stream: %w", err)
		}
		fileCount++
		if fileCount > MaxExtractedFiles {
			return errors.New("archive exceeds maximum allowed entry count")
		}
		switch hdr.Typeflag {
		case tar.TypeDir, tar.TypeReg, tar.TypeXHeader, tar.TypeXGlobalHeader:
		default:
			return fmt.Errorf("disallowed archive entry type %q for %q", hdr.Typeflag, hdr.Name)
		}
		if hdr.Typeflag == tar.TypeXHeader || hdr.Typeflag == tar.TypeXGlobalHeader {
			continue
		}
		if hdr.Size < 0 {
			return fmt.Errorf("negative archive entry size for %q", hdr.Name)
		}
		rel, err := validateArchiveEntryPath(hdr.Name)
		if err != nil {
			return err
		}
		if rel == "" {
			continue
		}
		target := filepath.Join(absDest, filepath.FromSlash(rel))
		relCheck, err := filepath.Rel(absDest, target)
		if err != nil || relCheck == ".." || strings.HasPrefix(relCheck, ".."+string(os.PathSeparator)) {
			return fmt.Errorf("target escaped destination: %q", hdr.Name)
		}
		if hdr.Typeflag == tar.TypeDir {
			if hdr.Size != 0 {
				return fmt.Errorf("directory entry contains data: %q", hdr.Name)
			}
			if err := os.MkdirAll(target, 0o700); err != nil {
				return err
			}
			continue
		}
		if hdr.Size > maxFileBytes {
			return fmt.Errorf("archive entry exceeds per-file extraction limit: %q", hdr.Name)
		}
		if hdr.Size > maxTotalBytes-totalExtractedBytes {
			return errors.New("archive exceeds total extracted data limit")
		}
		if err := os.MkdirAll(filepath.Dir(target), 0o700); err != nil {
			return err
		}
		out, err := os.OpenFile(target, os.O_CREATE|os.O_WRONLY|os.O_TRUNC, 0o600)
		if err != nil {
			return err
		}
		written, copyErr := io.CopyN(out, tr, hdr.Size)
		closeErr := out.Close()
		if copyErr != nil {
			_ = os.Remove(target)
			return fmt.Errorf("extract archive entry %q: %w", hdr.Name, copyErr)
		}
		if closeErr != nil {
			_ = os.Remove(target)
			return closeErr
		}
		if written != hdr.Size {
			_ = os.Remove(target)
			return fmt.Errorf("truncated archive entry %q: expected %d bytes, wrote %d", hdr.Name, hdr.Size, written)
		}
		totalExtractedBytes += written
	}
	for _, required := range []string{filepath.Join(absDest, "bin", "cli.mjs"), filepath.Join(absDest, "dist", "cli.js")} {
		info, err := os.Stat(required)
		if err != nil || info.IsDir() {
			return fmt.Errorf("incomplete archive: missing %s", filepath.Base(required))
		}
	}
	return nil
}

// DetectNode sprawdza dostępność kompatybilnego Node.js (>= 22.12.0).
func DetectNode(explicitPath string) (string, string, error) {
	candidate := explicitPath
	if candidate == "" {
		if envBin := os.Getenv("NODE_BIN"); envBin != "" {
			candidate = envBin
		}
	}
	if candidate == "" {
		found, err := exec.LookPath("node")
		if err != nil {
			return "", "", fmt.Errorf("Node.js %s+ not found in PATH", MinimumNodeVersion)
		}
		candidate = found
	}
	out, err := exec.Command(candidate, "-p", "process.versions.node").Output()
	if err != nil {
		return "", "", fmt.Errorf("failed to query Node.js version from %s: %w", candidate, err)
	}
	ver := strings.TrimSpace(string(out))
	if !IsCompatibleNodeVersion(ver) {
		return candidate, ver, fmt.Errorf("Node.js %s+ required, detected %s", MinimumNodeVersion, ver)
	}
	return candidate, ver, nil
}

// safeExtractNodeZip bezpiecznie rozpakowuje archiwum ZIP Node.js z blokadą ZipSlip i symlinków.
func safeExtractNodeZip(zipPath, expectedPrefix, destDir string) error {
	return safeExtractNodeZipWithLimits(zipPath, expectedPrefix, destDir, MaxExtractedFileBytes, MaxExtractedTotalBytes)
}

func safeExtractNodeZipWithLimits(zipPath, expectedPrefix, destDir string, maxFileBytes, maxTotalBytes int64) error {
	if maxFileBytes <= 0 || maxTotalBytes <= 0 {
		return errors.New("Node.js archive extraction limits must be positive")
	}
	zr, err := zip.OpenReader(zipPath)
	if err != nil {
		return fmt.Errorf("invalid node zip archive: %w", err)
	}
	defer zr.Close()
	if err := os.MkdirAll(destDir, 0o700); err != nil {
		return err
	}
	absDest, err := filepath.Abs(destDir)
	if err != nil {
		return err
	}
	if len(zr.File) > MaxExtractedFiles {
		return errors.New("node zip archive exceeds maximum allowed entry count")
	}
	var totalExtractedBytes int64
	for _, entry := range zr.File {
		name := strings.ReplaceAll(entry.Name, "\\", "/")
		if name == "" || strings.HasPrefix(name, "/") || strings.Contains(name, "\x00") || (len(name) >= 2 && name[1] == ':') {
			return fmt.Errorf("unsafe node zip path: %q", entry.Name)
		}
		if entry.Mode()&os.ModeSymlink != 0 {
			return fmt.Errorf("symlink rejected in node zip: %q", entry.Name)
		}
		trimmed := strings.TrimSuffix(name, "/")
		if trimmed != expectedPrefix && !strings.HasPrefix(trimmed, expectedPrefix+"/") {
			return fmt.Errorf("unexpected node zip prefix: %q", entry.Name)
		}
		for _, seg := range strings.Split(trimmed, "/") {
			if seg == "" || seg == "." || seg == ".." {
				return fmt.Errorf("zip traversal segment rejected: %q", entry.Name)
			}
		}
		rel := strings.TrimPrefix(strings.TrimPrefix(path.Clean(trimmed), expectedPrefix), "/")
		if rel == "" {
			continue
		}
		target := filepath.Join(absDest, filepath.FromSlash(rel))
		relCheck, err := filepath.Rel(absDest, target)
		if err != nil || relCheck == ".." || strings.HasPrefix(relCheck, ".."+string(os.PathSeparator)) {
			return fmt.Errorf("node zip entry escaped target: %q", entry.Name)
		}
		if entry.FileInfo().IsDir() {
			if entry.UncompressedSize64 != 0 {
				return fmt.Errorf("Node.js ZIP directory entry contains data: %q", entry.Name)
			}
			if err := os.MkdirAll(target, 0o700); err != nil {
				return err
			}
			continue
		}
		if entry.UncompressedSize64 > uint64(maxFileBytes) {
			return fmt.Errorf("Node.js ZIP entry exceeds per-file extraction limit: %q", entry.Name)
		}
		if entry.UncompressedSize64 > uint64(maxTotalBytes-totalExtractedBytes) {
			return errors.New("Node.js ZIP exceeds total extracted data limit")
		}
		if err := os.MkdirAll(filepath.Dir(target), 0o700); err != nil {
			return err
		}
		rc, err := entry.Open()
		if err != nil {
			return err
		}
		mode := os.FileMode(0o600)
		if entry.Mode()&0o111 != 0 {
			mode = 0o700
		}
		out, err := os.OpenFile(target, os.O_CREATE|os.O_WRONLY|os.O_TRUNC, mode)
		if err != nil {
			_ = rc.Close()
			return err
		}
		written, copyErr := io.Copy(out, io.LimitReader(rc, int64(entry.UncompressedSize64)+1))
		if copyErr != nil {
			_ = out.Close()
			_ = rc.Close()
			_ = os.Remove(target)
			return copyErr
		}
		if err := out.Close(); err != nil {
			_ = rc.Close()
			_ = os.Remove(target)
			return err
		}
		if err := rc.Close(); err != nil {
			_ = os.Remove(target)
			return err
		}
		if written != int64(entry.UncompressedSize64) {
			_ = os.Remove(target)
			return fmt.Errorf("truncated or oversized Node.js ZIP entry %q: expected %d bytes, wrote %d", entry.Name, entry.UncompressedSize64, written)
		}
		totalExtractedBytes += written
	}
	return nil
}

// EnsureRuntimeNode wykrywa kompatybilny systemowy Node.js albo atomowo przygotowuje przypięty runtime 24.22.3.
func EnsureRuntimeNode(installDir, explicitPath, nodeZipFile, nodeZipExpectedSHA string) (string, string, error) {
	if explicitPath != "" || os.Getenv("NODE_BIN") != "" {
		return DetectNode(explicitPath)
	}
	if nodeZipFile == "" {
		if pathFound, ver, err := DetectNode(""); err == nil {
			return pathFound, ver, nil
		}
	}
	nodeExeName := "node.exe"
	if runtime.GOOS != "windows" {
		nodeExeName = "node"
	}
	runtimeRoot := filepath.Join(installDir, "runtime")
	runtimeDir := filepath.Join(runtimeRoot, "node-v"+RuntimeNodeVersion)
	runtimeNode := filepath.Join(runtimeDir, nodeExeName)
	if _, err := os.Stat(runtimeNode); err == nil {
		if p, ver, dErr := DetectNode(runtimeNode); dErr == nil {
			return p, ver, nil
		}
		return "", "", fmt.Errorf("existing runtime Node.js is incomplete or invalid: %s", runtimeDir)
	}

	platform := "win-x64"
	expectedSHA := NodeWinX64SHA256
	if runtime.GOARCH == "arm64" {
		platform = "win-arm64"
		expectedSHA = NodeWinARM64SHA256
	}
	if nodeZipExpectedSHA != "" {
		expectedSHA = nodeZipExpectedSHA
	}
	archiveName := "node-v" + RuntimeNodeVersion + "-" + platform

	zipPath := nodeZipFile
	if zipPath == "" {
		zipBytes, dlErr := fetchHTTPS(NodeDistBaseURL+"/"+archiveName+".zip", MaxArchiveBytes)
		if dlErr != nil {
			return "", "", fmt.Errorf("download Node.js %s (%s): %w", RuntimeNodeVersion, platform, dlErr)
		}
		tmpFile, tmpErr := os.CreateTemp("", "yeti-node-*.zip")
		if tmpErr != nil {
			return "", "", tmpErr
		}
		zipPath = tmpFile.Name()
		defer os.Remove(zipPath)
		if _, wErr := tmpFile.Write(zipBytes); wErr != nil {
			_ = tmpFile.Close()
			return "", "", wErr
		}
		if cErr := tmpFile.Close(); cErr != nil {
			return "", "", cErr
		}
	}

	if _, err := VerifyFileSHA256(zipPath, expectedSHA); err != nil {
		return "", "", fmt.Errorf("Node.js archive SHA-256 verification failed: %w", err)
	}
	if err := os.MkdirAll(runtimeRoot, 0o700); err != nil {
		return "", "", err
	}
	stagingDir, err := os.MkdirTemp(runtimeRoot, ".node-staging-")
	if err != nil {
		return "", "", err
	}
	defer os.RemoveAll(stagingDir)
	if err := safeExtractNodeZip(zipPath, archiveName, stagingDir); err != nil {
		return "", "", err
	}
	stagedNode := filepath.Join(stagingDir, nodeExeName)
	if _, _, err := DetectNode(stagedNode); err != nil {
		return "", "", fmt.Errorf("extracted runtime Node.js self-check failed: %w", err)
	}
	if err := os.Rename(stagingDir, runtimeDir); err != nil {
		return "", "", fmt.Errorf("activate runtime Node.js directory: %w", err)
	}
	return DetectNode(runtimeNode)
}

func fetchHTTPS(url string, maxBytes int64) ([]byte, error) {
	if !strings.HasPrefix(url, "https://") {
		return nil, fmt.Errorf("non-HTTPS URL rejected: %s", url)
	}
	client := &http.Client{
		Timeout: 30 * time.Second,
		CheckRedirect: func(_ *http.Request, _ []*http.Request) error {
			return errors.New("redirects are disallowed for release downloads")
		},
	}
	resp, err := client.Get(url)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("HTTP %d from %s", resp.StatusCode, url)
	}
	return io.ReadAll(io.LimitReader(resp.Body, maxBytes))
}

// fetchReleaseArchive pobiera surowe bajty archiwum i nie dekoduje Content-Encoding.
func fetchReleaseArchive(url string, maxBytes int64) ([]byte, error) {
	defaultTransport, ok := http.DefaultTransport.(*http.Transport)
	if !ok {
		return nil, errors.New("default HTTP transport cannot be safely cloned")
	}
	transport := defaultTransport.Clone()
	transport.DisableCompression = true
	client := &http.Client{
		Transport: transport,
		Timeout:   30 * time.Second,
		CheckRedirect: func(_ *http.Request, _ []*http.Request) error {
			return errors.New("redirects are disallowed for release downloads")
		},
	}
	return fetchReleaseArchiveWithClient(client, url, maxBytes)
}

// fetchReleaseArchiveWithClient odrzuca wielokrotne i nieobsługiwane kodowania odpowiedzi.
func fetchReleaseArchiveWithClient(client *http.Client, url string, maxBytes int64) ([]byte, error) {
	if !strings.HasPrefix(url, "https://") {
		return nil, fmt.Errorf("non-HTTPS URL rejected: %s", url)
	}
	if client == nil {
		return nil, errors.New("HTTP client is required")
	}
	if maxBytes <= 0 {
		return nil, errors.New("maximum download size must be positive")
	}

	req, err := http.NewRequest(http.MethodGet, url, nil)
	if err != nil {
		return nil, err
	}
	req.Header.Set("Accept-Encoding", "identity")
	resp, err := client.Do(req)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("HTTP %d from %s", resp.StatusCode, url)
	}
	if resp.Uncompressed {
		return nil, errors.New("release archive was transparently decompressed")
	}

	encodings := resp.Header.Values("Content-Encoding")
	if len(encodings) > 1 {
		return nil, errors.New("multiple Content-Encoding values are rejected")
	}
	if len(encodings) == 1 && !strings.EqualFold(strings.TrimSpace(encodings[0]), "gzip") {
		return nil, fmt.Errorf("unsupported release archive Content-Encoding: %q", encodings[0])
	}
	if resp.ContentLength > maxBytes {
		return nil, errors.New("archive exceeds maximum download size")
	}

	data, err := io.ReadAll(io.LimitReader(resp.Body, maxBytes+1))
	if err != nil {
		return nil, err
	}
	if int64(len(data)) > maxBytes {
		return nil, errors.New("archive exceeds maximum download size")
	}
	return data, nil
}

func writeLaunchers(launcherDir, installDir, version, nodePath string) (string, error) {
	if err := os.MkdirAll(launcherDir, 0o700); err != nil {
		return "", err
	}
	nodeRef := nodePath
	if nodeRef == "" {
		nodeRef = "node"
	}
	cliRel := filepath.Join(installDir, "versions", "v"+version, "bin", "cli.mjs")
	cmdBody := fmt.Sprintf("@echo off\r\n\"%s\" \"%s\" %%*\r\n", strings.ReplaceAll(nodeRef, "%", "%%"), strings.ReplaceAll(cliRel, "%", "%%"))
	primary := filepath.Join(launcherDir, "yetishell.cmd")
	legacy := filepath.Join(launcherDir, "yeti-shell.cmd")
	for _, target := range []string{primary, legacy} {
		tmp := target + ".tmp"
		if err := os.WriteFile(tmp, []byte(cmdBody), 0o700); err != nil {
			return "", err
		}
		if err := os.Rename(tmp, target); err != nil {
			_ = os.Remove(tmp)
			return "", err
		}
	}
	return primary, nil
}

// removeFileIfPresent usuwa plik launchera, a brak pliku traktuje jako stan poprawny.
func removeFileIfPresent(path string) error {
	err := os.Remove(path)
	if errors.Is(err, os.ErrNotExist) {
		return nil
	}
	return err
}

// RunAction wykonuje self-check, install, update, repair lub uninstall z zachowaniem parowania.
func RunAction(opts ActionOptions) ActionReport {
	action := strings.ToLower(strings.TrimSpace(opts.Action))
	if action == "" {
		action = "install"
	}
	report := ActionReport{
		Action:           action,
		InstallerVersion: InstallerVersion,
		InstallDir:       opts.InstallDir,
		PairingPreserved: true,
		Logs:             []string{},
	}
	logStep := func(step int, msg string) {
		line := fmt.Sprintf("[%d/5] %s", step, msg)
		report.Logs = append(report.Logs, line)
		if opts.OnLog != nil {
			opts.OnLog(step, 5, msg)
		}
	}
	fail := func(err error) ActionReport {
		report.OK = false
		report.Error = err.Error()
		report.Logs = append(report.Logs, "[ERROR] "+err.Error())
		if opts.OnLog != nil {
			opts.OnLog(5, 5, "[ERROR] "+err.Error())
		}
		return report
	}

	if action == "self-check" {
		if _, err := ParseEd25519PublicKey(ReleasePublicKeyPEM); err != nil {
			return fail(err)
		}
		report.OK = true
		report.SignatureVerified = true
		logStep(1, "Embedded Ed25519 release public key ("+ReleaseKeyID+") verified.")
		report.Logs = append(report.Logs, "[SUCCESS] Yeti Remote Shell Windows Installer self-check passed.")
		return report
	}

	if opts.InstallDir == "" {
		return fail(errors.New("install directory is required"))
	}
	launcherDir := opts.LauncherDir
	if launcherDir == "" {
		launcherDir = filepath.Join(opts.InstallDir, "bin")
	}

	if action == "uninstall" {
		logStep(1, "Preparing uninstall of Yeti Remote Shell binaries (user pairing preserved)...")
		if err := os.RemoveAll(filepath.Join(opts.InstallDir, "versions")); err != nil {
			return fail(fmt.Errorf("remove installed versions: %w", err))
		}
		if err := removeFileIfPresent(filepath.Join(opts.InstallDir, "installed-version")); err != nil {
			return fail(fmt.Errorf("remove installed version marker: %w", err))
		}
		if err := removeFileIfPresent(filepath.Join(launcherDir, "yetishell.cmd")); err != nil {
			return fail(fmt.Errorf("remove primary launcher: %w", err))
		}
		if err := removeFileIfPresent(filepath.Join(launcherDir, "yeti-shell.cmd")); err != nil {
			return fail(fmt.Errorf("remove legacy launcher: %w", err))
		}
		logStep(5, "[SUCCESS] Yeti Remote Shell agent binaries removed; existing pairing data preserved.")
		report.OK = true
		return report
	}

	if action != "install" && action != "update" && action != "repair" {
		return fail(fmt.Errorf("unsupported action: %s", action))
	}

	logStep(1, "Checking Node.js runtime and installation directory...")
	if !opts.SkipNodeCheck {
		nodePath, nodeVer, err := EnsureRuntimeNode(opts.InstallDir, opts.NodePath, opts.NodeZipFile, opts.NodeZipExpectedSHA)
		if err != nil {
			return fail(err)
		}
		report.NodePath = nodePath
		report.NodeVersion = nodeVer
	} else {
		report.NodePath = opts.NodePath
		if report.NodePath == "" {
			report.NodePath = "node"
		}
		report.NodeVersion = "skipped-in-headless-test"
	}

	baseURL := strings.TrimRight(opts.BaseURL, "/")
	if baseURL == "" {
		baseURL = DefaultBaseURL
	}

	logStep(2, "Loading and verifying signed release manifest (Ed25519 "+ReleaseKeyID+")...")
	var rawManifest []byte
	var err error
	if opts.ManifestFile != "" {
		rawManifest, err = os.ReadFile(opts.ManifestFile)
	} else {
		rawManifest, err = fetchHTTPS(baseURL+"/downloads/yeti-remote-shell/latest.json", 64*1024)
	}
	if err != nil {
		return fail(fmt.Errorf("load manifest: %w", err))
	}
	manifest, err := VerifyManifestJSON(rawManifest, opts.PublicKeyPEM)
	if err != nil {
		return fail(err)
	}
	report.Version = manifest.Version
	report.SignatureVerified = true

	// Sprawdź ochronę przed downgrade'em (z wyjątkiem repair tej samej wersji).
	installedVerPath := filepath.Join(opts.InstallDir, "installed-version")
	if prevBytes, readErr := os.ReadFile(installedVerPath); readErr == nil {
		prev := strings.TrimSpace(string(prevBytes))
		if cmp, cmpErr := CompareSemver(manifest.Version, prev); cmpErr == nil && cmp < 0 {
			return fail(fmt.Errorf("refusing downgrade from %s to %s", prev, manifest.Version))
		}
	}

	logStep(3, fmt.Sprintf("Fetching Yeti Remote Shell v%s and verifying SHA-256...", manifest.Version))
	archivePath := opts.ArchiveFile
	var tempArchive string
	if archivePath == "" {
		archiveBytes, dlErr := fetchReleaseArchive(fmt.Sprintf("%s/downloads/yeti-remote-shell/releases/v%s/agent.tar.gz", baseURL, manifest.Version), MaxArchiveBytes)
		if dlErr != nil {
			return fail(fmt.Errorf("download archive: %w", dlErr))
		}
		var saveErr error
		tempArchive, saveErr = saveVerifiedArchive(archiveBytes, manifest.SHA256)
		if saveErr != nil {
			return fail(saveErr)
		}
		defer os.Remove(tempArchive)
		archivePath = tempArchive
	}
	if _, err := VerifyFileSHA256(archivePath, manifest.SHA256); err != nil {
		return fail(err)
	}
	report.SHA256Verified = true

	logStep(4, fmt.Sprintf("Installing Yeti Remote Shell v%s atomically (pairing preserved)...", manifest.Version))
	versionsDir := filepath.Join(opts.InstallDir, "versions")
	if err := os.MkdirAll(versionsDir, 0o700); err != nil {
		return fail(err)
	}
	targetVersionDir := filepath.Join(versionsDir, "v"+manifest.Version)
	stagingDir, err := os.MkdirTemp(versionsDir, ".staging-v"+manifest.Version+"-")
	if err != nil {
		return fail(err)
	}
	defer os.RemoveAll(stagingDir)

	if err := SafeExtractAgentTarGz(archivePath, stagingDir); err != nil {
		return fail(err)
	}

	var backupDir string
	if _, statErr := os.Stat(targetVersionDir); statErr == nil {
		backupDir = targetVersionDir + ".bak-" + strconv.FormatInt(time.Now().UnixNano(), 10)
		if err := os.Rename(targetVersionDir, backupDir); err != nil {
			return fail(fmt.Errorf("backup existing version: %w", err))
		}
	}
	if err := os.Rename(stagingDir, targetVersionDir); err != nil {
		if backupDir != "" {
			_ = os.Rename(backupDir, targetVersionDir)
		}
		return fail(fmt.Errorf("activate version directory: %w", err))
	}
	if backupDir != "" {
		_ = os.RemoveAll(backupDir)
	}

	verTmp := installedVerPath + ".tmp"
	if err := os.WriteFile(verTmp, []byte(manifest.Version+"\n"), 0o600); err != nil {
		return fail(err)
	}
	if err := os.Rename(verTmp, installedVerPath); err != nil {
		_ = os.Remove(verTmp)
		return fail(err)
	}

	launcherPath, err := writeLaunchers(launcherDir, opts.InstallDir, manifest.Version, report.NodePath)
	if err != nil {
		return fail(err)
	}
	report.LauncherPath = launcherPath

	logStep(5, fmt.Sprintf("[SUCCESS] Yeti Remote Shell v%s (%s) complete. To pair, click Launch Pairing or run \"%s\" setup.", manifest.Version, action, launcherPath))
	report.OK = true
	return report
}
