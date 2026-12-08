package cli

import (
	"archive/tar"
	"bufio"
	"bytes"
	"compress/gzip"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"time"
)

const homebrewUpgradeNotice = "Installed via Homebrew; run: brew upgrade cliswap"

// ErrHomebrewManaged is returned when self-updating a binary installed in a Homebrew prefix.
var ErrHomebrewManaged = errors.New("installed via Homebrew; run: brew upgrade cliswap")

// IsHomebrewManagedPath reports whether binPath resides inside a Homebrew prefix/Cellar.
func IsHomebrewManagedPath(binPath string) bool {
	if strings.TrimSpace(binPath) == "" {
		return false
	}
	cleaned := filepath.ToSlash(filepath.Clean(binPath))
	return strings.HasPrefix(cleaned, "/opt/homebrew/") ||
		strings.HasPrefix(cleaned, "/home/linuxbrew/") ||
		strings.HasPrefix(cleaned, "/usr/local/Cellar/")
}

// FileSHA256 computes the lowercase hex SHA-256 digest of a file on disk.
func FileSHA256(path string) (string, error) {
	f, err := os.Open(path)
	if err != nil {
		return "", err
	}
	defer func() { _ = f.Close() }()
	h := sha256.New()
	if _, err := io.Copy(h, f); err != nil {
		return "", err
	}
	return hex.EncodeToString(h.Sum(nil)), nil
}

// BuildDetails extends config.BuildInfo with resolved executable path and SHA-256 hash.
type BuildDetails struct {
	Version      string `json:"version"`
	Commit       string `json:"commit,omitempty"`
	Date         string `json:"date,omitempty"`
	GoVersion    string `json:"go_version"`
	OS           string `json:"os"`
	Arch         string `json:"arch"`
	BinaryPath   string `json:"binary_path,omitempty"`
	BinarySHA256 string `json:"binary_sha256,omitempty"`
}

func (a *App) collectBuildDetails() BuildDetails {
	d := BuildDetails{
		Version:   a.Build.Version,
		Commit:    a.Build.Commit,
		Date:      a.Build.Date,
		GoVersion: a.Build.GoVer,
		OS:        a.Build.OS,
		Arch:      a.Build.Arch,
	}
	if d.Version == "" {
		d.Version = "dev"
	}
	if d.GoVersion == "" {
		d.GoVersion = runtime.Version()
	}
	if d.OS == "" {
		d.OS = runtime.GOOS
	}
	if d.Arch == "" {
		d.Arch = runtime.GOARCH
	}
	if p, err := a.ExecutablePath(); err == nil && p != "" {
		if resolved, err := filepath.EvalSymlinks(p); err == nil {
			p = resolved
		}
		d.BinaryPath = p
		if digest, err := FileSHA256(p); err == nil {
			d.BinarySHA256 = digest
		}
	}
	return d
}

func (a *App) cmdVersion(g GlobalFlags, args []string) int {
	fs := a.newFlagSet("version")
	verbose := fs.Bool("verbose", false, "include build metadata and binary SHA-256 hash")
	jsonOut := fs.Bool("json", g.JSON, "output JSON")
	if err := fs.Parse(reorderFlags(args, nil)); err != nil {
		return 2
	}
	g.JSON = *jsonOut

	d := a.collectBuildDetails()
	if !*verbose && !g.JSON {
		_, _ = fmt.Fprintf(a.Stdout, "cliswap %s\n", d.Version)
		return 0
	}
	if g.JSON {
		return writeJSON(a.Stdout, d)
	}
	_, _ = fmt.Fprintf(a.Stdout, "cliswap %s (%s/%s, %s)\n", d.Version, d.OS, d.Arch, d.GoVersion)
	if d.Commit != "" && d.Commit != "unknown" {
		rev := d.Commit
		if len(rev) > 12 {
			rev = rev[:12]
		}
		_, _ = fmt.Fprintf(a.Stdout, "commit: %s\n", rev)
	}
	if d.Date != "" && d.Date != "unknown" {
		_, _ = fmt.Fprintf(a.Stdout, "built:  %s\n", d.Date)
	}
	if d.BinaryPath != "" {
		_, _ = fmt.Fprintf(a.Stdout, "binary: %s\n", d.BinaryPath)
	}
	if d.BinarySHA256 != "" {
		_, _ = fmt.Fprintf(a.Stdout, "sha256: %s\n", d.BinarySHA256)
	}
	return 0
}

// UpgradeOptions configures release lookup, SHA-256 verification, and atomic replacement.
type UpgradeOptions struct {
	BaseURL        string
	CurrentVersion string
	TargetVersion  string
	OS             string
	Arch           string
	BinaryPath     string
	CheckOnly      bool
	HTTPClient     *http.Client
}

// UpgradeResult reports the outcome of PerformUpgrade.
type UpgradeResult struct {
	CurrentVersion string `json:"current_version"`
	TargetVersion  string `json:"target_version"`
	AssetName      string `json:"asset_name"`
	SHA256         string `json:"sha256,omitempty"`
	BinaryPath     string `json:"binary_path"`
	AlreadyCurrent bool   `json:"already_current"`
	Updated        bool   `json:"updated"`
	CheckOnly      bool   `json:"check_only"`
}

// VerifyResult reports the outcome of PerformVerify.
type VerifyResult struct {
	Version        string `json:"version"`
	AssetName      string `json:"asset_name"`
	BinaryPath     string `json:"binary_path"`
	LocalSHA256    string `json:"local_sha256"`
	OfficialSHA256 string `json:"official_sha256"`
	ArchiveSHA256  string `json:"archive_sha256"`
	Verified       bool   `json:"verified"`
}

func (a *App) cmdUpgrade(ctx context.Context, g GlobalFlags, args []string) int {
	fs := a.newFlagSet("upgrade")
	checkOnly := fs.Bool("check", false, "check for a newer release without modifying the binary")
	targetVersion := fs.String("version", "", "install a specific release tag (e.g. v0.1.0)")
	jsonOut := fs.Bool("json", g.JSON, "output JSON")
	if err := fs.Parse(reorderFlags(args, map[string]bool{"version": true})); err != nil {
		return 2
	}
	g.JSON = *jsonOut

	exePath, err := a.ExecutablePath()
	if err != nil {
		return a.fail(g, 1, fmt.Errorf("locate current cliswap binary: %w", err))
	}
	if resolved, err := filepath.EvalSymlinks(exePath); err == nil {
		exePath = resolved
	}

	reqCtx, cancel := context.WithTimeout(ctx, 60*time.Second)
	defer cancel()

	res, err := PerformUpgrade(reqCtx, UpgradeOptions{
		BaseURL:        a.ReleaseBaseURL,
		CurrentVersion: a.Build.Version,
		TargetVersion:  strings.TrimSpace(*targetVersion),
		OS:             runtime.GOOS,
		Arch:           runtime.GOARCH,
		BinaryPath:     exePath,
		CheckOnly:      *checkOnly,
		HTTPClient:     a.HTTPClient,
	})
	if err != nil {
		if errors.Is(err, ErrHomebrewManaged) {
			if g.JSON {
				writeJSON(a.Stdout, map[string]any{
					"ok":          false,
					"managed_by":  "homebrew",
					"binary_path": exePath,
					"message":     homebrewUpgradeNotice,
				})
				return 1
			}
			_, _ = fmt.Fprintln(a.Stdout, homebrewUpgradeNotice)
			return 1
		}
		return a.fail(g, 1, err)
	}
	if g.JSON {
		return writeJSON(a.Stdout, res)
	}
	if res.AlreadyCurrent {
		_, _ = fmt.Fprintf(a.Stdout, "cliswap is already up to date (%s)\n", res.CurrentVersion)
		return 0
	}
	if res.CheckOnly {
		_, _ = fmt.Fprintf(a.Stdout, "update available: %s -> %s (%s)\n", res.CurrentVersion, res.TargetVersion, res.AssetName)
		return 0
	}
	_, _ = fmt.Fprintf(a.Stdout, "Updated cliswap %s -> %s (%s)\n", res.CurrentVersion, res.TargetVersion, res.BinaryPath)
	return 0
}

func (a *App) cmdVerify(ctx context.Context, g GlobalFlags, args []string) int {
	fs := a.newFlagSet("verify")
	targetVersion := fs.String("version", "", "verify against a specific release tag (default: current binary version)")
	jsonOut := fs.Bool("json", g.JSON, "output JSON")
	if err := fs.Parse(reorderFlags(args, map[string]bool{"version": true})); err != nil {
		return 2
	}
	g.JSON = *jsonOut

	exePath, err := a.ExecutablePath()
	if err != nil {
		return a.fail(g, 1, fmt.Errorf("locate current cliswap binary: %w", err))
	}
	if resolved, err := filepath.EvalSymlinks(exePath); err == nil {
		exePath = resolved
	}
	ver := strings.TrimSpace(*targetVersion)
	if ver == "" {
		ver = a.Build.Version
	}

	reqCtx, cancel := context.WithTimeout(ctx, 60*time.Second)
	defer cancel()

	res, err := PerformVerify(reqCtx, UpgradeOptions{
		BaseURL:        a.ReleaseBaseURL,
		CurrentVersion: a.Build.Version,
		TargetVersion:  ver,
		OS:             runtime.GOOS,
		Arch:           runtime.GOARCH,
		BinaryPath:     exePath,
		HTTPClient:     a.HTTPClient,
	})
	if err != nil {
		return a.fail(g, 1, err)
	}
	if g.JSON {
		code := writeJSON(a.Stdout, res)
		if !res.Verified {
			return 1
		}
		return code
	}
	if res.Verified {
		_, _ = fmt.Fprintf(a.Stdout, "Verified cliswap %s (%s)\nsha256: %s\n", res.Version, res.BinaryPath, res.LocalSHA256)
		return 0
	}
	_, _ = fmt.Fprintf(a.Stderr, "SHA-256 mismatch for cliswap %s\nlocal:    %s\nofficial: %s\n", res.Version, res.LocalSHA256, res.OfficialSHA256)
	return 1
}

// PerformUpgrade resolves the latest release, verifies SHA-256, and atomically replaces BinaryPath.
func PerformUpgrade(ctx context.Context, opts UpgradeOptions) (UpgradeResult, error) {
	if !opts.CheckOnly && IsHomebrewManagedPath(opts.BinaryPath) {
		return UpgradeResult{}, ErrHomebrewManaged
	}
	client := opts.HTTPClient
	if client == nil {
		client = &http.Client{Timeout: 30 * time.Second}
	}
	baseURL := strings.TrimRight(opts.BaseURL, "/")
	if baseURL == "" {
		baseURL = defaultReleaseBaseURL
	}
	ver := opts.TargetVersion
	if ver == "" {
		var err error
		ver, err = resolveLatestTag(ctx, client, baseURL)
		if err != nil {
			return UpgradeResult{}, err
		}
	}
	asset := fmt.Sprintf("cliswap_%s_%s_%s.tar.gz", ver, opts.OS, opts.Arch)
	res := UpgradeResult{
		CurrentVersion: opts.CurrentVersion,
		TargetVersion:  ver,
		AssetName:      asset,
		BinaryPath:     opts.BinaryPath,
		CheckOnly:      opts.CheckOnly,
	}
	if normalizeTag(opts.CurrentVersion) == normalizeTag(ver) && ver != "" {
		res.AlreadyCurrent = true
		return res, nil
	}
	if opts.CheckOnly {
		return res, nil
	}

	archiveBytes, expectedSHA, err := fetchVerifiedArchive(ctx, client, baseURL, ver, asset)
	if err != nil {
		return UpgradeResult{}, err
	}
	binBytes, err := extractBinaryFromTarGz(archiveBytes, "cliswap")
	if err != nil {
		return UpgradeResult{}, err
	}
	if err := replaceExecutableAtomic(opts.BinaryPath, binBytes); err != nil {
		return UpgradeResult{}, err
	}
	res.SHA256 = expectedSHA
	res.Updated = true
	return res, nil
}

// PerformVerify compares the running binary's SHA-256 against the official release binary.
func PerformVerify(ctx context.Context, opts UpgradeOptions) (VerifyResult, error) {
	client := opts.HTTPClient
	if client == nil {
		client = &http.Client{Timeout: 30 * time.Second}
	}
	baseURL := strings.TrimRight(opts.BaseURL, "/")
	if baseURL == "" {
		baseURL = defaultReleaseBaseURL
	}
	ver := opts.TargetVersion
	if ver == "" || ver == "dev" {
		var err error
		ver, err = resolveLatestTag(ctx, client, baseURL)
		if err != nil {
			return VerifyResult{}, err
		}
	}
	asset := fmt.Sprintf("cliswap_%s_%s_%s.tar.gz", ver, opts.OS, opts.Arch)
	localHash, err := FileSHA256(opts.BinaryPath)
	if err != nil {
		return VerifyResult{}, fmt.Errorf("hash local binary: %w", err)
	}
	archiveBytes, archiveSHA, err := fetchVerifiedArchive(ctx, client, baseURL, ver, asset)
	if err != nil {
		return VerifyResult{}, err
	}
	binBytes, err := extractBinaryFromTarGz(archiveBytes, "cliswap")
	if err != nil {
		return VerifyResult{}, err
	}
	sum := sha256.Sum256(binBytes)
	officialHash := hex.EncodeToString(sum[:])
	return VerifyResult{
		Version:        ver,
		AssetName:      asset,
		BinaryPath:     opts.BinaryPath,
		LocalSHA256:    localHash,
		OfficialSHA256: officialHash,
		ArchiveSHA256:  archiveSHA,
		Verified:       strings.EqualFold(localHash, officialHash),
	}, nil
}

func normalizeTag(v string) string {
	v = strings.TrimSpace(v)
	if v == "" || v == "dev" {
		return v
	}
	if !strings.HasPrefix(v, "v") {
		return "v" + v
	}
	return v
}

func resolveLatestTag(ctx context.Context, client *http.Client, baseURL string) (string, error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, baseURL+"/releases/latest", nil)
	if err != nil {
		return "", err
	}
	req.Header.Set("Accept", "application/json")
	resp, err := client.Do(req)
	if err != nil {
		return "", fmt.Errorf("fetch latest release: %w", err)
	}
	defer func() { _ = resp.Body.Close() }()
	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		return "", fmt.Errorf("fetch latest release: HTTP %d", resp.StatusCode)
	}
	// If redirected to .../releases/tag/vX.Y.Z, extract tag from final URL.
	if finalURL := resp.Request.URL.Path; strings.Contains(finalURL, "/releases/tag/") {
		idx := strings.LastIndex(finalURL, "/releases/tag/")
		tag := strings.Trim(finalURL[idx+len("/releases/tag/"):], "/")
		if tag != "" {
			return tag, nil
		}
	}
	body, err := io.ReadAll(io.LimitReader(resp.Body, 1<<20))
	if err != nil {
		return "", err
	}
	var payload struct {
		TagName string `json:"tag_name"`
	}
	if err := json.Unmarshal(body, &payload); err == nil && payload.TagName != "" {
		return payload.TagName, nil
	}
	return "", errors.New("could not determine latest release tag")
}

func fetchVerifiedArchive(ctx context.Context, client *http.Client, baseURL, ver, asset string) ([]byte, string, error) {
	dlBase := fmt.Sprintf("%s/releases/download/%s", baseURL, ver)
	checksumsRaw, err := httpGetBytes(ctx, client, dlBase+"/checksums.txt", 1<<20)
	if err != nil {
		return nil, "", fmt.Errorf("download checksums.txt: %w", err)
	}
	expected := lookupChecksum(checksumsRaw, asset)
	if expected == "" {
		return nil, "", fmt.Errorf("checksum entry for %s not found in checksums.txt", asset)
	}
	archiveBytes, err := httpGetBytes(ctx, client, dlBase+"/"+asset, 64<<20)
	if err != nil {
		return nil, "", fmt.Errorf("download %s: %w", asset, err)
	}
	sum := sha256.Sum256(archiveBytes)
	actual := hex.EncodeToString(sum[:])
	if !strings.EqualFold(expected, actual) {
		return nil, "", fmt.Errorf("SHA-256 mismatch for %s (expected %s, got %s)", asset, expected, actual)
	}
	return archiveBytes, actual, nil
}

func httpGetBytes(ctx context.Context, client *http.Client, url string, maxBytes int64) ([]byte, error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, url, nil)
	if err != nil {
		return nil, err
	}
	resp, err := client.Do(req)
	if err != nil {
		return nil, err
	}
	defer func() { _ = resp.Body.Close() }()
	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		return nil, fmt.Errorf("HTTP %d", resp.StatusCode)
	}
	return io.ReadAll(io.LimitReader(resp.Body, maxBytes))
}

func lookupChecksum(raw []byte, filename string) string {
	sc := bufio.NewScanner(bytes.NewReader(raw))
	for sc.Scan() {
		fields := strings.Fields(sc.Text())
		if len(fields) < 2 {
			continue
		}
		name := strings.TrimPrefix(fields[1], "*")
		if name == filename {
			return strings.ToLower(fields[0])
		}
	}
	return ""
}

func extractBinaryFromTarGz(archive []byte, binaryName string) ([]byte, error) {
	gz, err := gzip.NewReader(bytes.NewReader(archive))
	if err != nil {
		return nil, fmt.Errorf("open gzip archive: %w", err)
	}
	defer func() { _ = gz.Close() }()
	tr := tar.NewReader(gz)
	for {
		hdr, err := tr.Next()
		if errors.Is(err, io.EOF) {
			break
		}
		if err != nil {
			return nil, fmt.Errorf("read tar archive: %w", err)
		}
		if hdr.Typeflag == tar.TypeReg && filepath.Base(hdr.Name) == binaryName {
			return io.ReadAll(io.LimitReader(tr, 64<<20))
		}
	}
	return nil, fmt.Errorf("binary %q not found in release archive", binaryName)
}

func replaceExecutableAtomic(targetPath string, binBytes []byte) error {
	dir := filepath.Dir(targetPath)
	tmp, err := os.CreateTemp(dir, ".cliswap-upgrade-*.tmp")
	if err != nil {
		return fmt.Errorf("create temp binary: %w", err)
	}
	tmpPath := tmp.Name()
	success := false
	defer func() {
		if !success {
			_ = os.Remove(tmpPath)
		}
	}()
	if _, err := tmp.Write(binBytes); err != nil {
		_ = tmp.Close()
		return err
	}
	if err := tmp.Chmod(0o755); err != nil {
		_ = tmp.Close()
		return err
	}
	if err := tmp.Sync(); err != nil {
		_ = tmp.Close()
		return err
	}
	if err := tmp.Close(); err != nil {
		return err
	}
	if err := os.Rename(tmpPath, targetPath); err != nil {
		return fmt.Errorf("replace binary: %w", err)
	}
	success = true
	return nil
}
