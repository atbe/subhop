package agy

import (
	"bufio"
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"runtime"
	"strings"
	"sync"
	"time"

	"github.com/atbe/subhop/internal/provider"
	"github.com/atbe/subhop/internal/store"
)

const (
	defaultTokenEndpoint = "https://oauth2.googleapis.com/token"
	maxWrapperHops       = 6
	maxWrapperBytes      = 4096
)

// SHA-256 fingerprints of Antigravity's public OAuth clients embedded in the
// installed `agy` binary. Real client IDs/secrets are NEVER stored in source;
// they are discovered at runtime from the local `agy` binary or env overrides.
var (
	consumerClientIDHashes = map[string]bool{
		"bf00c418024ba6bf606ccdc37120976e41bc429dd1d46ecf16a729aa532626ea": true,
	}
	consumerClientSecretHashes = map[string]bool{
		"1d2f041093fd95aa8995a038c711d50a7960da09a505381c09a745d6ad0ecc60": true,
		"23d89fc5fbce73ed5b9e0cf0ca786bd0eb1bcdff8f65d03dc022d299ad2234b6": true,
	}
	gcpClientIDHashes = map[string]bool{
		"69dee430c4e956f6b672b99a846566d6a86814999fc3b3b050697c0d65ea80c3": true,
	}
	gcpClientSecretHashes = map[string]bool{
		"a2ddedc84850a9c48b7e01d61700848083bf0e10fb8d6c99c496803e8b48ced0": true,
	}

	reGoogleClientID         = regexp.MustCompile(`[0-9]+-[a-z0-9]+\.apps\.googleusercontent\.com`)
	googleClientIDSuffix     = []byte(".apps.googleusercontent.com")
	googleClientSecretPrefix = []byte("GOCSPX-")

	oauthScanCacheMu  sync.Mutex
	oauthScanCache    = make(map[oauthScanCacheKey]oauthScanCacheEntry)
	oauthScanInflight = make(map[oauthScanCacheKey]*oauthScanFlight)
)

const minCachedBinaryBytes = 64 * 1024

type oauthScanCacheKey struct {
	path        string
	size        int64
	modUnixNano int64
	isGCP       bool
}

type oauthScanCacheEntry struct {
	client OAuthClient
	err    error
}

type oauthScanFlight struct {
	done   chan struct{}
	client OAuthClient
	err    error
}

// ErrClientDiscovery indicates OAuth client credentials could not be discovered.
var ErrClientDiscovery = errors.New("agy OAuth client discovery failed")

// OAuthClient holds runtime-discovered Google OAuth client credentials.
type OAuthClient struct {
	ClientID     string
	ClientSecret string
}

// DiscoverOAuthClientForToken resolves OAuth client credentials for tf.
// Antigravity v1.5.31+ unified sign-in tokens use the GCP/unified OAuth client.
func DiscoverOAuthClientForToken(agyBin string, tf TokenFile) (OAuthClient, error) {
	if tf.UsesUnifiedOAuthClient() {
		return DiscoverOAuthClient(agyBin, AuthMethodGCP)
	}
	return DiscoverOAuthClient(agyBin, tf.CanonicalAuthMethod())
}

// DiscoverOAuthClient resolves OAuth client credentials for authMethod via env
// overrides first, then by scanning the installed `agy` binary against known
// SHA-256 fingerprints.
func DiscoverOAuthClient(agyBin, authMethod string) (OAuthClient, error) {
	isGCP := strings.EqualFold(strings.TrimSpace(authMethod), AuthMethodGCP)
	if isGCP {
		id := strings.TrimSpace(os.Getenv("SUBHOP_AGY_GCP_CLIENT_ID"))
		sec := strings.TrimSpace(os.Getenv("SUBHOP_AGY_GCP_CLIENT_SECRET"))
		if id != "" && sec != "" {
			return OAuthClient{ClientID: id, ClientSecret: sec}, nil
		}
	} else {
		id := strings.TrimSpace(os.Getenv("SUBHOP_AGY_CLIENT_ID"))
		sec := strings.TrimSpace(os.Getenv("SUBHOP_AGY_CLIENT_SECRET"))
		if id != "" && sec != "" {
			return OAuthClient{ClientID: id, ClientSecret: sec}, nil
		}
	}

	if agyBin == "" {
		return OAuthClient{}, fmt.Errorf("%w: agy binary not found (set SUBHOP_AGY_CLIENT_ID/SECRET)", ErrClientDiscovery)
	}
	resolved, err := unwrapExecutable(agyBin)
	if err != nil {
		return OAuthClient{}, fmt.Errorf("%w: %w", ErrClientDiscovery, err)
	}
	var (
		cacheKey oauthScanCacheKey
		canCache bool
		flight   *oauthScanFlight
	)
	if info, statErr := os.Stat(resolved); statErr == nil && info.Mode().IsRegular() && info.Size() > minCachedBinaryBytes {
		cacheKey = oauthScanCacheKey{
			path:        resolved,
			size:        info.Size(),
			modUnixNano: info.ModTime().UnixNano(),
			isGCP:       isGCP,
		}
		canCache = true
		oauthScanCacheMu.Lock()
		if cached, hit := oauthScanCache[cacheKey]; hit {
			oauthScanCacheMu.Unlock()
			return cached.client, cached.err
		}
		if existing, running := oauthScanInflight[cacheKey]; running {
			oauthScanCacheMu.Unlock()
			<-existing.done
			return existing.client, existing.err
		}
		flight = &oauthScanFlight{done: make(chan struct{})}
		oauthScanInflight[cacheKey] = flight
		oauthScanCacheMu.Unlock()
	}

	var (
		client  OAuthClient
		scanErr error
	)
	if isGCP {
		client, scanErr = scanBinaryForClient(resolved, gcpClientIDHashes, gcpClientSecretHashes)
	} else {
		client, scanErr = scanBinaryForClient(resolved, consumerClientIDHashes, consumerClientSecretHashes)
	}
	if canCache {
		flight.client = client
		flight.err = scanErr
		oauthScanCacheMu.Lock()
		delete(oauthScanInflight, cacheKey)
		if len(oauthScanCache) >= 32 {
			oauthScanCache = make(map[oauthScanCacheKey]oauthScanCacheEntry)
		}
		oauthScanCache[cacheKey] = oauthScanCacheEntry{client: client, err: scanErr}
		oauthScanCacheMu.Unlock()
		close(flight.done)
	}
	return client, scanErr
}

func unwrapExecutable(path string) (string, error) {
	origBase := filepath.Base(path)
	cur := path
	var visited []os.FileInfo
	for range maxWrapperHops {
		if st, err := os.Stat(cur); err == nil {
			visited = append(visited, st)
		}
		realPath, err := filepath.EvalSymlinks(cur)
		if err == nil {
			cur = realPath
			if st, statErr := os.Stat(cur); statErr == nil && !sameVisitedFile(st, visited) {
				visited = append(visited, st)
			}
		}
		f, err := os.Open(cur)
		if err != nil {
			return "", err
		}
		buf := make([]byte, maxWrapperBytes)
		n, _ := f.Read(buf)
		_ = f.Close()
		head := buf[:n]
		if !bytes.HasPrefix(head, []byte("#!")) {
			return cur, nil
		}
		next := extractExecTarget(string(head), filepath.Dir(cur))
		if next != "" {
			if st, statErr := os.Stat(next); statErr == nil && sameVisitedFile(st, visited) {
				next = ""
			}
		}
		if next == "" {
			next = findNextExecutableInPATH(origBase, visited)
		}
		if next == "" || next == cur {
			return cur, nil
		}
		cur = next
	}
	return cur, nil
}

func sameVisitedFile(fi os.FileInfo, visited []os.FileInfo) bool {
	if fi == nil {
		return false
	}
	for _, seen := range visited {
		if os.SameFile(fi, seen) {
			return true
		}
	}
	return false
}

func findNextExecutableInPATH(name string, visited []os.FileInfo) string {
	name = strings.TrimSpace(name)
	if name == "" || name == "." || name == string(filepath.Separator) {
		return ""
	}
	dirs := filepath.SplitList(os.Getenv("PATH"))
	if runtime.GOOS != "windows" && (name == "agy" || name == "antigravity") {
		dirs = append(dirs, "/opt/homebrew/bin", "/usr/local/bin", "/home/linuxbrew/.linuxbrew/bin")
	}
	for _, dir := range dirs {
		if strings.TrimSpace(dir) == "" {
			continue
		}
		cand := filepath.Join(dir, name)
		st, err := os.Stat(cand)
		if err != nil || st.IsDir() {
			continue
		}
		if runtime.GOOS != "windows" && st.Mode()&0o111 == 0 {
			continue
		}
		if sameVisitedFile(st, visited) {
			continue
		}
		return cand
	}
	return ""
}

func extractExecTarget(script, baseDir string) string {
	scanner := bufio.NewScanner(strings.NewReader(script))
	for scanner.Scan() {
		line := strings.TrimSpace(scanner.Text())
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		words := splitShellWords(line)
		idx := 0
		// Skip leading shell env assignments such as:
		// AGY_CLI_DISABLE_AUTO_UPDATE="true" exec "/home/linuxbrew/.../antigravity" "$@"
		for idx < len(words) && isShellEnvAssign(words[idx]) {
			idx++
		}
		if idx >= len(words) || words[idx] != "exec" {
			continue
		}
		idx++
		// Skip exec options (-c, -l, --, -a <name>).
		for idx < len(words) {
			w := words[idx]
			if w == "--" {
				idx++
				break
			}
			if w == "-a" {
				idx += 2
				continue
			}
			if strings.HasPrefix(w, "-") && len(w) > 1 {
				idx++
				continue
			}
			break
		}
		if idx >= len(words) {
			continue
		}
		target := words[idx]
		if target == "" || strings.HasPrefix(target, "$") {
			continue
		}
		if !filepath.IsAbs(target) {
			target = filepath.Join(baseDir, target)
		}
		if _, err := os.Stat(target); err == nil {
			return target
		}
	}
	return ""
}

func isShellEnvAssign(tok string) bool {
	eq := strings.IndexByte(tok, '=')
	if eq <= 0 {
		return false
	}
	for i := 0; i < eq; i++ {
		c := tok[i]
		isLetter := (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') || c == '_'
		isDigit := c >= '0' && c <= '9'
		if i == 0 && !isLetter {
			return false
		}
		if i > 0 && !isLetter && !isDigit {
			return false
		}
	}
	return true
}

func splitShellWords(line string) []string {
	var words []string
	var cur strings.Builder
	inToken := false
	var quote byte
	escaped := false

	for i := 0; i < len(line); i++ {
		ch := line[i]
		if escaped {
			cur.WriteByte(ch)
			inToken = true
			escaped = false
			continue
		}
		if quote == '\'' {
			if ch == '\'' {
				quote = 0
			} else {
				cur.WriteByte(ch)
				inToken = true
			}
			continue
		}
		if quote == '"' {
			if ch == '\\' && i+1 < len(line) {
				next := line[i+1]
				if next == '"' || next == '\\' || next == '$' || next == '`' {
					escaped = true
					continue
				}
			}
			if ch == '"' {
				quote = 0
			} else {
				cur.WriteByte(ch)
				inToken = true
			}
			continue
		}
		switch ch {
		case '\\':
			escaped = true
			inToken = true
		case '\'', '"':
			quote = ch
			inToken = true
		case ' ', '\t':
			if inToken {
				words = append(words, cur.String())
				cur.Reset()
				inToken = false
			}
		case '#':
			if !inToken {
				return words
			}
			cur.WriteByte(ch)
		default:
			cur.WriteByte(ch)
			inToken = true
		}
	}
	if inToken {
		words = append(words, cur.String())
	}
	return words
}

func scanBinaryForClient(binPath string, idHashes, secretHashes map[string]bool) (OAuthClient, error) {
	f, err := os.Open(binPath)
	if err != nil {
		return OAuthClient{}, fmt.Errorf("%w: %w", ErrClientDiscovery, err)
	}
	defer func() { _ = f.Close() }()

	const chunkSize = 1 << 20
	const overlap = 256
	buf := make([]byte, chunkSize+overlap)
	var carry []byte
	var foundID, foundSecret string

	for {
		copy(buf, carry)
		n, readErr := f.Read(buf[len(carry) : len(carry)+chunkSize])
		window := buf[:len(carry)+n]
		if foundID == "" && bytes.Contains(window, googleClientIDSuffix) {
			for _, m := range reGoogleClientID.FindAll(window, -1) {
				if matched := matchClientIDHash(m, idHashes); matched != "" {
					foundID = matched
					break
				}
			}
		}
		if foundSecret == "" && bytes.Contains(window, googleClientSecretPrefix) {
			if matched := findSecretInWindow(window, secretHashes); matched != "" {
				foundSecret = matched
			}
		}
		if foundID != "" && foundSecret != "" {
			return OAuthClient{ClientID: foundID, ClientSecret: foundSecret}, nil
		}
		if readErr != nil {
			if errors.Is(readErr, io.EOF) {
				break
			}
			return OAuthClient{}, fmt.Errorf("%w: %w", ErrClientDiscovery, readErr)
		}
		if len(window) > overlap {
			carry = append(carry[:0], window[len(window)-overlap:]...)
		} else {
			carry = append(carry[:0], window...)
		}
	}
	return OAuthClient{}, fmt.Errorf("%w: no matching client fingerprint in %s", ErrClientDiscovery, filepath.Base(binPath))
}

func sha256String(b []byte) string {
	sum := sha256.Sum256(b)
	return hex.EncodeToString(sum[:])
}

// matchClientIDHash checks m and digit-trimmed suffixes against idHashes so
// non-NUL-terminated .rodata strings immediately preceding the client ID do not
// alter the SHA-256 fingerprint.
func matchClientIDHash(m []byte, idHashes map[string]bool) string {
	if idHashes[sha256String(m)] {
		return string(m)
	}
	dash := bytes.IndexByte(m, '-')
	if dash <= 1 {
		return ""
	}
	for i := 1; i < dash; i++ {
		if idHashes[sha256String(m[i:])] {
			return string(m[i:])
		}
	}
	return ""
}

// findSecretInWindow scans every GOCSPX- occurrence in window (advancing by the
// prefix length so back-to-back .rodata secrets without NUL separators are never
// swallowed inside an earlier greedy match) and checks each candidate against secretHashes.
func findSecretInWindow(window []byte, secretHashes map[string]bool) string {
	const (
		minSecretLen = len("GOCSPX-") + 16
		maxSecretLen = len("GOCSPX-") + 64
	)
	pos := 0
	for pos < len(window) {
		idx := bytes.Index(window[pos:], googleClientSecretPrefix)
		if idx < 0 {
			return ""
		}
		start := pos + idx
		end := start + len(googleClientSecretPrefix)
		limit := start + maxSecretLen
		if limit > len(window) {
			limit = len(window)
		}
		for end < limit && isGoogleSecretChar(window[end]) {
			end++
		}
		if end-start >= minSecretLen {
			if matched := matchClientSecretHash(window[start:end], secretHashes); matched != "" {
				return matched
			}
		}
		pos = start + len(googleClientSecretPrefix)
	}
	return ""
}

func isGoogleSecretChar(c byte) bool {
	return (c >= 'A' && c <= 'Z') ||
		(c >= 'a' && c <= 'z') ||
		(c >= '0' && c <= '9') ||
		c == '_' || c == '-'
}

// matchClientSecretHash checks GOCSPX- prefixes of m against secretHashes so
// non-NUL-terminated .rodata strings concatenated after the secret do not alter
// the SHA-256 fingerprint.
func matchClientSecretHash(m []byte, secretHashes map[string]bool) string {
	const (
		minSecretLen     = len("GOCSPX-") + 16
		typicalSecretLen = len("GOCSPX-") + 28
	)
	if len(m) >= typicalSecretLen && secretHashes[sha256String(m[:typicalSecretLen])] {
		return string(m[:typicalSecretLen])
	}
	if secretHashes[sha256String(m)] {
		return string(m)
	}
	for l := minSecretLen; l < len(m); l++ {
		if l == typicalSecretLen {
			continue
		}
		if secretHashes[sha256String(m[:l])] {
			return string(m[:l])
		}
	}
	return ""
}

// RefreshAccessToken exchanges a refresh token for a fresh access token,
// preserving the existing refresh token when Google omits a replacement.
func RefreshAccessToken(ctx context.Context, client *http.Client, tokenURL string, tf TokenFile, oc OAuthClient) (TokenFile, error) {
	if strings.TrimSpace(tf.Token.RefreshToken) == "" {
		return TokenFile{}, errors.New("missing refresh_token")
	}
	if tokenURL == "" {
		tokenURL = defaultTokenEndpoint
	}
	form := url.Values{}
	form.Set("client_id", oc.ClientID)
	form.Set("client_secret", oc.ClientSecret)
	form.Set("refresh_token", tf.Token.RefreshToken)
	form.Set("grant_type", "refresh_token")

	req, err := http.NewRequestWithContext(ctx, http.MethodPost, tokenURL, strings.NewReader(form.Encode()))
	if err != nil {
		return TokenFile{}, provider.RedactError(err, tf.Secrets()...)
	}
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")

	resp, err := client.Do(req)
	if err != nil {
		return TokenFile{}, provider.RedactError(fmt.Errorf("oauth refresh request failed: %w", err), append(tf.Secrets(), oc.ClientSecret)...)
	}
	defer func() { _ = resp.Body.Close() }()

	body, err := io.ReadAll(io.LimitReader(resp.Body, 256*1024))
	if err != nil {
		return TokenFile{}, fmt.Errorf("read oauth refresh response: %w", err)
	}
	var tr struct {
		AccessToken  string `json:"access_token"`
		ExpiresIn    int64  `json:"expires_in"`
		RefreshToken string `json:"refresh_token"`
		TokenType    string `json:"token_type"`
		IDToken      string `json:"id_token"`
		Error        string `json:"error"`
	}
	_ = json.Unmarshal(body, &tr)
	if resp.StatusCode < 200 || resp.StatusCode >= 300 || tr.AccessToken == "" {
		if tr.Error != "" {
			return TokenFile{}, fmt.Errorf("oauth refresh rejected: %s (HTTP %d)", tr.Error, resp.StatusCode)
		}
		return TokenFile{}, fmt.Errorf("oauth refresh failed (HTTP %d)", resp.StatusCode)
	}

	updated := tf
	updated.Token.AccessToken = tr.AccessToken
	if tr.TokenType != "" {
		updated.Token.TokenType = tr.TokenType
	}
	if tr.RefreshToken != "" {
		updated.Token.RefreshToken = tr.RefreshToken
	}
	if tr.IDToken != "" {
		updated.IDToken = tr.IDToken
	}
	if tr.ExpiresIn > 0 {
		updated.Token.ExpiresIn = tr.ExpiresIn
		updated.Token.Expiry = time.Now().UTC().Add(time.Duration(tr.ExpiresIn) * time.Second).Format(time.RFC3339Nano)
	}
	if updated.IDTokenEmail == "" {
		updated.IDTokenEmail = updated.Email()
	}
	return updated, nil
}

// IsolatedNativeLogin runs `agy` inside a temporary HOME with D-Bus variables
// cleared and keyring bypass markers pre-seeded so the live OS keyring and real
// credentials remain untouched.
func IsolatedNativeLogin(ctx context.Context, agyBin string, stdin io.Reader, stdout, stderr io.Writer) (TokenFile, error) {
	return isolatedNativeLoginWithSeed(ctx, agyBin, nil, stdin, stdout, stderr)
}

func isolatedNativeLoginWithSeed(ctx context.Context, agyBin string, seedPaths *AgyPaths, stdin io.Reader, stdout, stderr io.Writer) (TokenFile, error) {
	if agyBin == "" {
		return TokenFile{}, errors.New("agy binary not found on PATH")
	}
	if runtime.GOOS == "windows" {
		return TokenFile{}, errors.New("isolated native agy login is not safe with Windows Credential Manager; login via agy then run `subhop add --provider agy`")
	}

	tmpHome, err := os.MkdirTemp("", "subhop-agy-login-*")
	if err != nil {
		return TokenFile{}, fmt.Errorf("create temp login home: %w", err)
	}
	defer func() { _ = os.RemoveAll(tmpHome) }()

	// Pre-seed keyring bypass markers inside the isolated HOME so agy writes to
	// its temp file instead of touching the host OS keyring.
	tmpPaths := ResolveAgyPaths(tmpHome, tmpHome)
	future := time.Now().Add(365 * 24 * time.Hour)
	for _, marker := range tmpPaths.BypassMarkers {
		if mkErr := os.MkdirAll(filepath.Dir(marker), 0o700); mkErr == nil {
			_ = os.WriteFile(marker, []byte("isolated-login\n"), 0o600)
			_ = os.Chtimes(marker, future, future)
		}
	}
	// Seed existing non-GCP settings and already-accepted onboarding tracks from
	// live paths when available so isolated login does not force duplicate onboarding
	// for tracks the user has already accepted on this host.
	if seedPaths != nil {
		seedJSONMapWithoutKeys(seedPaths.SettingsFile, tmpPaths.SettingsFile, "gcp")
		seedJSONMapWithoutKeys(seedPaths.OnboardingFile, tmpPaths.OnboardingFile)
	}

	cmd := exec.CommandContext(ctx, agyBin)
	cmd.Stdin = stdin
	cmd.Stdout = stdout
	cmd.Stderr = stderr
	cmd.Env = filteredIsolatedEnv(os.Environ(), tmpHome)
	if err := cmd.Run(); err != nil {
		// Check whether agy wrote a token before exiting non-zero (e.g., user quit after login).
		if tf, rerr := readIsolatedCapturedToken(tmpPaths); rerr == nil {
			return tf, nil
		}
		return TokenFile{}, fmt.Errorf("isolated agy login failed: %w", err)
	}

	tf, err := readIsolatedCapturedToken(tmpPaths)
	if err != nil {
		return TokenFile{}, err
	}
	return tf, nil
}

func readIsolatedCapturedToken(paths AgyPaths) (TokenFile, error) {
	var (
		raw       []byte
		isUnified bool
		err       error
	)
	unifiedMarked, merr := paths.UnifiedSessionActive()
	if merr != nil {
		return TokenFile{}, merr
	}
	if unifiedMarked && paths.UnifiedCLITokenFile != "" {
		uRaw, uErr := store.ReadFileNoFollow(paths.UnifiedCLITokenFile, 1<<20)
		if uErr == nil && len(bytes.TrimSpace(uRaw)) > 0 {
			raw = uRaw
			isUnified = true
		} else if uErr != nil && !errors.Is(uErr, os.ErrNotExist) {
			return TokenFile{}, uErr
		}
	}
	if len(raw) == 0 {
		raw, err = store.ReadFileNoFollow(paths.CLITokenFile, 1<<20)
		if err != nil {
			if errors.Is(err, os.ErrNotExist) && !unifiedMarked && paths.UnifiedCLITokenFile != "" {
				uRaw, uErr := store.ReadFileNoFollow(paths.UnifiedCLITokenFile, 1<<20)
				if uErr == nil && len(bytes.TrimSpace(uRaw)) > 0 {
					raw = uRaw
					isUnified = true
					err = nil
				} else if uErr != nil && !errors.Is(uErr, os.ErrNotExist) {
					return TokenFile{}, uErr
				}
			}
			if err != nil {
				return TokenFile{}, fmt.Errorf("no agy credential captured during login: %w", err)
			}
		}
	}
	tf, err := ParseTokenFile(raw)
	if err != nil {
		return TokenFile{}, err
	}
	if isUnified {
		tf.Unified = true
	}
	if tf.IsWiped() {
		return TokenFile{}, errors.New("captured agy credential has empty tokens")
	}
	populateGCPFromSettings(paths.SettingsFile, &tf)
	return tf, nil
}

// populateGCPFromSettings fills missing ProjectID/Region from settings.json's gcp block
// when a GCP token file omits them.
func populateGCPFromSettings(settingsPath string, tf *TokenFile) {
	if tf == nil || tf.CanonicalAuthMethod() != AuthMethodGCP {
		return
	}
	if strings.TrimSpace(tf.ProjectID) != "" && strings.TrimSpace(tf.Region) != "" {
		return
	}
	if strings.TrimSpace(settingsPath) == "" {
		return
	}
	raw, err := store.ReadFileNoFollow(settingsPath, 1<<20)
	if err != nil || len(bytes.TrimSpace(raw)) == 0 {
		return
	}
	var doc struct {
		GCP struct {
			Project  string `json:"project"`
			Location string `json:"location"`
		} `json:"gcp"`
	}
	if json.Unmarshal(raw, &doc) != nil {
		return
	}
	if strings.TrimSpace(tf.ProjectID) == "" && strings.TrimSpace(doc.GCP.Project) != "" {
		tf.ProjectID = strings.TrimSpace(doc.GCP.Project)
	}
	if strings.TrimSpace(tf.Region) == "" && strings.TrimSpace(doc.GCP.Location) != "" {
		tf.Region = strings.TrimSpace(doc.GCP.Location)
	}
}

func seedJSONMapWithoutKeys(srcPath, dstPath string, dropKeys ...string) {
	if strings.TrimSpace(srcPath) == "" || strings.TrimSpace(dstPath) == "" {
		return
	}
	if _, err := os.Lstat(dstPath); !errors.Is(err, os.ErrNotExist) {
		return
	}
	raw, err := store.ReadFileNoFollow(srcPath, 1<<20)
	if err != nil || len(bytes.TrimSpace(raw)) == 0 {
		return
	}
	var doc map[string]any
	if json.Unmarshal(raw, &doc) != nil || doc == nil {
		return
	}
	for _, k := range dropKeys {
		delete(doc, k)
	}
	if encoded, merr := json.MarshalIndent(doc, "", "  "); merr == nil {
		_ = store.WriteFileAtomic(dstPath, append(encoded, '\n'), 0o600)
	}
}

func filteredIsolatedEnv(base []string, tmpHome string) []string {
	drop := map[string]bool{
		"HOME":                             true,
		"GEMINI_HOME":                      true,
		"XDG_CONFIG_HOME":                  true,
		"XDG_DATA_HOME":                    true,
		"XDG_CACHE_HOME":                   true,
		"XDG_RUNTIME_DIR":                  true,
		"DBUS_SESSION_BUS_ADDRESS":         true,
		"ANTIGRAVITY_APP_DATA_DIR":         true,
		"JETSKI_APP_DATA_DIR":              true,
		"JETSKI_OAUTH_TOKEN":               true,
		"SUBHOP_AGY_TOKEN_FILE":            true,
		"AGY_CLI_FORCE_FILE_TOKEN_STORAGE": true,
	}
	out := make([]string, 0, len(base)+6)
	for _, kv := range base {
		k, _, _ := strings.Cut(kv, "=")
		if drop[k] {
			continue
		}
		out = append(out, kv)
	}
	out = append(out,
		"HOME="+tmpHome,
		"GEMINI_HOME="+filepath.Join(tmpHome, ".gemini"),
		"XDG_CONFIG_HOME="+filepath.Join(tmpHome, ".config"),
		"XDG_DATA_HOME="+filepath.Join(tmpHome, ".local", "share"),
		"XDG_CACHE_HOME="+filepath.Join(tmpHome, ".cache"),
		"AGY_CLI_FORCE_FILE_TOKEN_STORAGE=1",
	)
	return out
}
