package store

import (
	"crypto/aes"
	"crypto/cipher"
	"crypto/pbkdf2"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"time"
)

const (
	exportFormatVersion = "cliswap-export:v1"
	exportKDF           = "pbkdf2-sha256"
	exportIterations    = 600000
	exportMinIterations = 100000
	exportMaxIterations = 2000000
	exportSaltBytes     = 16
	maxImportBytes      = 16 << 20
)

type exportEnvelope struct {
	Format     string `json:"format"`
	KDF        string `json:"kdf"`
	Iterations int    `json:"iterations"`
	Salt       string `json:"salt"`
	Nonce      string `json:"nonce"`
	Ciphertext string `json:"ciphertext"`
	ExportedAt string `json:"exported_at"`
}

type exportPayload struct {
	SchemaVersion int             `json:"schema_version"`
	Accounts      []exportAccount `json:"accounts"`
}

type exportAccount struct {
	Record   AccountRecord     `json:"record"`
	Snapshot string            `json:"snapshot"` // base64 plaintext snapshot
	Sidecars map[string]string `json:"sidecars,omitempty"`
}

func exportAAD(env exportEnvelope) []byte {
	return []byte(fmt.Sprintf("%s|%s|%d|%s", env.Format, env.KDF, env.Iterations, env.Salt))
}

// ExportBundle writes a versioned, PBKDF2-HMAC-SHA256 + AES-256-GCM authenticated
// archive of all vault accounts to outPath (0600).
func ExportBundle(v *Vault, passphrase []byte, outPath string) error {
	if len(passphrase) == 0 {
		return errors.New("passphrase must not be empty")
	}
	reg, err := v.LoadRegistry()
	if err != nil {
		return fmt.Errorf("load registry for export: %w", err)
	}
	payload := exportPayload{
		SchemaVersion: 1,
		Accounts:      make([]exportAccount, 0, len(reg.Accounts)),
	}
	for _, acct := range reg.Accounts {
		snap, err := v.ReadSnapshot(acct.Provider, acct.ID)
		if err != nil {
			return fmt.Errorf("read snapshot %s/%s: %w", acct.Provider, acct.ID, err)
		}
		ea := exportAccount{
			Record:   acct,
			Snapshot: base64.StdEncoding.EncodeToString(snap),
		}
		if acct.Provider == "agy" {
			if iid, err := v.ReadSidecar("agy", acct.ID, "installation_id"); err == nil && len(iid) > 0 {
				ea.Sidecars = map[string]string{
					"installation_id": base64.StdEncoding.EncodeToString(iid),
				}
			}
		}
		payload.Accounts = append(payload.Accounts, ea)
	}

	plainJSON, err := json.Marshal(payload)
	if err != nil {
		return fmt.Errorf("encode export payload: %w", err)
	}

	salt := make([]byte, exportSaltBytes)
	if _, err := io.ReadFull(rand.Reader, salt); err != nil {
		return fmt.Errorf("generate salt: %w", err)
	}
	derivedKey, err := pbkdf2.Key(sha256.New, string(passphrase), salt, exportIterations, aesKeySize)
	if err != nil {
		return fmt.Errorf("derive export key: %w", err)
	}
	block, err := aes.NewCipher(derivedKey)
	if err != nil {
		return fmt.Errorf("new aes cipher: %w", err)
	}
	gcm, err := cipher.NewGCM(block)
	if err != nil {
		return fmt.Errorf("new gcm: %w", err)
	}
	nonce := make([]byte, gcm.NonceSize())
	if _, err := io.ReadFull(rand.Reader, nonce); err != nil {
		return fmt.Errorf("generate nonce: %w", err)
	}

	env := exportEnvelope{
		Format:     exportFormatVersion,
		KDF:        exportKDF,
		Iterations: exportIterations,
		Salt:       base64.StdEncoding.EncodeToString(salt),
		Nonce:      base64.StdEncoding.EncodeToString(nonce),
		ExportedAt: time.Now().UTC().Format(time.RFC3339),
	}
	sealed := gcm.Seal(nil, nonce, plainJSON, exportAAD(env))
	env.Ciphertext = base64.StdEncoding.EncodeToString(sealed)

	encoded, err := json.MarshalIndent(env, "", "  ")
	if err != nil {
		return fmt.Errorf("encode export envelope: %w", err)
	}
	encoded = append(encoded, '\n')
	return WriteFileAtomic(outPath, encoded, 0o600)
}

// ImportBundle authenticates, decrypts, and validates the entire bundle in memory
// before writing any snapshots or mutating the registry.
func ImportBundle(v *Vault, passphrase []byte, inPath string, purge bool) (int, error) {
	if len(passphrase) == 0 {
		return 0, errors.New("passphrase must not be empty")
	}
	raw, err := ReadFileNoFollow(inPath, maxImportBytes)
	if err != nil {
		return 0, fmt.Errorf("read import bundle: %w", err)
	}
	var env exportEnvelope
	if err := json.Unmarshal(raw, &env); err != nil {
		return 0, fmt.Errorf("parse export envelope: %w", err)
	}
	if env.Format != exportFormatVersion {
		return 0, fmt.Errorf("unsupported export format %q", env.Format)
	}
	if env.KDF != exportKDF {
		return 0, fmt.Errorf("unsupported export KDF %q", env.KDF)
	}
	if env.Iterations < exportMinIterations || env.Iterations > exportMaxIterations {
		return 0, fmt.Errorf("invalid PBKDF2 iteration count %d", env.Iterations)
	}
	salt, err := base64.StdEncoding.DecodeString(env.Salt)
	if err != nil || len(salt) < 8 {
		return 0, errors.New("invalid export salt")
	}
	nonce, err := base64.StdEncoding.DecodeString(env.Nonce)
	if err != nil {
		return 0, errors.New("invalid export nonce")
	}
	ciphertext, err := base64.StdEncoding.DecodeString(env.Ciphertext)
	if err != nil {
		return 0, errors.New("invalid export ciphertext")
	}

	derivedKey, err := pbkdf2.Key(sha256.New, string(passphrase), salt, env.Iterations, aesKeySize)
	if err != nil {
		return 0, fmt.Errorf("derive import key: %w", err)
	}
	block, err := aes.NewCipher(derivedKey)
	if err != nil {
		return 0, fmt.Errorf("new aes cipher: %w", err)
	}
	gcm, err := cipher.NewGCM(block)
	if err != nil {
		return 0, fmt.Errorf("new gcm: %w", err)
	}
	if len(nonce) != gcm.NonceSize() {
		return 0, errors.New("invalid export nonce size")
	}
	plainJSON, err := gcm.Open(nil, nonce, ciphertext, exportAAD(env))
	if err != nil {
		return 0, errors.New("failed to authenticate/decrypt export bundle (wrong passphrase or tampered file)")
	}

	var payload exportPayload
	if err := json.Unmarshal(plainJSON, &payload); err != nil {
		return 0, fmt.Errorf("parse decrypted payload: %w", err)
	}

	// Validate ALL accounts, IDs, providers, snapshots, and sidecars before any mutation.
	type decodedAccount struct {
		record   AccountRecord
		snapshot []byte
		sidecars map[string][]byte
	}
	decoded := make([]decodedAccount, 0, len(payload.Accounts))
	for i, ea := range payload.Accounts {
		if err := v.ValidateProvider(ea.Record.Provider); err != nil {
			return 0, fmt.Errorf("account[%d]: %w", i, err)
		}
		if err := v.ValidateID(ea.Record.ID); err != nil {
			return 0, fmt.Errorf("account[%d]: %w", i, err)
		}
		snap, err := base64.StdEncoding.DecodeString(ea.Snapshot)
		if err != nil || len(snap) == 0 {
			return 0, fmt.Errorf("account[%d]: invalid snapshot data", i)
		}
		sidecars := make(map[string][]byte, len(ea.Sidecars))
		for suffix, b64 := range ea.Sidecars {
			if _, err := v.sidecarRelPath(ea.Record.Provider, ea.Record.ID, suffix); err != nil {
				return 0, fmt.Errorf("account[%d] sidecar %q: %w", i, suffix, err)
			}
			val, err := base64.StdEncoding.DecodeString(b64)
			if err != nil {
				return 0, fmt.Errorf("account[%d] sidecar %q: invalid base64", i, suffix)
			}
			sidecars[suffix] = val
		}
		decoded = append(decoded, decodedAccount{
			record:   ea.Record,
			snapshot: snap,
			sidecars: sidecars,
		})
	}

	prev, err := v.LoadRegistry()
	if err != nil && !purge {
		return 0, err
	}

	var reg *Registry
	if purge {
		reg = NewRegistry()
	} else {
		reg = prev
	}

	// Stage-first safety: record any overwritten snapshots/sidecars in memory so
	// a mid-import write failure rolls back cleanly without losing existing accounts.
	type writtenItem struct {
		provider    string
		id          string
		hadPrevSnap bool
		prevSnap    []byte
		prevSides   map[string][]byte
		hadSides    map[string]bool
	}
	var written []writtenItem
	rollbackWritten := func() {
		for i := len(written) - 1; i >= 0; i-- {
			w := written[i]
			if w.hadPrevSnap {
				_ = v.WriteSnapshot(w.provider, w.id, w.prevSnap)
			} else {
				_ = v.DeleteSnapshot(w.provider, w.id)
			}
			for suffix, existed := range w.hadSides {
				if existed {
					_ = v.WriteSidecar(w.provider, w.id, suffix, w.prevSides[suffix])
				} else {
					_ = v.DeleteSidecar(w.provider, w.id, suffix)
				}
			}
		}
	}

	importedSet := make(map[string]bool, len(decoded))
	for _, d := range decoded {
		w := writtenItem{
			provider:  d.record.Provider,
			id:        d.record.ID,
			prevSides: make(map[string][]byte, len(d.sidecars)),
			hadSides:  make(map[string]bool, len(d.sidecars)),
		}
		if oldSnap, rerr := v.ReadSnapshot(d.record.Provider, d.record.ID); rerr == nil {
			w.hadPrevSnap = true
			w.prevSnap = oldSnap
		}
		for suffix := range d.sidecars {
			if oldSide, rerr := v.ReadSidecar(d.record.Provider, d.record.ID, suffix); rerr == nil {
				w.hadSides[suffix] = true
				w.prevSides[suffix] = oldSide
			} else {
				w.hadSides[suffix] = false
			}
		}
		if err := v.WriteSnapshot(d.record.Provider, d.record.ID, d.snapshot); err != nil {
			rollbackWritten()
			return 0, err
		}
		written = append(written, w)
		for suffix, val := range d.sidecars {
			if err := v.WriteSidecar(d.record.Provider, d.record.ID, suffix, val); err != nil {
				rollbackWritten()
				return 0, err
			}
		}
		reg.UpsertAccount(d.record)
		importedSet[d.record.Provider+":"+d.record.ID] = true
	}

	// Commit new registry BEFORE pruning retired accounts under --purge.
	if err := v.SaveRegistry(reg); err != nil {
		rollbackWritten()
		return 0, err
	}
	if purge && prev != nil {
		for _, old := range prev.Accounts {
			if importedSet[old.Provider+":"+old.ID] {
				continue
			}
			_ = v.DeleteSnapshot(old.Provider, old.ID)
			_ = v.DeleteSidecar(old.Provider, old.ID, "installation_id")
		}
	}
	return len(decoded), nil
}
