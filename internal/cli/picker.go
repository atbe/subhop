package cli

import (
	"bufio"
	"errors"
	"fmt"
	"io"
	"os"
	"strconv"
	"strings"
	"time"

	"github.com/atbe/cliswap/internal/provider"
	"github.com/atbe/cliswap/internal/store"
)

// PickAccount renders an interactive numbered selector on out and reads the user's choice from in.
func PickAccount(in io.Reader, out io.Writer, title string, slots []provider.Slot, useColor bool, now time.Time) (provider.Slot, error) {
	if len(slots) == 0 {
		return provider.Slot{}, errors.New("no accounts available to select")
	}
	p := makePalette(useColor)
	if title != "" {
		_, _ = fmt.Fprintf(out, "%s%s%s\n", p.bold, title, p.reset)
	}
	for i, s := range slots {
		marker := " "
		if s.Active {
			marker = p.green + "*" + p.reset
		}
		name := accountDisplayName(s.Record.Alias, s.Record.Email, s.Record.ID)
		quotaStr := ""
		if s.Quota != nil && s.Quota.BindingRemPct != nil {
			quotaStr = "  " + RenderQuotaBar(*s.Quota.BindingRemPct, p)
			if s.Quota.Stale {
				quotaStr += " " + p.amber + "(stale)" + p.reset
			}
		} else {
			quotaStr = "  " + p.dim + "[quota unavailable]" + p.reset
		}
		flags := ""
		if s.Record.Quarantined {
			flags += " " + p.red + "[quarantined]" + p.reset
		}
		if s.Record.Disabled {
			flags += " " + p.dim + "[disabled]" + p.reset
		}
		_, _ = fmt.Fprintf(out, "  %s %2d) [%s] %-32s%s%s\n", marker, i+1, s.Record.Provider, name, quotaStr, flags)
		if s.Quota != nil && len(s.Quota.Buckets) > 0 {
			fiveH := formatBucketSummary(s.Quota, "5h", now)
			wk := formatBucketSummary(s.Quota, "weekly", now)
			if fiveH != "-" || wk != "-" {
				_, _ = fmt.Fprintf(out, "        %s5h: %s | weekly: %s%s\n", p.dim, fiveH, wk, p.reset)
			}
		}
	}
	_, _ = fmt.Fprintf(out, "Select account [1-%d] (or q to cancel): ", len(slots))

	reader := bufio.NewReader(in)
	line, err := reader.ReadString('\n')
	if err != nil && !errors.Is(err, io.EOF) {
		return provider.Slot{}, fmt.Errorf("read selection: %w", err)
	}
	choice := strings.TrimSpace(line)
	if choice == "" || strings.EqualFold(choice, "q") || strings.EqualFold(choice, "quit") {
		return provider.Slot{}, errors.New("selection cancelled")
	}
	idx, err := strconv.Atoi(choice)
	if err != nil || idx < 1 || idx > len(slots) {
		return provider.Slot{}, fmt.Errorf("invalid selection %q (expected 1-%d)", choice, len(slots))
	}
	return slots[idx-1], nil
}

// Confirm prompts the user on interactive terminals, or requires yes=true in non-TTY mode.
func Confirm(in io.Reader, out io.Writer, prompt string, yes, isTTY bool) (bool, error) {
	if yes {
		return true, nil
	}
	if !isTTY {
		return false, errors.New("confirmation required in non-interactive mode (pass --yes)")
	}
	_, _ = fmt.Fprintf(out, "%s [y/N]: ", prompt)
	reader := bufio.NewReader(in)
	line, err := reader.ReadString('\n')
	if err != nil && !errors.Is(err, io.EOF) {
		return false, fmt.Errorf("read confirmation: %w", err)
	}
	ans := strings.ToLower(strings.TrimSpace(line))
	return ans == "y" || ans == "yes", nil
}

// ErrEchoDisableUnsupported is returned when interactive terminal echo cannot be safely disabled.
var ErrEchoDisableUnsupported = errors.New("cannot disable terminal echo for interactive passphrase prompt; use --passphrase-file, --passphrase-stdin, or CLISWAP_EXPORT_PASSPHRASE")

var disableTTYEcho = platformDisableTTYEcho

func platformDisableTTYEcho(in io.Reader) (func(), error) {
	f, ok := in.(*os.File)
	if !ok {
		return nil, ErrEchoDisableUnsupported
	}
	return disableFileEcho(f.Fd())
}

// ReadPassphrase retrieves an export/import passphrase securely without accepting argv flags.
// Precedence: --passphrase-file > --passphrase-stdin > CLISWAP_EXPORT_PASSPHRASE > no-echo TTY prompt.
func ReadPassphrase(
	in io.Reader,
	errOut io.Writer,
	passphraseFile string,
	fromStdin bool,
	getenv func(string) string,
	isTTY bool,
	confirmPrompt bool,
) ([]byte, error) {
	if strings.TrimSpace(passphraseFile) != "" {
		raw, err := store.ReadFileNoFollow(strings.TrimSpace(passphraseFile), 4096)
		if err != nil {
			return nil, fmt.Errorf("read passphrase file: %w", err)
		}
		pass := strings.TrimRight(string(raw), "\r\n")
		if pass == "" {
			return nil, errors.New("passphrase file is empty")
		}
		return []byte(pass), nil
	}
	if fromStdin {
		reader := bufio.NewReader(in)
		line, err := reader.ReadString('\n')
		if err != nil && !errors.Is(err, io.EOF) {
			return nil, fmt.Errorf("read passphrase from stdin: %w", err)
		}
		pass := strings.TrimRight(line, "\r\n")
		if pass == "" {
			return nil, errors.New("passphrase from stdin is empty")
		}
		return []byte(pass), nil
	}
	if getenv != nil {
		if envPass := strings.TrimRight(getenv("CLISWAP_EXPORT_PASSPHRASE"), "\r\n"); envPass != "" {
			return []byte(envPass), nil
		}
	}
	if !isTTY {
		return nil, errors.New("passphrase required in non-interactive mode (use --passphrase-file, --passphrase-stdin, or CLISWAP_EXPORT_PASSPHRASE)")
	}
	restore, err := disableTTYEcho(in)
	if err != nil {
		return nil, err
	}
	defer restore()

	reader := bufio.NewReader(in)
	_, _ = fmt.Fprint(errOut, "Enter passphrase: ")
	line, err := reader.ReadString('\n')
	_, _ = fmt.Fprintln(errOut)
	if err != nil && !errors.Is(err, io.EOF) {
		return nil, fmt.Errorf("read passphrase: %w", err)
	}
	pass := strings.TrimRight(line, "\r\n")
	if pass == "" {
		return nil, errors.New("passphrase must not be empty")
	}
	if confirmPrompt {
		_, _ = fmt.Fprint(errOut, "Confirm passphrase: ")
		line2, err := reader.ReadString('\n')
		_, _ = fmt.Fprintln(errOut)
		if err != nil && !errors.Is(err, io.EOF) {
			return nil, fmt.Errorf("read passphrase confirmation: %w", err)
		}
		if strings.TrimRight(line2, "\r\n") != pass {
			return nil, errors.New("passphrases do not match")
		}
	}
	return []byte(pass), nil
}
