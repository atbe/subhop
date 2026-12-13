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

	"github.com/atbe/subhop/internal/provider"
	"github.com/atbe/subhop/internal/store"
)

// readSingleLine reads one line from in without buffering ahead past '\n',
// so consecutive interactive prompts sharing the same stdin reader do not
// steal each other's input bytes.
func readSingleLine(in io.Reader) (string, bool, error) {
	var buf []byte
	var b [1]byte
	for len(buf) < 4096 {
		n, err := in.Read(b[:])
		if n > 0 {
			buf = append(buf, b[0])
			if b[0] == '\n' {
				return string(buf), false, nil
			}
		}
		if err != nil {
			if errors.Is(err, io.EOF) {
				return string(buf), len(buf) == 0, nil
			}
			return string(buf), false, err
		}
	}
	return string(buf), false, nil
}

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
			marker = p.green + "●" + p.reset
		}
		name := accountDisplayName(s.Record.Alias, s.Record.Email, s.Record.ID)
		planBadge := RenderPlanBadge(s.Record.Plan, s.Record.AuthMethod, p)
		var badges []string
		if planBadge != "" {
			badges = append(badges, planBadge)
		}
		if s.Active {
			badges = append(badges, p.green+"active"+p.reset)
		}
		if s.Record.Quarantined {
			badges = append(badges, p.red+"[quarantined]"+p.reset)
		}
		if s.Record.Disabled {
			badges = append(badges, p.dim+"[disabled]"+p.reset)
		}
		row := fmt.Sprintf("  %s %2d) %s  %s%s%s", marker, i+1, RenderProviderTag(s.Record.Provider, p), p.bold, name, p.reset)
		if len(badges) > 0 {
			row += " " + strings.Join(badges, " ")
		}
		_, _ = fmt.Fprintln(out, row)
		for _, ql := range RenderQuotaLines(s.Record.Provider, s.Quota, p, now, "        ") {
			_, _ = fmt.Fprintln(out, ql)
		}
	}
	_, _ = fmt.Fprintf(out, "Select account [1-%d] (or q to cancel): ", len(slots))

	line, _, err := readSingleLine(in)
	if err != nil {
		return provider.Slot{}, fmt.Errorf("read selection: %w", err)
	}
	choice := strings.TrimSpace(line)
	if choice == "" || strings.EqualFold(choice, "q") || strings.EqualFold(choice, "quit") {
		return provider.Slot{}, ErrSelectionCancelled
	}
	idx, err := strconv.Atoi(choice)
	if err != nil || idx < 1 || idx > len(slots) {
		return provider.Slot{}, fmt.Errorf("invalid selection %q (expected 1-%d)", choice, len(slots))
	}
	return slots[idx-1], nil
}

// ConfirmDefaultYes prompts the user on interactive terminals with [Y/n] (Enter defaults to yes).
func ConfirmDefaultYes(in io.Reader, out io.Writer, prompt string, isTTY bool) (bool, error) {
	if !isTTY {
		return false, nil
	}
	_, _ = fmt.Fprintf(out, "%s [Y/n]: ", prompt)
	line, emptyEOF, err := readSingleLine(in)
	if err != nil {
		return false, fmt.Errorf("read confirmation: %w", err)
	}
	if emptyEOF {
		return false, nil
	}
	ans := strings.ToLower(strings.TrimSpace(line))
	if ans == "" || ans == "y" || ans == "yes" {
		return true, nil
	}
	return false, nil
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
	line, _, err := readSingleLine(in)
	if err != nil {
		return false, fmt.Errorf("read confirmation: %w", err)
	}
	ans := strings.ToLower(strings.TrimSpace(line))
	return ans == "y" || ans == "yes", nil
}

// ErrEchoDisableUnsupported is returned when interactive terminal echo cannot be safely disabled.
var ErrEchoDisableUnsupported = errors.New("cannot disable terminal echo for interactive passphrase prompt; use --passphrase-file, --passphrase-stdin, or SUBHOP_EXPORT_PASSPHRASE")

var disableTTYEcho = platformDisableTTYEcho

func platformDisableTTYEcho(in io.Reader) (func(), error) {
	f, ok := in.(*os.File)
	if !ok {
		return nil, ErrEchoDisableUnsupported
	}
	return disableFileEcho(f.Fd())
}

// ReadPassphrase retrieves an export/import passphrase securely without accepting argv flags.
// Precedence: --passphrase-file > --passphrase-stdin > SUBHOP_EXPORT_PASSPHRASE > no-echo TTY prompt.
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
		if envPass := strings.TrimRight(getenv("SUBHOP_EXPORT_PASSPHRASE"), "\r\n"); envPass != "" {
			return []byte(envPass), nil
		}
	}
	if !isTTY {
		return nil, errors.New("passphrase required in non-interactive mode (use --passphrase-file, --passphrase-stdin, or SUBHOP_EXPORT_PASSPHRASE)")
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

// ReadAPIKey retrieves an API key safely without accepting secrets on argv.
// Precedence: --api-key-env <VAR> > --api-key-stdin (or non-TTY stdin) > no-echo TTY prompt.
func ReadAPIKey(
	in io.Reader,
	errOut io.Writer,
	envVar string,
	fromStdin bool,
	getenv func(string) string,
	isTTY bool,
) (string, error) {
	envName := strings.TrimSpace(envVar)
	if envName != "" {
		if getenv == nil {
			return "", fmt.Errorf("environment variable %s is unavailable", envName)
		}
		val := strings.TrimSpace(getenv(envName))
		if val == "" {
			return "", fmt.Errorf("environment variable %s is empty or unset", envName)
		}
		return val, nil
	}
	if fromStdin || !isTTY {
		reader := bufio.NewReader(in)
		line, err := reader.ReadString('\n')
		if err != nil && !errors.Is(err, io.EOF) {
			return "", fmt.Errorf("read API key from stdin: %w", err)
		}
		key := strings.TrimSpace(line)
		if key == "" {
			return "", errors.New("API key from stdin is empty (pipe the key to stdin, pass --api-key-env <VAR>, or run interactively)")
		}
		return key, nil
	}
	restore, err := disableTTYEcho(in)
	if err != nil {
		return "", errors.New("cannot disable terminal echo for API key prompt; use --api-key-env <VAR> or pipe via --api-key-stdin")
	}
	defer restore()

	reader := bufio.NewReader(in)
	_, _ = fmt.Fprint(errOut, "Enter Anthropic API key: ")
	line, err := reader.ReadString('\n')
	_, _ = fmt.Fprintln(errOut)
	if err != nil && !errors.Is(err, io.EOF) {
		return "", fmt.Errorf("read API key: %w", err)
	}
	key := strings.TrimSpace(line)
	if key == "" {
		return "", errors.New("API key must not be empty")
	}
	return key, nil
}
