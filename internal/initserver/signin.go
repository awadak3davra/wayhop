package initserver

import (
	"bytes"
	"context"
	"encoding/base64"
	"errors"
	"fmt"
	"log"
	"net"
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"sync"
	"time"

	"golang.org/x/crypto/ssh"
)

// The sign-in to a server runs in this process: no ssh or sshpass on the router, no key in a file, and
// one rule about the server's host key whatever client the firmware ships (dropbear's ignores the
// known_hosts file it is given).

// Creds are the SSH connection details for a run (never persisted).
type Creds struct {
	Host     string
	Port     int
	User     string
	Password string
	Key      string
	// KnownHostsFile keeps the host keys already confirmed, in OpenSSH's own format.
	KnownHostsFile string
	// HostKey is the fingerprint the operator has just confirmed for this server ("SHA256:…"). It is
	// what lets a key that is not in KnownHostsFile in, and puts it there.
	HostKey string
}

const (
	sshConnectTimeout   = 15 * time.Second
	sshHandshakeTimeout = 30 * time.Second
)

// HostKey is what a server identifies itself with, the way ssh-keygen -l prints it.
type HostKey struct {
	Type        string `json:"type"`
	Fingerprint string `json:"fingerprint"`
}

func hostKeyOf(k ssh.PublicKey) HostKey {
	return HostKey{Type: k.Type(), Fingerprint: ssh.FingerprintSHA256(k)}
}

// HostKeyError stops a sign-in at the server's host key, before a user name, password or key is sent.
// Known is empty for a server never confirmed, and holds the earlier keys for one that now shows another.
type HostKeyError struct {
	Host  string
	Seen  HostKey
	Known []HostKey
}

func (e *HostKeyError) Error() string {
	if len(e.Known) > 0 {
		return fmt.Sprintf("%s shows another host key than before: %s %s", e.Host, e.Seen.Type, e.Seen.Fingerprint)
	}
	return fmt.Sprintf("the host key of %s is not confirmed: %s %s", e.Host, e.Seen.Type, e.Seen.Fingerprint)
}

var (
	// ErrNoAnswer: no SSH server answered at the address.
	ErrNoAnswer = errors.New("no SSH answer")
	// ErrSignInRefused: the server refused the user, the password or the key.
	ErrSignInRefused = errors.New("the server refused the sign-in")
	// ErrKeyLocked: the private key needs a passphrase.
	ErrKeyLocked = errors.New("the private key is protected with a passphrase")
	// ErrKeyUnreadable: what was pasted is not a private key.
	ErrKeyUnreadable = errors.New("the private key could not be read")

	errOnlyAsked = errors.New("only asked")
)

// sshHostKeyOrder is the order host keys are asked for in. Certificates are left out (a fingerprint is
// what a person can compare), and so is SHA-1, as in OpenSSH.
var sshHostKeyOrder = []string{ssh.KeyAlgoED25519, ssh.KeyAlgoECDSA256, ssh.KeyAlgoECDSA384, ssh.KeyAlgoECDSA521,
	ssh.KeyAlgoRSASHA512, ssh.KeyAlgoRSASHA256}

// hostKeyAlgorithms asks first for the kinds of key already known: a server has several, and another
// kind than last time would read as a changed key.
func hostKeyAlgorithms(known []ssh.PublicKey) []string {
	var first, rest []string
	for _, a := range sshHostKeyOrder {
		kind := a
		if a == ssh.KeyAlgoRSASHA512 || a == ssh.KeyAlgoRSASHA256 {
			kind = ssh.KeyAlgoRSA
		}
		if slices.ContainsFunc(known, func(k ssh.PublicKey) bool { return k.Type() == kind }) {
			first = append(first, a)
		} else {
			rest = append(rest, a)
		}
	}
	return append(first, rest...)
}

func (c Creds) port() int {
	if c.Port == 0 {
		return 22
	}
	return c.Port
}

func (c Creds) bareHost() string {
	return strings.ToLower(strings.TrimSuffix(strings.TrimPrefix(c.Host, "["), "]"))
}

// knownHostsName is how OpenSSH writes the server into known_hosts.
func (c Creds) knownHostsName() string {
	if c.port() == 22 {
		return c.bareHost()
	}
	return "[" + c.bareHost() + "]:" + strconv.Itoa(c.port())
}

// knownHostsMu serialises changes to the file: two servers can be set up at once.
var knownHostsMu sync.Mutex

// knownHostKeys are the keys on file for the server. A line that cannot be read is skipped.
func (c Creds) knownHostKeys() []ssh.PublicKey {
	if c.KnownHostsFile == "" {
		return nil
	}
	b, err := os.ReadFile(c.KnownHostsFile)
	if err != nil {
		return nil
	}
	var keys []ssh.PublicKey
	for ln := range strings.Lines(string(b)) {
		names, key, ok := knownHostsLine(ln)
		if ok && slices.Contains(names, c.knownHostsName()) {
			keys = append(keys, key)
		}
	}
	return keys
}

// knownHostsLine reads one "names keytype key" line. Comments, @-markers and hashed names are not ok.
func knownHostsLine(ln string) (names []string, key ssh.PublicKey, ok bool) {
	f := strings.Fields(ln)
	if len(f) < 3 || strings.HasPrefix(f[0], "#") || strings.HasPrefix(f[0], "@") || strings.HasPrefix(f[0], "|") {
		return nil, nil, false
	}
	raw, err := base64.StdEncoding.DecodeString(f[2])
	if err != nil {
		return nil, nil, false
	}
	key, err = ssh.ParsePublicKey(raw)
	if err != nil {
		return nil, nil, false
	}
	return strings.Split(f[0], ","), key, true
}

// rememberHostKey makes key the only one on file for the server and leaves every other line alone.
func (c Creds) rememberHostKey(key ssh.PublicKey) error {
	if c.KnownHostsFile == "" {
		return nil
	}
	knownHostsMu.Lock()
	defer knownHostsMu.Unlock()
	old, err := os.ReadFile(c.KnownHostsFile)
	if err != nil && !errors.Is(err, os.ErrNotExist) {
		return err
	}
	var out bytes.Buffer
	for ln := range strings.Lines(string(old)) {
		names, _, ok := knownHostsLine(ln)
		if ok && slices.Contains(names, c.knownHostsName()) {
			names = slices.DeleteFunc(names, func(n string) bool { return n == c.knownHostsName() })
			if len(names) == 0 {
				continue
			}
			ln = strings.Join(append([]string{strings.Join(names, ",")}, strings.Fields(ln)[1:]...), " ")
		}
		out.WriteString(strings.TrimRight(ln, "\r\n") + "\n")
	}
	out.WriteString(c.knownHostsName() + " " + string(ssh.MarshalAuthorizedKey(key)))
	if err := os.MkdirAll(filepath.Dir(c.KnownHostsFile), 0o700); err != nil {
		return err
	}
	tmp := c.KnownHostsFile + ".tmp"
	if err := os.WriteFile(tmp, out.Bytes(), 0o600); err != nil {
		_ = os.Remove(tmp)
		return err
	}
	if err := os.Rename(tmp, c.KnownHostsFile); err != nil {
		_ = os.Remove(tmp)
		return err
	}
	return nil
}

// checkHostKey lets in a key on file, or the one the operator has just confirmed.
func (c Creds) checkHostKey(key ssh.PublicKey) error {
	seen, he := hostKeyOf(key), &HostKeyError{Host: c.Host}
	he.Seen = seen
	for _, k := range c.knownHostKeys() {
		if bytes.Equal(k.Marshal(), key.Marshal()) {
			return nil
		}
		he.Known = append(he.Known, hostKeyOf(k))
	}
	if c.HostKey == "" || c.HostKey != seen.Fingerprint {
		return he
	}
	// A key that could not be written down (a full disk) is confirmed all the same: it is asked again
	// next time, and this sign-in is held to it.
	if err := c.rememberHostKey(key); err != nil {
		log.Printf("server sign-in: the confirmed host key could not be saved, so it is asked again next time: %v", err)
	}
	return nil
}

// dial connects and signs in. check decides on the server's host key and runs before anything about
// the operator is sent; what it returns comes back as it is.
func (c Creds) dial(ctx context.Context, auth []ssh.AuthMethod, check func(ssh.PublicKey) error) (*ssh.Client, error) {
	addr := net.JoinHostPort(c.bareHost(), strconv.Itoa(c.port()))
	conn, err := (&net.Dialer{Timeout: sshConnectTimeout}).DialContext(ctx, "tcp", addr)
	if err != nil {
		return nil, fmt.Errorf("%w: %w", ErrNoAnswer, err)
	}
	stop := context.AfterFunc(ctx, func() { _ = conn.Close() })
	defer stop()
	_ = conn.SetDeadline(time.Now().Add(sshHandshakeTimeout))
	var refusedKey error
	identified := false
	cc, chans, reqs, err := ssh.NewClientConn(conn, addr, &ssh.ClientConfig{
		User:              c.User,
		Auth:              auth,
		HostKeyAlgorithms: hostKeyAlgorithms(c.knownHostKeys()),
		HostKeyCallback: func(_ string, _ net.Addr, key ssh.PublicKey) error {
			refusedKey = check(key)
			identified = refusedKey == nil
			return refusedKey
		},
	})
	if err != nil {
		_ = conn.Close()
		switch {
		case refusedKey != nil:
			return nil, refusedKey
		case ctx.Err() != nil:
			return nil, ctx.Err()
		case !identified:
			return nil, fmt.Errorf("%w: %w", ErrNoAnswer, err)
		default:
			return nil, fmt.Errorf("%w: %w", ErrSignInRefused, err)
		}
	}
	_ = conn.SetDeadline(time.Time{})
	return ssh.NewClient(cc, chans, reqs), nil
}

// ScanHostKey asks the server for its host key and hangs up: no user name, password or key is sent.
// known holds the keys on file for it.
func ScanHostKey(ctx context.Context, c Creds) (seen HostKey, known []HostKey, err error) {
	_, err = c.dial(ctx, nil, func(k ssh.PublicKey) error { seen = hostKeyOf(k); return errOnlyAsked })
	if !errors.Is(err, errOnlyAsked) {
		return HostKey{}, nil, err
	}
	for _, k := range c.knownHostKeys() {
		known = append(known, hostKeyOf(k))
	}
	return seen, known, nil
}

// signIn is the one way in the operator chose. A password is also given to a server that asks for it
// as a question (PAM), and to no other question.
func (c Creds) signIn() ([]ssh.AuthMethod, error) {
	if c.Key != "" {
		signer, err := ssh.ParsePrivateKey([]byte(strings.TrimSpace(c.Key) + "\n"))
		var locked *ssh.PassphraseMissingError
		switch {
		case errors.As(err, &locked):
			return nil, ErrKeyLocked
		case err != nil:
			return nil, ErrKeyUnreadable // never the parser's words: they can quote the key
		}
		return []ssh.AuthMethod{ssh.PublicKeys(signer)}, nil
	}
	return []ssh.AuthMethod{ssh.Password(c.Password), ssh.KeyboardInteractive(
		func(_, _ string, questions []string, echos []bool) ([]string, error) {
			switch {
			case len(questions) == 0:
				return nil, nil
			case len(questions) == 1 && !echos[0]:
				return []string{c.Password}, nil
			}
			return nil, errors.New("the server asks for more than a password")
		})}, nil
}

// AuthMethods asks the server which ways to sign in it offers: each way is tried up to the point where
// something would be sent. No credential leaves the router. ok is false when the server did not say.
func AuthMethods(ctx context.Context, c Creds) (methods []string, ok bool) {
	offered := func(m string) {
		if !slices.Contains(methods, m) {
			methods = append(methods, m)
		}
	}
	cl, err := c.dial(ctx, []ssh.AuthMethod{
		ssh.PublicKeysCallback(func() ([]ssh.Signer, error) { offered("publickey"); return nil, nil }),
		ssh.PasswordCallback(func() (string, error) { offered("password"); return "", errOnlyAsked }),
		ssh.KeyboardInteractive(func(string, string, []string, []bool) ([]string, error) {
			offered("keyboard-interactive")
			return nil, errOnlyAsked
		}),
	}, c.checkHostKey)
	if err == nil {
		_ = cl.Close() // let in unasked: it offers no list
		return nil, false
	}
	// A server can refuse the last way without asking its question; the library then names it.
	if errors.Is(err, ErrSignInRefused) && strings.Contains(err.Error(), "keyboard-interactive") {
		offered("keyboard-interactive")
	}
	return methods, len(methods) > 0
}

// Provision runs the script on the server over SSH and returns what it printed. ran is false when there
// is nothing to sign in with: the caller then falls back to manual instructions. A sign-in that did not
// get in returns one of the errors above, with its words as the output.
func Provision(ctx context.Context, c Creds, script string) (output string, ran bool, err error) {
	if c.Key == "" && c.Password == "" {
		return "", false, nil
	}
	auth, err := c.signIn()
	if err != nil {
		return err.Error(), true, err
	}
	cl, err := c.dial(ctx, auth, c.checkHostKey)
	if err != nil {
		return err.Error(), true, err
	}
	defer func() { _ = cl.Close() }()
	stop := context.AfterFunc(ctx, func() { _ = cl.Close() })
	defer stop()
	run, err := cl.NewSession()
	if err != nil {
		return err.Error(), true, err
	}
	// Bounded: what a server prints is its own choice, and this is a router's memory.
	cw := &capWriter{max: provisionOutputCap}
	run.Stdin, run.Stdout, run.Stderr = strings.NewReader(script), cw, cw
	err = run.Run("sh -s")
	if err != nil && ctx.Err() != nil {
		err = ctx.Err()
	}
	return cw.String(), true, err
}
