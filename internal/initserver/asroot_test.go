package initserver

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/pem"
	"errors"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"golang.org/x/crypto/ssh"
	"wayhop/internal/sshtest"
)

// Many hosting providers give a user with sudo instead of root, and a set-up there ended at its first line
// ("Permission denied"). The scripts that change a server are run through sudo for such a user. The stand-in
// is asked as sudo is; the real ones were tried by hand (sudo 1.9.17 and sudo-rs 0.2.13).
func TestScriptsRunAsRootForAUserWithSudo(t *testing.T) {
	sh := pinShell(t)
	const pw = `Pa ss\w0"rd'$x`
	const script = "#!/bin/sh\nset -e\necho \"[wayhop-init] as $(id -u)\"\necho oops >&2\nread x || echo 'nothing on its input'\necho \"got:$x\"\n"
	const asked = "[wayhop-init] as 0\noops\nnothing on its input\ngot:\n"
	_, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	block, err := ssh.MarshalPrivateKey(priv, "")
	if err != nil {
		t.Fatal(err)
	}
	signer, err := ssh.NewSignerFromKey(priv)
	if err != nil {
		t.Fatal(err)
	}
	for name, c := range map[string]struct {
		user, pw, sudo, want string // no pw: signed in with a key, "+" before what sudo is given then
		err                  error
	}{
		"root":                            {"root", pw, "", asked, nil},
		"sudo asks for a password":        {"ubuntu", pw, "asks", asked, nil},
		"sudo remembers the password":     {"ubuntu", pw, "once", asked, nil},
		"sudo asks for none":              {"ubuntu", pw, "free", asked, nil},
		"the password is not sudo's":      {"ubuntu", "other", "asks", ErrNotRoot.Error(), ErrNotRoot},
		"no right to sudo":                {"ubuntu", pw, "no", ErrNotRoot.Error(), ErrNotRoot},
		"no sudo":                         {"ubuntu", pw, "", ErrNotRoot.Error(), ErrNotRoot},
		"a key, sudo asks for none":       {"ubuntu", "", "free", asked, nil},
		"a key, sudo asks for a password": {"ubuntu", "", "asks", ErrNotRoot.Error(), ErrNotRoot},
		"a key and the password for sudo": {"ubuntu", "+" + pw, "asks", asked, nil},
	} {
		bin := t.TempDir()
		stand := func(name, body string) {
			if err := os.WriteFile(filepath.Join(bin, name), []byte("#!/bin/sh\n"+body), 0o755); err != nil {
				t.Fatal(err)
			}
		}
		stand("id", "echo ${WR_TEST_UID:-1000}\n")
		if c.user == "root" {
			stand("id", "echo 0\n")
		}
		if c.sudo != "" {
			stand("sudo", "export WR_TEST_UID=0; f=$1; shift\ncase \"$f "+c.sudo+"\" in '-n free'|'-S free') exec \"$@\";; '-S once') [ -e \"$0.ok\" ] || IFS= read -r p; : > \"$0.ok\"; exec \"$@\";; '-S asks') printf 'Password: ' >&2; IFS= read -r p; [ \"$p\" = \"$WR_TEST_PW\" ] || exit 1; exec \"$@\";; esac\nexit 1\n")
		} else {
			stand("sudo", "exit 127\n")
		}
		commands := ""
		srv := sshtest.Start(t)
		srv.Set(func(conf *sshtest.Config) {
			conf.Password, conf.Key = c.pw, signer.PublicKey()
			conf.Run = func(command string, stdin []byte) (string, uint32) {
				commands += command
				if c.user == "root" && string(stdin) != script {
					t.Errorf("root's input is %q", stdin)
				}
				cmd := exec.Command(sh, "-c", command)
				cmd.Stdin = strings.NewReader(string(stdin))
				cmd.Env = append(os.Environ(), "PATH="+bin+string(os.PathListSeparator)+os.Getenv("PATH"), "WR_TEST_PW="+pw)
				out, err := cmd.CombinedOutput()
				if err != nil {
					return string(out), 77
				}
				return string(out), 0
			}
		})
		forSudo, key := strings.CutPrefix(c.pw, "+")
		if key {
			c.pw = ""
		} else {
			forSudo = ""
		}
		creds := Creds{Host: "127.0.0.1", Port: srv.Port, User: c.user, Password: c.pw, SudoPassword: forSudo, KnownHostsFile: filepath.Join(t.TempDir(), "known"), HostKey: srv.Fingerprint()}
		if c.pw == "" {
			creds.Key = string(pem.EncodeToMemory(block))
		}
		out, ran, err := ProvisionRoot(context.Background(), creds, script)
		if out != c.want || !ran || !errors.Is(err, c.err) {
			t.Errorf("%s: %v, %v\n%s", name, ran, err, out)
		}
		if c.pw != "" && strings.Contains(commands, c.pw) {
			t.Errorf("%s: the password is in the command, where every user of the server can read it", name)
		}
	}
	// The script goes to sudo as one argument, and Linux takes 128 KiB there.
	var all []string
	for _, o := range Options() {
		all = append(all, o.ID)
	}
	if n := len(BuildScript(all, "198.51.100.7", "https://a.example/", "https://b.example/")); n > 100<<10 {
		t.Errorf("the installer is %d bytes", n)
	}
}

// A new key is only ever added to the file that lets everyone in. A last line without an end (a key pasted
// by hand) took it into its comment: the new key did not work, and the file was sorted over on the way.
func TestANewKeyIsOnlyAdded(t *testing.T) {
	sh := pinShell(t)
	const mine = "ssh-ed25519 NEW wayhop-managed\n"
	for name, c := range map[string]struct{ before, want string }{
		"no end to its last line": {"# the family\nssh-rsa ZZZ laptop\n# below: phone\nssh-ed25519 AAA phone", "# the family\nssh-rsa ZZZ laptop\n# below: phone\nssh-ed25519 AAA phone\n" + mine},
		"a whole file":            {"ssh-rsa ZZZ laptop\nssh-ed25519 AAA phone\n", "ssh-rsa ZZZ laptop\nssh-ed25519 AAA phone\n" + mine},
		"empty":                   {"", mine},
		"none":                    {"-", mine},
	} {
		home, bin := t.TempDir(), t.TempDir()
		keys := filepath.Join(home, ".ssh", "authorized_keys")
		if c.before != "-" {
			_ = os.MkdirAll(filepath.Dir(keys), 0o700)
			if err := os.WriteFile(keys, []byte(c.before), 0o600); err != nil {
				t.Fatal(err)
			}
		}
		for n, body := range map[string]string{
			"getent":     "echo 'u:x:1:1::" + filepath.ToSlash(home) + ":/bin/sh'\n",
			"chown":      "",
			"ssh-keygen": "while [ $# -gt 1 ]; do [ \"$1\" != -f ] || f=$2; shift; done; echo PRIVATE > \"$f\"; printf 'ssh-ed25519 NEW wayhop-managed\\n' > \"$f.pub\"\n",
		} {
			if err := os.WriteFile(filepath.Join(bin, n), []byte("#!/bin/sh\n"+body), 0o755); err != nil {
				t.Fatal(err)
			}
		}
		cmd := exec.Command(sh)
		cmd.Stdin = strings.NewReader(HardenKeysScript("u"))
		cmd.Env = append(os.Environ(), "PATH="+bin+string(os.PathListSeparator)+os.Getenv("PATH"))
		out, err := cmd.CombinedOutput()
		if got, _ := os.ReadFile(keys); err != nil || string(got) != c.want {
			t.Errorf("%s: %v\n%s\nthe file:\n%s", name, err, out, got)
		}
		if priv, pub := ExtractSSHKey(string(out)); priv != "PRIVATE\n" || pub+"\n" != mine {
			t.Errorf("%s: handed back %q, %q", name, priv, pub)
		}
	}
}

// A set-up is silent for minutes while packages are built. The server is asked meanwhile whether it is there,
// which also keeps the way to it open; one that is gone is not waited for.
func TestASilentServerIsAskedWhetherItIsThere(t *testing.T) {
	was := keepAliveEvery
	keepAliveEvery = 30 * time.Millisecond
	t.Cleanup(func() { keepAliveEvery = was })
	for _, gone := range []bool{false, true} {
		srv := sshtest.Start(t)
		wait := make(chan struct{})
		srv.Set(func(c *sshtest.Config) { c.Password, c.Answer, c.Wait, c.Mute = "k", "done\n", wait, gone })
		if gone {
			t.Cleanup(func() { close(wait) })
		} else {
			time.AfterFunc(400*time.Millisecond, func() { close(wait) })
		}
		began := time.Now()
		out, _, err := Provision(context.Background(), Creds{Host: "127.0.0.1", Port: srv.Port, User: "root", Password: "k",
			KnownHostsFile: filepath.Join(t.TempDir(), "known"), HostKey: srv.Fingerprint()}, "x")
		asked := strings.Count(strings.Join(srv.Seen(), "\n"), "request keepalive@openssh.com")
		if gone && (!errors.Is(err, ErrCut) || time.Since(began) > 5*time.Second) || !gone && (err != nil || out != "done\n" || asked < 3) {
			t.Errorf("gone %v: asked %d times, %q, %v after %v", gone, asked, out, err, time.Since(began))
		}
	}
}

// A new server installs its own updates in its first minutes and holds apt's locks. apt gave up at once there
// and the set-up with it. The words are apt 3's.
func TestAptWaitsForItsTurn(t *testing.T) {
	sh := pinShell(t)
	const lists = "E: Could not get lock /var/lib/apt/lists/lock. It is held by process 731 (apt-get)\nE: Unable to lock directory /var/lib/apt/lists/"
	const dpkg = "E: Unable to acquire the dpkg frontend lock (/var/lib/dpkg/lock-frontend), is another process using it?"
	const half = "E: dpkg was interrupted, you must manually run 'dpkg --configure -a' to correct the problem."
	for name, c := range map[string]struct {
		says   []string // what apt says before it works; the last one stays when forever
		always bool
		want   string // of the log
		ok     bool
		mended int
	}{
		"free":              {nil, false, "", true, 0},
		"lists are held":    {[]string{lists, lists, lists}, false, "waiting for it...", true, 0},
		"packages are held": {[]string{dpkg, lists}, false, "waiting for it...", true, 0},
		"held for good":     {[]string{dpkg}, true, "wait until it is done and run Set up again", false, 0},
		"half installed":    {[]string{half}, false, "", true, 1},
		"broken for good":   {[]string{half}, true, "", false, 1},
		"no such package":   {[]string{"E: Unable to locate package x"}, true, "", false, 0},
	} {
		dir := t.TempDir()
		for i, s := range c.says {
			if err := os.WriteFile(filepath.Join(dir, "says."+string(rune('1'+i))), []byte(s+"\n"), 0o644); err != nil {
				t.Fatal(err)
			}
		}
		again := ""
		if c.always {
			again = "f=$D/says.1"
		}
		for n, body := range map[string]string{
			"apt-get": "read x && echo 'APT READ THE SCRIPT'; echo x >> $D/runs; f=$D/says.$(wc -l < $D/runs | tr -d ' '); " + again + "\n[ ! -f $f ] || { cat $f; exit 100; }\necho \"did $*\"\n",
			"dpkg":    "echo x >> $D/mended\n",
			"sleep":   "echo x >> $D/slept\n",
		} {
			if err := os.WriteFile(filepath.Join(dir, n), []byte("#!/bin/sh\n"+body), 0o755); err != nil {
				t.Fatal(err)
			}
		}
		cmd := exec.Command(sh)
		cmd.Stdin = strings.NewReader("set -e\nlog() { echo \"[wayhop-init] $*\"; }\n" + aptShell + "wr_apt install -y x || { echo FAILED; exit 1; }\necho AFTER\n" + strings.Repeat("# longer than a shell reads ahead\n", 1000))
		cmd.Env = append(os.Environ(), "PATH="+dir+string(os.PathListSeparator)+os.Getenv("PATH"), "D="+filepath.ToSlash(dir))
		raw, err := cmd.CombinedOutput()
		out := string(raw)
		mended, _ := os.ReadFile(filepath.Join(dir, "mended"))
		logged := out[strings.LastIndex(out, "[wayhop-init] ")+1:]
		if (err == nil) != c.ok || strings.Contains(out, "did install -y x\nAFTER") != c.ok || strings.Contains(out, "APT READ") ||
			strings.Count(string(mended), "x") != c.mended || strings.Contains(out, "[wayhop-init]") != (c.want != "") || !strings.Contains(logged, c.want) {
			t.Errorf("%s: %v, mended %q\n%s", name, err, mended, out)
		}
	}
}
