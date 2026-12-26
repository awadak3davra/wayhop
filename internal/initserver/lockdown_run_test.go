package initserver

import (
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

// The lockdown script run against a made-up /etc/ssh and an sshd that judges it.
func TestLockdownScriptRun(t *testing.T) {
	sh, err := exec.LookPath("sh")
	if err != nil || os.PathSeparator != '/' {
		t.Skip("no sh here")
	}
	const before = "Include /etc/ssh/sshd_config.d/*.conf\n#PasswordAuthentication yes\nKbdInteractiveAuthentication yes\nUsePAM yes\nMatch User backup\n  PasswordAuthentication yes\n"
	run := func(sshd string) (out, conf string, drop bool) {
		t.Helper()
		dir := t.TempDir()
		etc, bin := filepath.Join(dir, "ssh"), filepath.Join(dir, "bin")
		for _, d := range []string{filepath.Join(etc, "sshd_config.d"), bin} {
			if err := os.MkdirAll(d, 0o755); err != nil {
				t.Fatal(err)
			}
		}
		_ = os.WriteFile(filepath.Join(etc, "sshd_config"), []byte(before), 0o644)
		_ = os.WriteFile(filepath.Join(bin, "sshd"), []byte("#!/bin/sh\n"+sshd), 0o755)
		for _, c := range []string{"systemctl", "service", "rc-service"} {
			_ = os.WriteFile(filepath.Join(bin, c), []byte("#!/bin/sh\nexit 1\n"), 0o755)
		}
		script := strings.ReplaceAll(strings.ReplaceAll(HardenLockdownScript, "/etc/ssh", etc), "/run/sshd.pid", dir+"/none")
		cmd := exec.Command(sh, "-c", script)
		cmd.Env = append(os.Environ(), "PATH="+bin+":"+os.Getenv("PATH"))
		b, _ := cmd.CombinedOutput()
		c, _ := os.ReadFile(filepath.Join(etc, "sshd_config"))
		_, derr := os.Stat(filepath.Join(etc, "sshd_config.d", "00-wayhop-hardening.conf"))
		return string(b), string(c), derr == nil
	}

	out, conf, drop := run(`[ "$1" = -T ] && echo "passwordauthentication no"; exit 0`)
	if !LockdownConfirmed(out) || !drop {
		t.Fatalf("not confirmed (%v):\n%s", drop, out)
	}
	first := strings.SplitN(conf, "Include", 2)[0]
	for _, want := range []string{"PasswordAuthentication no", "KbdInteractiveAuthentication no", "ChallengeResponseAuthentication no", "PubkeyAuthentication yes"} {
		if !strings.Contains(first, want) {
			t.Errorf("%q is not set before the Include:\n%s", want, conf)
		}
	}
	for _, ln := range strings.Split(conf, "\n") {
		if ln = strings.TrimSpace(ln); strings.HasSuffix(ln, "Authentication yes") && !strings.HasPrefix(ln, "#") && !strings.HasPrefix(ln, "Pubkey") {
			t.Errorf("still on: %s", ln)
		}
	}

	for name, sshd := range map[string]string{
		"sshd refuses the file":  `[ "$1" = -t ] && exit 1; exit 0`,
		"a password is still on": `[ "$1" = -T ] && echo "KbdInteractiveAuthentication yes"; exit 0`,
	} {
		out, conf, drop := run(sshd)
		if LockdownConfirmed(out) || !strings.Contains(out, "WR_HARDEN_ERR=") || conf != before || drop {
			t.Errorf("%s: drop-in %v, output:\n%s\nconfig:\n%s", name, drop, out, conf)
		}
	}
}

func TestAJobForgetsAPrivateKey(t *testing.T) {
	j := NewJobManager().New("harden", "s1")
	j.Finish(true, map[string]any{"private_key": "KEY", "filename": "f"})
	held := j.Snapshot().Result
	j.ForgetAfter("private_key", 20*time.Millisecond)
	if j.Snapshot().Result["private_key"] != "KEY" {
		t.Fatal("gone at once")
	}
	deadline := time.Now().Add(5 * time.Second)
	for j.Snapshot().Result["private_key"] != nil {
		if time.Now().After(deadline) {
			t.Fatal("still there")
		}
		time.Sleep(5 * time.Millisecond)
	}
	if j.Snapshot().Result["filename"] != "f" || held["private_key"] != "KEY" {
		t.Fatal("more than the key changed")
	}
}
