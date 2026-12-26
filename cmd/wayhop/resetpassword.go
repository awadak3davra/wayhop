package main

import (
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"syscall"

	"wayhop/internal/config"
	"wayhop/internal/platform"
	"wayhop/internal/server"
	"wayhop/internal/util"
)

// resetScript is what `wayhop reset-password` turns into: $1 the init script, $2 this program, $3 the
// settings. The daemon holds its settings in memory and would write the old password back, so it is
// stopped for the change. A shell does that and not this program, because the init script finds the
// daemon with pidof, and BusyBox's finds every process of the same file: a start asked for by the program
// itself answered "already running" and left the router without WayHop. The stop's own answer is not
// used: procd's comes before the daemon is gone, Entware's is a failure when nothing ran. Ctrl+C or a
// closed terminal must not end this between the stop and the start.
const resetScript = `trap '' INT HUP QUIT
echo "Restarting WayHop with a new panel password. VPN connections pause for a few seconds."
"$1" stop >/dev/null 2>&1
n=0
while pidof wayhop >/dev/null 2>&1; do
	n=$((n + 1))
	if [ "$n" -gt 30 ]; then
		"$1" start >/dev/null 2>&1
		echo "WayHop could not be stopped, the password is as it was. Restart the router and try again." >&2
		exit 1
	fi
	sleep 1
done
"$2" --config "$3" reset-password stopped
rc=$?
if ! "$1" start >/dev/null 2>&1; then
	echo "WayHop did not start again. Restart the router." >&2
	exit 1
fi
exit "$rc"
`

// runResetPassword is `wayhop reset-password`: whoever is root on the router and has forgotten the
// panel's password gets a new one. It returns only when it could not begin.
func runResetPassword(configPath string) error {
	abs, err := filepath.Abs(configPath)
	if err != nil {
		return fmt.Errorf("config path: %w", err)
	}
	if err := checkResetPassword(abs); err != nil {
		return err
	}
	exe, err := os.Executable()
	if err != nil {
		return err
	}
	init := server.InitScript()
	if init == "" {
		return errors.New("WayHop's start script is not on this router")
	}
	return syscall.Exec("/bin/sh", []string{"sh", "-c", resetScript, "wayhop-reset", init, exe, abs}, os.Environ())
}

// checkResetPassword says why there is nothing to reset, before anything is stopped. The settings are
// read, not loaded: config.Load may write, and the daemon is still running.
func checkResetPassword(path string) error {
	data, err := os.ReadFile(path)
	if errors.Is(err, os.ErrNotExist) {
		return fmt.Errorf("WayHop's settings are not in %s", path)
	} else if err != nil {
		return err
	}
	var stored struct {
		Auth config.Auth `json:"auth"`
	}
	if err := json.Unmarshal(data, &stored); err != nil {
		return fmt.Errorf("%s cannot be read: %w", path, err)
	}
	return server.PanelPasswordSet(stored.Auth)
}

// storeNewPassword is the part of the script that runs while the daemon is stopped.
func storeNewPassword(path string, out io.Writer) error {
	util.RestrictNewFiles()
	if err := checkResetPassword(path); err != nil {
		return err
	}
	cfg, err := config.Load(path)
	if err != nil {
		return err
	}
	password, err := server.NewPanelPassword(cfg)
	if err != nil {
		return err
	}
	if err := cfg.Save(); err != nil {
		return fmt.Errorf("the password is as it was: %w", err)
	}
	_, err = fmt.Fprintf(out, `
  Username:      %s
  New password:  %s

Every browser has to sign in again. Settings and connections are as they were.
You can change the password in the panel: Settings, Account.
`, cfg.Auth.Username, password)
	return err
}

// installedConfig is where the installers keep the settings on this router, for a command typed without
// --config.
func installedConfig(fallback string) string {
	if dir := routerConfigDir(platform.Detect()); dir != "" {
		return dir + "/config.json"
	}
	return fallback
}
