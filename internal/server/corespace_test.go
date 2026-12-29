package server

import (
	"context"
	"fmt"
	"net/http"
	"os"
	"strings"
	"syscall"
	"testing"

	"wayhop/internal/model"
)

// A full disk stops an Apply before anything is changed, and the refusal says so. It used to read
// "sing-box rejected the generated config, fix the connection or rule named in the output".
func TestRunApplyNamesAFullDiskAsTheCause(t *testing.T) {
	for name, cause := range map[string]error{
		"refused before the first byte": coreConfigSpaceError("/etc/wayhop", 8_000, func(string) (uint64, bool) { return 0, true }),
		"ran out while staging":         fmt.Errorf("stage config for check: %w", &os.PathError{Op: "write", Path: "/etc/wayhop/x", Err: syscall.ENOSPC}),
	} {
		s, fake := applytest_server(t)
		fake.checkErr = cause
		apply_seedVLESS(t, s)
		_, aerr := s.runApply(context.Background(), applyRequest{Save: true})
		if aerr == nil || aerr.Status != http.StatusInsufficientStorage || aerr.Code != applyCodeNoSpace {
			t.Fatalf("%s: got %+v, want 507 NO_SPACE", name, aerr)
		}
		if aerr.Message != cause.Error() || strings.Contains(aerr.Message+aerr.Remedy, "sing-box") || !strings.Contains(aerr.Remedy, "Free some space") {
			t.Errorf("%s: message %q, remedy %q", name, aerr.Message, aerr.Remedy)
		}
		if got := fake.snapshot(); strings.Join(got, ",") != "checkCore" || s.appliedBaseline() != nil {
			t.Errorf("%s: something was changed, ops = %v", name, got)
		}
	}
}

// A core config that does not fit where an Apply writes it is refused before the first byte is
// written: a large feed sent to a proxy makes megabytes of config, and a
// small router's overlay may have about 6 MB free. Unknown free space skips the guard.
func TestCoreConfigSpaceError(t *testing.T) {
	free := func(n uint64) func(string) (uint64, bool) { return func(string) (uint64, bool) { return n, true } }
	const size = 2_000_000 // ~60k prefixes inline: needs 3 x 2 MB + the reserve
	if err := coreConfigSpaceError("/etc/wayhop", size, free(6_100_000)); err == nil ||
		!strings.Contains(err.Error(), "not enough free space") || !strings.Contains(err.Error(), "/etc/wayhop") {
		t.Fatalf("6.1 MB free for a 2 MB config: err = %v, want a refusal naming the directory", err)
	}
	if err := coreConfigSpaceError("/etc/wayhop", size, free(60_000_000)); err != nil {
		t.Errorf("60 MB free: %v", err)
	}
	if err := coreConfigSpaceError("/etc/wayhop", 8_000, free(2_000_000)); err != nil {
		t.Errorf("an ordinary 8 KB config with 2 MB free was refused: %v", err)
	}
	if err := coreConfigSpaceError("/etc/wayhop", size, func(string) (uint64, bool) { return 0, false }); err != nil {
		t.Errorf("unknown free space must not block: %v", err)
	}
}

// "initialize outbound[2]" was all the page said about which of thirty connections is the wrong one.
func TestACoreRefusalNamesTheConnection(t *testing.T) {
	conf := []byte(`{"inbounds":[{"tag":"in"}],"outbounds":[{"tag":"direct"},{"tag":"a"},{"tag":"b"},{"tag":"grp"}],"endpoints":[{"tag":"wg"}]}`)
	p := &model.Profile{Endpoints: []model.Endpoint{{ID: "a", Name: "Paris"}, {ID: "b"}, {ID: "wg", Name: "Home"}}}
	for out, want := range map[string]string{
		"\x1b[31mFATAL\x1b[0m[0000] initialize outbound[1]: read certificate: open /x: no such file":  "Paris",
		"FATAL[0000] decode config at /tmp/c.json: outbounds[2].transport: unknown transport type: x": "b",
		"FATAL[0000] initialize endpoint[0]: illegal base64 data":                                     "Home",
		"FATAL[0000] initialize outbound[3]: missing tags":                                            "", // a group
		"FATAL[0000] initialize outbound[9]: x":                                                       "",
		"FATAL[0000] initialize DNS server[1]: x":                                                     "",
	} {
		if got := coreRefusedName(out, conf, p); got != want {
			t.Errorf("%s: %q, want %q", out, got, want)
		}
	}
}

// A disk that turned read-only was "sing-box rejected the generated config: fix the connection or rule
// named in the output".
func TestReadOnlyDiskIsNotARejectedConfig(t *testing.T) {
	err := fmt.Errorf("stage config for check: %w", &os.PathError{Op: "open", Path: "/etc/wayhop/x", Err: syscall.EROFS})
	got := coreCheckRefusal(err)
	if got.Status != http.StatusInsufficientStorage || got.Code != applyCodeNoSpace || got.Stage != "check" ||
		!strings.Contains(got.Message, "read-only file system") || !strings.Contains(got.Remedy, "restart the router") {
		t.Fatalf("refusal = %+v", got)
	}
}
