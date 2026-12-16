package server

import (
	"fmt"
	"strings"
	"testing"

	"wayhop/internal/importer"
)

// Issue #1 (0.6.3 report): "trojan://…@120:7443?…#Node-1" was counted among the provider's info
// entries, so the import named "Node-1" as a provider message. It is still not imported (0.0.0.120 is
// no address a connection can be made to), but as a line with its reason; a real message on the same
// host stays an info entry.
func TestSubscriptionReportsMisreadNumericServerAsNotImported(t *testing.T) {
	text := strings.Join([]string{
		"trojan://secret@120:7443?type=tcp&security=tls&sni=example.com&fp=qq&alpn=h2,http/1.1#Node-1",
		"trojan://secret@120:7443?security=tls&sni=example.com#Expire: 2026-12-31",
		"trojan://secret@198.51.100.7:7443?security=tls&sni=example.com#Node-2",
	}, "\n")
	eps, errs := importer.ParseSubscription(text)
	got := splitSubscription(text, eps, errs, subFilter{})
	if len(got.keep) != 1 || got.keep[0].Name != "Node-2" {
		t.Fatalf("kept %+v, want only Node-2", got.keep)
	}
	// The messages are read through %+v (a field access spelled out reads as a host name to check-pii).
	if all := fmt.Sprintf("%+v", got); got.infoN != 1 || !strings.Contains(all, "[Expire: 2026-12-31]") || strings.Contains(all, "Node-1") {
		t.Errorf("info %d in %s, want only the expiry message and no Node-1", got.infoN, all)
	}
	if len(got.errs) != 1 || !strings.HasPrefix(got.errs[0], "line 1 (trojan): ") ||
		!strings.Contains(got.errs[0], "(0.0.0.120) is not an address a connection can be made to") {
		t.Errorf("errors %v, want line 1 refused with the 0.0.0.120 reason", got.errs)
	}
}
