package config

import (
	"encoding/json"
	"fmt"
	"reflect"
	"regexp"
	"slices"
	"strings"
	"testing"
)

// sharedAsIs is every text setting a no-secrets export keeps whole, reviewed: names, ids, paths on the
// router, hours, bare host names. A new text field of Config fails the test below until it is masked in
// Redacted or put here.
var sharedAsIs = []string{
	"routing_mode", "offload", "listen", "data_dir", "gateway_address", "rule_set_detour", "core_restart",
	"native_firewall_zone", "offload_devices", "allowed_hosts", "ignored_drift", "features", // on/off; no page stores settings there
	"clash.controller", "singbox.bin", "singbox.config", "flash.runtime_dir",
	"updater.arch", "updater.self_repo", "updater.download_via", "updater.components", "updater.auto_window",
	"failsafe.target", "backup.dir",
	"auth.username", "auth.tokens.id", "auth.tokens.name", "auth.tokens.scope",
	"warp.id", // opens nothing without the token beside it
	"subscription.id", "subscription.name", "subscription.user_agent", "subscription.include", "subscription.exclude",
	"subscription.target_group", "route_hints.ignore",
	"dns_auto_fastest.last_from", "dns_auto_fastest.last_to", "dns_auto_fastest.last_to_id", // resolver names
	"more_subscriptions.id", "more_subscriptions.name", "more_subscriptions.user_agent", "more_subscriptions.include",
	"more_subscriptions.exclude", "more_subscriptions.target_group",
	"telegram.via", "telegram.alerts_off", "telegram.control", "telegram.quiet_from", "telegram.quiet_to", "telegram.digest",
	"telegram.chats.name", "telegram.chats.type", "telegram.chats.role", "telegram.chats.lang", "telegram.chats.alerts_off",
	"telegram_bridge.cf_domain", "telegram_bridge.cf_worker_domain", // host names
	"throughput.telegram_channel",                         // a public channel's page
	"panel_tls.listen", "panel_tls.cert", "panel_tls.key", // paths, not the key
	"panel_tls.acme.provider", "panel_tls.acme.domain", "panel_tls.acme.service",
}

// TestNoSecretsExportKeepsOnlyReviewedFields fills every text field of the config with an address that
// has a token in its sign-in, path and query, and looks for the tokens in the no-secrets copy.
func TestNoSecretsExportKeepsOnlyReviewedFields(t *testing.T) {
	c := Default()
	names := map[string]string{}
	fill(reflect.ValueOf(&c).Elem(), "", names)
	if len(names) < 60 {
		t.Fatalf("only %d text fields were filled", len(names))
	}
	before, err := json.Marshal(c)
	if err != nil {
		t.Fatal(err)
	}
	shared, err := json.Marshal(c.Redacted())
	if err != nil {
		t.Fatal(err)
	}
	kept := map[string]bool{}
	for _, m := range regexp.MustCompile("MaRk[0-9]+x").FindAllString(string(shared), -1) {
		kept[names[m]] = true
	}
	for name := range kept {
		if !slices.ContainsFunc(sharedAsIs, func(ok string) bool { return name == ok || strings.HasPrefix(name, ok+".") }) {
			t.Errorf("the no-secrets export carries %s whole", name)
		}
	}
	if after, _ := json.Marshal(c); string(after) != string(before) {
		t.Error("masking changed the live settings")
	}
}

// fill gives every string under v an address with a marker of its own, and names each marker's field.
func fill(v reflect.Value, path string, names map[string]string) {
	switch v.Kind() {
	case reflect.String:
		mark := fmt.Sprintf("MaRk%dx", len(names))
		names[mark] = path
		v.SetString("https://" + mark + ":" + mark + "@host.example/" + mark + "/f?k=" + mark)
	case reflect.Pointer:
		v.Set(reflect.New(v.Type().Elem()))
		fill(v.Elem(), path, names)
	case reflect.Slice:
		if v.Type() == reflect.TypeFor[json.RawMessage]() {
			mark := fmt.Sprintf("MaRk%dx", len(names))
			names[mark] = path
			v.SetBytes([]byte(`{"k":"` + mark + `"}`))
			return
		}
		v.Set(reflect.MakeSlice(v.Type(), 1, 1))
		fill(v.Index(0), path, names)
	case reflect.Map:
		v.Set(reflect.MakeMap(v.Type()))
		val := reflect.New(v.Type().Elem()).Elem()
		fill(val, path, names)
		v.SetMapIndex(reflect.ValueOf("x").Convert(v.Type().Key()), val)
	case reflect.Struct:
		for i := range v.NumField() {
			f := v.Type().Field(i)
			name, _, _ := strings.Cut(f.Tag.Get("json"), ",")
			if !f.IsExported() || name == "-" {
				continue
			}
			if name == "" {
				name = strings.ToLower(f.Name)
			}
			if path != "" {
				name = path + "." + name
			}
			fill(v.Field(i), name, names)
		}
	}
}
