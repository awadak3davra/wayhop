package generator

import (
	"slices"
	"testing"
)

func TestOverrideWritesNamesEverySettingThatWritesFiles(t *testing.T) {
	for text, want := range map[string][]string{
		``:                                  nil,
		`{"log":{"level":"debug"}}`:         nil,
		`{"log":{"output":"/etc/x"}}`:       {"log.output"},
		`{"log":{"output":null}}`:           nil,
		`{"dns":{"servers":[{"tag":"a"}]}}`: nil,
		`{"experimental":{"cache_file":{"enabled":true,"path":"/etc/x"},"clash_api":{"external_ui":"/etc/uci-defaults"}}}`: {"experimental.cache_file.path", "experimental.clash_api.external_ui"},
		`{"inbounds":[{"type":"mixed","tls":{"certificate_path":"/etc/c.pem","acme":{"data_directory":"/etc/x"}}}]}`:       {"inbounds.tls.acme.data_directory"},
		`{"prepend":{"outbounds":[{"type":"x","state_directory":"/etc/x"}]}}`:                                              {"outbounds.state_directory"},
		`{"prepend":{"outbounds":[{"type":"tor","tag":"t","executable_path":"/tmp/x","extra_args":["-c"]}]}}`:              {"outbounds.executable_path", "outbounds.extra_args"},
		`{"outbounds":[{"type":"tor","torrc":{"ClientTransportPlugin":"x exec /tmp/x"}}]}`:                                 {"outbounds.torrc"},
		`{"services":[{"type":"derp","config_path":"/etc/x"},{"type":"ccm","credential_path":"/etc/y"}]}`:                  {"services.config_path", "services.credential_path"},
		`{"endpoints":[{"type":"tailscale","taildrop_directory":"/etc/uci-defaults"}]}`:                                    {"endpoints.taildrop_directory"},
		`not json`: nil,
	} {
		if got := OverrideWrites(text); !slices.Equal(got, want) {
			t.Errorf("%s: %v, want %v", text, got, want)
		}
	}
}
