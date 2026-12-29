package initserver

import (
	"strings"
	"testing"
)

// A provisioned sing-box logs warnings only: with no log block it logs at trace, and its info lines
// alone are a journal of every user's destinations. What writes the service's unit writes the fragment,
// so it is there whichever protocol ran last.
func TestScriptSingboxLogsWarningsOnly(t *testing.T) {
	const frag = `cat > /etc/sing-box/conf.d/wr-log.json <<'WRLOG'
{"log":{"level":"warn","timestamp":true}}
WRLOG`
	for _, proto := range []string{ProtoReality, ProtoShadowsocks} {
		s := BuildScript([]string{proto}, "198.51.100.9")
		if !strings.Contains(s, frag) {
			t.Errorf("%s: the script does not write the warn-level log fragment", proto)
		}
	}
	if etc, _ := runInstaller(t, []string{ProtoReality}, "", "1.14.3"); !strings.Contains((&testServer{etc: etc}).read(t, "sing-box/conf.d/wr-log.json"), `"level":"warn"`) {
		t.Error("no log fragment on a server with Reality alone")
	}
}
