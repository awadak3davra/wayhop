package server

import (
	"context"
	"net/http"
	"net/http/httptest"
	"reflect"
	"strings"
	"testing"

	"wayhop/internal/model"
)

func TestGroupBackupAddresses(t *testing.T) {
	builtin := []string{"www.gstatic.com:80", "1.1.1.1:443"}
	for what, c := range map[string]struct {
		test *model.Health
		want []string
	}{
		"no settings":                 {nil, builtin},
		"the default address":         {&model.Health{URL: model.DefaultHealthURL, Interval: 60}, builtin},
		"its own address":             {&model.Health{URL: "https://bank.example/ok"}, nil},
		"its own address and backups": {&model.Health{URL: "https://bank.example/ok", Backup: []string{"http://b.example", "https://bank.example/other", "http://b.example/x"}}, []string{"b.example:80"}},
	} {
		p := awg31Profile()
		p.Groups[0].Test = c.test
		if b := unitBackups(p.Groups[0]); !reflect.DeepEqual(b, c.want) {
			t.Errorf("%s: %v, want %v", what, b, c.want)
		}
	}
}

func TestGroupBackupAddressIsChecked(t *testing.T) {
	s, _, _ := authTestServer(t)
	p := awg31Profile()
	for i := range p.Endpoints {
		if err := s.store.UpsertEndpoint(p.Endpoints[i]); err != nil {
			t.Fatal(err)
		}
	}
	post := func(backups string) *httptest.ResponseRecorder {
		w := httptest.NewRecorder()
		s.handleUpsertGroup(w, httptest.NewRequest(http.MethodPost, "/api/groups", strings.NewReader(
			`{"id":"g","name":"G","type":"urltest","members":["ca","nl1"],"test":{"url":"http://a.example/","backup_urls":[`+backups+`]}}`)))
		return w
	}
	for body, want := range map[string]int{
		`"http://b.example/","https://c.example/"`: http.StatusOK,
		`"b.example"`:             http.StatusBadRequest,
		`"http://b.example/", ""`: http.StatusBadRequest,
		`"http://1.example/","http://2.example/","http://3.example/","http://4.example/"`: http.StatusBadRequest,
	} {
		if w := post(body); w.Code != want {
			t.Errorf("%s: %d, want %d: %s", body, w.Code, want, w.Body)
		}
	}
}

// The check address answers through nobody: the table stays on the member it holds, which a backup
// address shows to be working. A member that answers neither is left as before.
func TestSilentCheckAddressDoesNotMoveTheGroup(t *testing.T) {
	profile := awg31Profile()
	tables := &fakeTables{up: map[string]bool{"awg1": true, "nwg1": true, "nwg4": true, "nwg5": true}}
	s, plan := appliedFailoverServer(t, profile, profile, tables)
	keeneticPlane(s)
	table := egressTable(t, plan, "grp-awg31")
	tables.show = map[bool]string{false: keeneticTableDump(itoa(table))}
	s.monitor = healthWith(t, []string{"ca", "nl1", "nl4", "nl5"}, "spare")
	silent := map[string]int{"awg1": -1, "nwg1": -1, "nwg4": -1, "nwg5": -1}
	tables.probes = handshakes("cp.cloudflare.com:80", silent)
	for k, v := range handshakes("www.gstatic.com:80", map[string]int{"awg1": 40, "nwg1": 41, "nwg4": 42, "nwg5": 43}) {
		tables.probes[k] = v
	}
	for range 5 {
		s.listFailoverTick(context.Background())
	}
	if len(tables.writes) != 0 {
		t.Fatalf("a silent check address moved the group: %v", tables.writes)
	}
	for k, v := range handshakes("www.gstatic.com:80", map[string]int{"awg1": -1}) {
		tables.probes[k] = v
	}
	for range 3 { // the group's failed checks before switching
		s.listFailoverTick(context.Background())
	}
	if want := []string{"v4 nwg1 " + itoa(table)}; !reflect.DeepEqual(tables.writes, want) {
		t.Fatalf("a member that answers nothing: writes %v, want %v", tables.writes, want)
	}
}
