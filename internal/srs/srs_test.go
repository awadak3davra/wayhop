package srs

import (
	"bufio"
	"bytes"
	"compress/zlib"
	"encoding/binary"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"reflect"
	"sort"
	"strconv"
	"strings"
	"testing"
)

// testdata holds real rule-sets as published (the public tree leaves out geoip-ru and ru-bundle,
// see publish/scrub-rules.json (development repository); the test reads whatever pairs are present): itdoginfo twitter v3, SagerNet geoip-ru and
// geosite-netflix v1, legiz-ru ru-bundle and discord-voice-ip-list v1, vernette telegram-voice-chats
// v2) and synthetic ones compiled by sing-box itself (syn-v1..3 by 1.12.17, syn-v4/5 by 1.14.9,
// syn-adguard by 1.14.9's `rule-set convert --type adguard`). Each <name>.json beside a <name>.srs is
// `sing-box rule-set decompile` of it (1.12.17 and 1.14.9 print the same); Decode must say the same.

func TestGoldenAgainstSingBoxDecompile(t *testing.T) {
	files, err := filepath.Glob("testdata/*.srs")
	if err != nil || len(files) == 0 {
		t.Fatalf("no testdata: %v", err)
	}
	for _, f := range files {
		golden := strings.TrimSuffix(f, ".srs") + ".json"
		if _, err := os.Stat(golden); err != nil {
			continue
		}
		t.Run(filepath.Base(f), func(t *testing.T) {
			rs := decodeFile(t, f)
			var want struct {
				Version uint8             `json:"version"`
				Rules   []json.RawMessage `json:"rules"`
			}
			raw, err := os.ReadFile(golden)
			if err != nil {
				t.Fatal(err)
			}
			if err := json.Unmarshal(raw, &want); err != nil {
				t.Fatal(err)
			}
			if rs.Version != want.Version {
				t.Fatalf("version %d, decompile says %d", rs.Version, want.Version)
			}
			if len(rs.Rules) != len(want.Rules) {
				t.Fatalf("%d rules, decompile has %d", len(rs.Rules), len(want.Rules))
			}
			for i := range rs.Rules {
				compareRule(t, filepath.Base(f)+"#"+strconv.Itoa(i), rs.Rules[i], want.Rules[i])
			}
		})
	}
}

// compareRule checks one decoded rule against decompile's JSON of it.
func compareRule(t *testing.T, where string, got Rule, wantRaw json.RawMessage) {
	t.Helper()
	var want map[string]json.RawMessage
	if err := json.Unmarshal(wantRaw, &want); err != nil {
		t.Fatalf("%s: %v", where, err)
	}
	keys := map[string]bool{}
	if got.Invert {
		keys["invert"] = true
	}
	if got.Logical {
		keys["type"], keys["mode"] = true, true
		if len(got.Rules) > 0 {
			keys["rules"] = true
		}
		var typ, mode string
		_ = json.Unmarshal(want["type"], &typ)
		_ = json.Unmarshal(want["mode"], &mode)
		if typ != "logical" || mode != got.Mode {
			t.Errorf("%s: logical %q, decompile says type %q mode %q", where, got.Mode, typ, mode)
		}
		var subs []json.RawMessage
		_ = json.Unmarshal(want["rules"], &subs)
		if len(subs) != len(got.Rules) {
			t.Fatalf("%s: %d sub-rules, decompile has %d", where, len(got.Rules), len(subs))
		}
		for i := range subs {
			compareRule(t, where+"/"+strconv.Itoa(i), got.Rules[i], subs[i])
		}
	} else {
		for k, v := range map[string][]string{"domain": got.Domain, "domain_suffix": got.DomainSuffix, "ip_cidr": got.IPCIDR} {
			if len(v) > 0 {
				keys[k] = true
			}
			w := listable(want[k])
			g := append([]string(nil), v...)
			sort.Strings(g)
			sort.Strings(w)
			if !reflect.DeepEqual(g, w) && (len(g) > 0 || len(w) > 0) {
				t.Errorf("%s: %s differs:\n got  %d %v\n want %d %v", where, k, len(g), head(g), len(w), head(w))
			}
		}
		for _, k := range got.Others {
			keys[k] = true
		}
	}
	for k := range want {
		if !keys[k] {
			t.Errorf("%s: decompile has %q, Decode does not name it", where, k)
		}
	}
	for k := range keys {
		if _, ok := want[k]; !ok {
			t.Errorf("%s: Decode names %q, decompile has no such key", where, k)
		}
	}
}

func head(s []string) []string {
	if len(s) > 8 {
		return s[:8]
	}
	return s
}

func listable(raw json.RawMessage) []string {
	if len(raw) == 0 {
		return nil
	}
	var list []string
	if json.Unmarshal(raw, &list) == nil {
		return list
	}
	var s string
	if json.Unmarshal(raw, &s) == nil {
		return []string{s}
	}
	return nil
}

func decodeFile(t *testing.T, path string) *RuleSet {
	t.Helper()
	f, err := os.Open(path)
	if err != nil {
		t.Fatal(err)
	}
	defer f.Close()
	rs, err := Decode(bufio.NewReader(f))
	if err != nil {
		t.Fatalf("%s: %v", path, err)
	}
	return rs
}

// The itdoginfo text list the twitter rule-set is built from: every line is a domain_suffix.
func TestTwitterMatchesItsTextSource(t *testing.T) {
	rs := decodeFile(t, "testdata/twitter.srs")
	raw, err := os.ReadFile("testdata/twitter.lst")
	if err != nil {
		t.Fatal(err)
	}
	var want []string
	for _, l := range strings.Split(string(raw), "\n") {
		if l = strings.TrimSpace(l); l != "" {
			want = append(want, l)
		}
	}
	var got []string
	for _, r := range rs.Rules {
		got = append(got, r.DomainSuffix...)
		got = append(got, r.Domain...)
	}
	sort.Strings(want)
	sort.Strings(got)
	if !reflect.DeepEqual(got, want) {
		t.Fatalf("names differ from twitter.lst:\n got  %v\n want %v", got, want)
	}
}

func TestAdGuardIsNamedNotDropped(t *testing.T) {
	// convert makes an AdGuard list with an exception (@@) a logical rule around two AdGuard rules.
	rs := decodeFile(t, "testdata/syn-adguard.srs")
	var named int
	var walk func([]Rule)
	walk = func(rules []Rule) {
		for _, r := range rules {
			walk(r.Rules)
			if reflect.DeepEqual(r.Others, []string{"adguard_domain"}) {
				named++
			}
		}
	}
	walk(rs.Rules)
	if named == 0 {
		t.Fatalf("rules %+v: no rule names adguard_domain", rs.Rules)
	}
}

func TestVersionAndMagic(t *testing.T) {
	good, err := os.ReadFile("testdata/syn-v3.srs")
	if err != nil {
		t.Fatal(err)
	}
	next := append([]byte(nil), good...)
	next[3] = MaxVersion + 1
	if _, err := Decode(bytes.NewReader(next)); !errors.Is(err, ErrUnknownVersion) {
		t.Fatalf("version %d: err %v, want ErrUnknownVersion", MaxVersion+1, err)
	}
	for _, in := range [][]byte{nil, []byte("SR"), []byte("{\"version\":1}"), []byte("XRS\x01")} {
		if _, err := Decode(bytes.NewReader(in)); !errors.Is(err, ErrNotSRS) {
			t.Errorf("%q: err %v, want ErrNotSRS", in, err)
		}
	}
	// Cut anywhere, the input is refused, or (cut inside the zlib trailer, after the last rule) read
	// whole.
	whole, err := Decode(bytes.NewReader(good))
	if err != nil {
		t.Fatal(err)
	}
	for n := 4; n < len(good); n++ {
		if rs, err := Decode(bytes.NewReader(good[:n])); err == nil && !reflect.DeepEqual(rs, whole) {
			t.Fatalf("truncated at %d of %d: no error and a different rule-set", n, len(good))
		}
	}
}

// srsOf builds a rule-set around a raw (uncompressed) body.
func srsOf(version byte, body []byte) []byte {
	var b bytes.Buffer
	b.WriteString("SRS")
	b.WriteByte(version)
	zw := zlib.NewWriter(&b)
	_, _ = zw.Write(body)
	_ = zw.Close()
	return b.Bytes()
}

func uv(v uint64) []byte { return binary.AppendUvarint(nil, v) }

func TestHostileInputIsBounded(t *testing.T) {
	cat := func(parts ...[]byte) []byte { return bytes.Join(parts, nil) }
	cases := map[string][]byte{
		// A count no data backs.
		"huge rule count":  uv(1 << 62),
		"huge string list": cat(uv(1), []byte{0, itemDomainKeyword}, uv(1<<62)),
		"huge string":      cat(uv(1), []byte{0, itemDomainKeyword}, uv(1), uv(1<<40)),
		"huge u64 slice":   cat(uv(1), []byte{0, itemDomain, 0}, uv(1<<60)),
		"huge port list":   cat(uv(1), []byte{0, itemPort}, uv(1<<63)),
		"huge ip set":      cat(uv(1), []byte{0, itemIPCIDR, 1, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff}),
		"bad ip set ver":   cat(uv(1), []byte{0, itemIPCIDR, 2}),
		"bad addr len":     cat(uv(1), []byte{0, itemIPCIDR, 1, 0, 0, 0, 0, 0, 0, 0, 1}, uv(5)),
		"mixed family":     cat(uv(1), []byte{0, itemIPCIDR, 1, 0, 0, 0, 0, 0, 0, 0, 1, 4, 1, 2, 3, 4, 16}, make([]byte, 16)),
		"reversed range":   cat(uv(1), []byte{0, itemIPCIDR, 1, 0, 0, 0, 0, 0, 0, 0, 1, 4, 1, 2, 3, 4, 4, 1, 2, 3, 3}),
		"unknown item":     cat(uv(1), []byte{0, 200}),
		"unknown rule":     cat(uv(1), []byte{7}),
		"unknown mode":     cat(uv(1), []byte{1, 9}),
		"deep logical":     cat(uv(1), bytes.Repeat([]byte{1, 0, 1}, 200)),
		"empty trie":       cat(uv(1), []byte{0, itemDomain, 0}, uv(0), uv(0), uv(0), []byte{0xff, 0}),
		"trie no labels":   cat(uv(1), []byte{0, itemDomain, 0}, uv(0), uv(1), u64be(0b10), uv(0), []byte{0xff, 0}),
	}
	for name, body := range cases {
		if _, err := Decode(bytes.NewReader(srsOf(3, body))); err == nil {
			t.Errorf("%s: no error", name)
		}
	}
	// A zlib bomb: a million zero bytes, cut at a tenth.
	if _, err := DecodeLimits(bytes.NewReader(srsOf(3, cat(uv(1), []byte{0, itemDomainKeyword}, uv(1), uv(1<<20), make([]byte, 1<<20)))),
		Limits{MaxDecompressed: 100 << 10}); !errors.Is(err, ErrTooLarge) {
		t.Errorf("bomb: err %v, want ErrTooLarge", err)
	}
	// One range that is the whole IPv6 space minus one address takes 128 prefixes; a budget of 10 refuses it.
	v6 := cat(uv(1), []byte{0, itemIPCIDR, 1, 0, 0, 0, 0, 0, 0, 0, 1, 16}, make([]byte, 15), []byte{1}, []byte{16}, bytes.Repeat([]byte{0xff}, 16), []byte{0xff, 0})
	rs, err := Decode(bytes.NewReader(srsOf(3, v6)))
	if err != nil || len(rs.Rules[0].IPCIDR) != 128 {
		t.Fatalf("::1-ffff..: err %v, %d prefixes, want 128", err, len(rs.Rules))
	}
	if _, err := DecodeLimits(bytes.NewReader(srsOf(3, v6)), Limits{MaxPrefixes: 10}); !errors.Is(err, ErrTooLarge) {
		t.Fatalf("prefix budget: err %v, want ErrTooLarge", err)
	}
}

func u64be(v uint64) []byte { return binary.BigEndian.AppendUint64(nil, v) }

func FuzzDecode(f *testing.F) {
	files, _ := filepath.Glob("testdata/*.srs")
	for _, p := range files {
		if b, err := os.ReadFile(p); err == nil && len(b) < 4096 {
			f.Add(b)
		}
	}
	f.Add(srsOf(1, []byte{1, 0, 2, 0, 0, 0xff, 0}))
	f.Fuzz(func(t *testing.T, in []byte) {
		lim := Limits{MaxDecompressed: 1 << 20, MaxNameBytes: 1 << 20, MaxPrefixes: 1 << 14}
		_, _ = DecodeLimits(bytes.NewReader(in), lim)
		// The fuzzer mutates the compressed bytes; mutate the body too.
		if len(in) > 0 {
			_, _ = DecodeLimits(bytes.NewReader(srsOf(in[0]%6, in[1:])), lim)
		}
	})
}
