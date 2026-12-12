package server

import (
	"bytes"
	"compress/gzip"
	"crypto/sha256"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"testing"

	"wayhop/internal/pbr"
)

// writeGz writes raw gzip-compressed to a new file and returns its path.
func writeGz(t *testing.T, raw []byte) string {
	t.Helper()
	var buf bytes.Buffer
	zw := gzip.NewWriter(&buf)
	if _, err := zw.Write(raw); err != nil {
		t.Fatal(err)
	}
	if err := zw.Close(); err != nil {
		t.Fatal(err)
	}
	path := filepath.Join(t.TempDir(), remoteListsFile)
	if err := os.WriteFile(path, buf.Bytes(), 0o600); err != nil {
		t.Fatal(err)
	}
	return path
}

// syntheticRemoteLists builds a copy as persistRemoteLists writes it (json.Marshal, the on-disk
// format of earlier builds too): lists lists of n prefixes each.
func syntheticRemoteLists(t *testing.T, lists, n int) []byte {
	t.Helper()
	doc := remoteListsDoc{Schema: remotePersistSchema}
	for l := 0; l < lists; l++ {
		set := pbr.RemoteSet{Source: fmt.Sprintf("https://example.test/%d.srs", l), Domains: []string{fmt.Sprintf("list%d.example", l)}}
		for i := 0; i < n; i++ {
			set.CIDRs = append(set.CIDRs, fmt.Sprintf("10.%d.%d.0/24", (i>>8)&0xff, i&0xff))
		}
		doc.Lists = append(doc.Lists, remoteListCopy{ID: fmt.Sprintf("l%d", l), Set: set})
	}
	raw, err := json.Marshal(doc)
	if err != nil {
		t.Fatal(err)
	}
	return raw
}

// A large copy under the bound is decoded as a stream and gives the same content and the same hash
// json.Unmarshal over the whole JSON gave, so a copy written by an earlier build is not rewritten.
func TestReadRemoteListsStreamsALargeCopy(t *testing.T) {
	raw := syntheticRemoteLists(t, 4, fastRemoteMaxCIDRs) // several lists at their prefix bound
	if len(raw) > remotePersistMax {
		t.Fatalf("fixture %d bytes exceeds the bound %d", len(raw), remotePersistMax)
	}
	sets, sum, _, ok := readRemoteLists(writeGz(t, raw))
	if !ok {
		t.Fatal("a copy under the bound was not read")
	}
	if sum != sha256.Sum256(raw) {
		t.Fatal("the hash differs from the hash of the JSON (the copy would be written again)")
	}
	if len(sets) != 4 || len(sets["l3"].CIDRs) != fastRemoteMaxCIDRs || sets["l2"].Source != "https://example.test/2.srs" {
		t.Fatalf("content not read back: %d lists, %d prefixes in l3", len(sets), len(sets["l3"].CIDRs))
	}
}

// A small copy from an earlier build, with a trailing newline, still loads.
func TestReadRemoteListsOldCopyLoads(t *testing.T) {
	raw := append(syntheticRemoteLists(t, 1, 3), '\n')
	sets, sum, _, ok := readRemoteLists(writeGz(t, raw))
	if !ok || len(sets["l0"].CIDRs) != 3 || sum != sha256.Sum256(raw) {
		t.Fatalf("old copy: ok=%v sets=%+v", ok, sets)
	}
}

// Over the bound (decompressed), or followed by anything but whitespace: refused without a panic,
// and nothing of it is loaded.
func TestReadRemoteListsRefusesOverBoundAndTrailingData(t *testing.T) {
	big := syntheticRemoteLists(t, 1, 0)
	// Pad one name to push the JSON just past the bound; it compresses to almost nothing on disk.
	var doc remoteListsDoc
	if err := json.Unmarshal(big, &doc); err != nil {
		t.Fatal(err)
	}
	doc.Lists[0].Set.Domains = []string{string(bytes.Repeat([]byte("a"), remotePersistMax))}
	raw, err := json.Marshal(doc)
	if err != nil {
		t.Fatal(err)
	}
	if sets, _, _, ok := readRemoteLists(writeGz(t, raw)); ok || sets != nil {
		t.Fatalf("a copy over the bound was read: ok=%v", ok)
	}

	trailing := append(syntheticRemoteLists(t, 1, 3), []byte(` {"schema":1}`)...)
	if sets, _, _, ok := readRemoteLists(writeGz(t, trailing)); ok || sets != nil {
		t.Fatal("a copy with data after the document was read")
	}
	if _, _, _, ok := readRemoteLists(writeGz(t, []byte(`{"schema":1,"lists":[`))); ok {
		t.Fatal("a truncated copy was read")
	}
}
