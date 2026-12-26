// Package ndmrci reaches NDM, KeeneticOS's configuration daemon, through the RCI the router serves to
// itself, for when `ndmc` cannot. On recent KeeneticOS an `ndmc` started from the Entware environment
// can fail before it reaches NDM: "ndmc: system failed [0xcffd0060]" up to "[0xcffd0063]", then
// "initialization failure" or "Cli::Main: failed to initialize" (public issue #1 on a KN-3812, and
// other Entware projects on 4.3 and 5.x). The RCI NDM listens on at 127.0.0.1:79 keeps answering, and
// it took no login from the router itself on a live KeeneticOS 5.2.1 (2026-12-17). Other projects report
// HTTP 403 there from 5.1.9 on and HTTP 401 on 5.2, where a program needs an access token, while ndmc
// keeps working without one: see ErrDenied.
//
// The package is a leaf: the readers that parse ndmc's text (platform, netvpn, keenetic, server) all
// import it, so it imports none of them.
package ndmrci

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"regexp"
	"strings"
	"sync"
	"time"
)

// ParseURL is NDM's command endpoint on the router itself.
const ParseURL = "http://127.0.0.1:79/rci/parse"

// ErrRefused is an answer in which NDM refused the command (a status entry of "error").
var ErrRefused = errors.New("NDM refused the command")

// ErrDenied is a router that answers its local RCI only with an access token (HTTP 401 or 403). NDM did
// not see the command.
var ErrDenied = errors.New("ndmrci: the router's local RCI wants an access token")

// deniedFor is how long a refusal is taken at its word: every further request without a token is one more
// warning in the router's log, and 5.2 is reported to answer them by closing the RCI to every program.
const deniedFor = 10 * time.Minute

var denied sync.Map // url -> time.Time of the refusal

// ndmc's own line, with its "ndmc:" in front. NDM reports a failed system call of its own in the same
// words ("<ident>: system failed [0x...]"), and that is an answer to a command it did receive: read
// as a failure to start, the command was sent a second time through the RCI.
var systemFailedRe = regexp.MustCompile(`ndmc: system failed \[(0x[0-9a-fA-F]{1,8})\]`)

// StartFailure reports whether ndmc's output is its own start-up failure rather than NDM's answer,
// with the firmware's hex code when it printed one ("" when it printed only "initialization
// failure"). Only the code is meant to leave the caller: the rest of the output is not shown.
func StartFailure(output string) (code string, ok bool) {
	if m := systemFailedRe.FindStringSubmatch(output); m != nil {
		return strings.ToLower(m[1]), true
	}
	lower := strings.ToLower(output)
	if strings.Contains(lower, "ndmc: initialization failure") || strings.Contains(lower, "cli::main: failed to initialize") {
		return "", true
	}
	return "", false
}

// client never goes through a proxy: the endpoint is the router's own loopback.
var client = &http.Client{Transport: &http.Transport{Proxy: nil, DisableKeepAlives: true}}

// Parse sends one NDM command to url as {"parse": command} and returns the answer, at most limit
// bytes. A longer answer, a non-200 status or no answer at all is an error; NDM's own refusal is not
// (it is a 200 with a status entry of "error", which Text reports).
func Parse(ctx context.Context, url, command string, limit int) ([]byte, error) {
	if ctx == nil || limit <= 0 {
		return nil, errors.New("ndmrci: invalid request")
	}
	if at, ok := denied.Load(url); ok && time.Since(at.(time.Time)) < deniedFor {
		return nil, ErrDenied
	}
	body, err := json.Marshal(map[string]string{"parse": command})
	if err != nil {
		return nil, err
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, url, bytes.NewReader(body))
	if err != nil {
		return nil, err
	}
	req.Header.Set("Content-Type", "application/json")
	resp, err := client.Do(req)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()
	if resp.StatusCode == http.StatusUnauthorized || resp.StatusCode == http.StatusForbidden {
		denied.Store(url, time.Now())
		return nil, ErrDenied
	}
	if resp.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("ndmrci: HTTP %d", resp.StatusCode)
	}
	raw, err := io.ReadAll(io.LimitReader(resp.Body, int64(limit)+1))
	if err != nil {
		return nil, err
	}
	if len(raw) > limit {
		return nil, errors.New("ndmrci: answer exceeds its limit")
	}
	return raw, nil
}

// Text renders an RCI answer in the layout ndmc prints, so the readers written against ndmc's text
// read it unchanged:
//
//   - `show running-config` answers {"message": [lines], "prompt": ...}: the lines are the
//     configuration ndmc prints with one difference, checked on a live router: a renamed interface is
//     named by its system name (`role inet for GigabitEthernet1`, `ip route ... GigabitEthernet1
//     auto`) where ndmc prints the alias (`ISP`), 23 of 1739 lines there. aliasInterfaces puts the
//     aliases back, so the text reads as ndmc's.
//   - Everything else is a tree. Each object's keys are right-aligned on one colon column, and a
//     nested object or list sits right of its parent's column (netvpn.ParseNDMInterfaceStatus tells
//     an interface's own keys from a sub-block's by that column). Keys keep NDM's order, so "the
//     first occurrence wins" readers still meet an interface's own fields before its peers'.
//   - An object of named objects (`policy`, `interface`, a switch's `port`) is printed the way ndmc
//     prints those collections: one `key, name = <name>[, description = <text>]:` header per entry
//     (keenetic.ParsePolicies reads the policy name and description from that header).
//
// refused is true when NDM answered with a status entry of "error"; the text is still returned, so
// a caller that judges a command's answer itself (the native-apply path) sees the same text ndmc
// would have printed.
func Text(raw []byte) (text string, refused bool, err error) {
	root, err := decode(raw)
	if err != nil {
		return "", false, err
	}
	refused = hasErrorStatus(root)
	// The answer to `show running-config` also carries NDM's "prompt"; the lines are what counts.
	if root.kind == kindObject {
		if m := root.field("message"); m != nil {
			if lines, ok := m.scalarItems(); ok {
				return strings.Join(aliasInterfaces(lines), "\n") + "\n", refused, nil
			}
		}
	}
	var b strings.Builder
	switch root.kind {
	case kindObject:
		renderObject(&b, root, 0, 0)
	case kindArray:
		for _, item := range root.items {
			if item.kind == kindObject {
				renderObject(&b, item, 0, 0)
			} else {
				b.WriteString(item.scalar + "\n")
			}
		}
	default:
		b.WriteString(root.scalar + "\n")
	}
	return b.String(), refused, nil
}

var configToken = regexp.MustCompile(`\S+`)

// aliasInterfaces rewrites a running-config that came through the RCI so that it reads as ndmc prints
// it. The RCI names a renamed interface by its system name on every line; ndmc prints the alias
// everywhere but the interface's own top-level `interface <system name>` header. WayHop's routes are
// written and looked for by the alias (`ip route <server> 255.255.255.255 ISP auto !wr_bypass`): read
// through the RCI as `... GigabitEthernet1 auto ...`, a route just written was not found, the Apply
// failed its own read-back and took its routes down again, and a route due for removal looked absent.
//
// The aliases are in the configuration itself: the `rename <alias>` line of each top-level
// `interface <system name>` section. Checked on both transports' answers from one live router
// (KeeneticOS 5.2.1, 1739 lines): after this they differ only in the order of two `filter assign` lines.
func aliasInterfaces(lines []string) []string {
	topLevel := func(line string) bool { return line != "" && line[0] != ' ' && line[0] != '\t' }
	alias := map[string]string{}
	section := ""
	for _, line := range lines {
		f := strings.Fields(line)
		if line == "" || topLevel(line) {
			section = ""
			if len(f) == 2 && f[0] == "interface" {
				section = f[1]
			}
			continue
		}
		if section != "" && len(f) == 2 && f[0] == "rename" {
			alias[section] = f[1]
		}
	}
	if len(alias) == 0 {
		return lines
	}
	out := make([]string, len(lines))
	for i, line := range lines {
		if topLevel(line) && strings.HasPrefix(line, "interface ") {
			out[i] = line
			continue
		}
		out[i] = configToken.ReplaceAllStringFunc(line, func(tok string) string {
			if a, ok := alias[tok]; ok {
				return a
			}
			return tok
		})
	}
	return out
}

type kind int

const (
	kindScalar kind = iota
	kindObject
	kindArray
)

// node is a JSON value with its object keys in document order, which encoding/json's maps lose.
type node struct {
	kind   kind
	scalar string
	keys   []string
	vals   []*node
	items  []*node
}

func (n *node) scalarItems() ([]string, bool) {
	if n.kind != kindArray {
		return nil, false
	}
	out := make([]string, 0, len(n.items))
	for _, item := range n.items {
		if item.kind != kindScalar {
			return nil, false
		}
		out = append(out, item.scalar)
	}
	return out, true
}

func (n *node) field(key string) *node {
	for i, k := range n.keys {
		if k == key {
			return n.vals[i]
		}
	}
	return nil
}

// named reports whether an object is a collection of named objects: non-empty, every value an object.
func (n *node) named() bool {
	if n.kind != kindObject || len(n.vals) == 0 {
		return false
	}
	for _, v := range n.vals {
		if v.kind != kindObject {
			return false
		}
	}
	return true
}

func decode(raw []byte) (*node, error) {
	dec := json.NewDecoder(bytes.NewReader(raw))
	dec.UseNumber()
	n, err := decodeValue(dec, 0)
	if err != nil {
		return nil, err
	}
	if _, err := dec.Token(); err != io.EOF {
		return nil, errors.New("ndmrci: trailing data after the answer")
	}
	return n, nil
}

const maxDepth = 64

func decodeValue(dec *json.Decoder, depth int) (*node, error) {
	if depth > maxDepth {
		return nil, errors.New("ndmrci: answer nested too deep")
	}
	tok, err := dec.Token()
	if err != nil {
		return nil, err
	}
	switch t := tok.(type) {
	case json.Delim:
		switch t {
		case '{':
			n := &node{kind: kindObject}
			for dec.More() {
				keyTok, err := dec.Token()
				if err != nil {
					return nil, err
				}
				key, ok := keyTok.(string)
				if !ok {
					return nil, errors.New("ndmrci: object key is not a string")
				}
				val, err := decodeValue(dec, depth+1)
				if err != nil {
					return nil, err
				}
				n.keys = append(n.keys, key)
				n.vals = append(n.vals, val)
			}
			_, err := dec.Token() // '}'
			return n, err
		case '[':
			n := &node{kind: kindArray}
			for dec.More() {
				item, err := decodeValue(dec, depth+1)
				if err != nil {
					return nil, err
				}
				n.items = append(n.items, item)
			}
			_, err := dec.Token() // ']'
			return n, err
		}
		return nil, errors.New("ndmrci: unexpected delimiter")
	case string:
		return &node{scalar: t}, nil
	case json.Number:
		return &node{scalar: t.String()}, nil
	case bool:
		if t {
			return &node{scalar: "true"}, nil
		}
		return &node{scalar: "false"}, nil
	case nil:
		return &node{}, nil
	}
	return nil, errors.New("ndmrci: unexpected token")
}

// hasErrorStatus reads NDM's verdict on the command: an entry of "error" in the answer's own
// "status" list ({"prompt": ..., "status": [{"status": "error", "code": ..., "message": ...}]}); a
// batch answers with one such object per command, bare or under "parse".
//
// Only the verdict counts. The data of an answer is a tree of the router's own objects, and those
// have fields called "status" too (every WireGuard interface in `show interface` has one): walked to
// the bottom, one of them reading "error" made a good answer a refusal, so every read of that table
// through the RCI failed for as long as an unrelated interface stayed in that state.
func hasErrorStatus(root *node) bool {
	isError := func(n *node) bool { return n != nil && n.kind == kindScalar && strings.EqualFold(n.scalar, "error") }
	verdict := func(obj *node) bool {
		st := obj.field("status")
		if st == nil {
			return false
		}
		if isError(st) {
			return true
		}
		for _, entry := range st.items {
			if isError(entry) || (entry.kind == kindObject && isError(entry.field("status"))) {
				return true
			}
		}
		return false
	}
	switch root.kind {
	case kindObject:
		return verdict(root)
	case kindArray:
		for _, item := range root.items {
			if item.kind != kindObject {
				continue
			}
			if verdict(item) {
				return true
			}
			if p := item.field("parse"); p != nil && p.kind == kindObject && verdict(p) {
				return true
			}
		}
	}
	return false
}

func keyWidth(n *node) int {
	w := 0
	for _, k := range n.keys {
		w = max(w, len(k))
	}
	return w
}

// renderObject prints n's keys right-aligned on one colon column, which sits past indent and is at
// least minWidth wide; whatever is nested under a key starts right of that column. The entries of one
// named collection share a width, so every interface's own `interface-name:` sits on one column.
func renderObject(b *strings.Builder, n *node, indent, minWidth int) {
	col := indent + max(keyWidth(n), minWidth) // the colon's column
	child := col + 2
	for i, k := range n.keys {
		v := n.vals[i]
		pad := strings.Repeat(" ", max(col-len(k), 0))
		switch {
		case v.kind == kindScalar:
			fmt.Fprintf(b, "%s%s: %s\n", pad, k, v.scalar)
		case v.named():
			width := 0
			for _, entry := range v.vals {
				width = max(width, keyWidth(entry))
			}
			for j, name := range v.keys {
				entry := v.vals[j]
				// ndmc's own headers: `Interface, name = "Wireguard0":` for interfaces (the header
				// netvpn.ParseNDMInterfaceStatus starts a block on), `policy, name = Policy0,
				// description = Bypass:` and the like for the rest.
				header := k + ", name = " + name
				if k == "interface" {
					header = `Interface, name = "` + name + `"`
				} else if d := entry.field("description"); d != nil && d.kind == kindScalar && d.scalar != "" {
					header += ", description = " + d.scalar
				}
				fmt.Fprintf(b, "%s%s:\n", pad, header)
				renderObject(b, entry, child, width)
			}
		case v.kind == kindObject:
			fmt.Fprintf(b, "%s%s:\n", pad, k)
			renderObject(b, v, child, 0)
		default: // array
			if items, ok := v.scalarItems(); ok {
				for _, item := range items {
					fmt.Fprintf(b, "%s%s: %s\n", pad, k, item)
				}
				if len(items) == 0 {
					fmt.Fprintf(b, "%s%s:\n", pad, k)
				}
				continue
			}
			for _, item := range v.items {
				fmt.Fprintf(b, "%s%s:\n", pad, k)
				if item.kind == kindObject {
					renderObject(b, item, child, 0)
				} else {
					fmt.Fprintf(b, "%s%s\n", strings.Repeat(" ", child), item.scalar)
				}
			}
		}
	}
}
