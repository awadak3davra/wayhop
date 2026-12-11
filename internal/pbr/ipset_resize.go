package pbr

import (
	"fmt"
	"slices"
	"sort"
	"strings"
)

// ipset_resize.go lets an Apply change a set's size.
//
// A static set is sized from its member count (staticSizing), so a remote feed that shrinks or grows
// across a power of two renders a `create` line whose maxelem differs from the live set. `ipset
// restore -!` ignores only an identical re-create, so that line failed the whole Apply with "set with
// the same name already exists" (parents' Keenetic 30.11: Antifilter 12532 -> 12149 prefixes, maxelem
// 32768 -> 16384). The live set cannot be destroyed while iptables rules reference it, so the stream
// builds such a set under a temporary name and swaps it in: the rules follow the name, and the old
// content, now under the temporary name, is destroyed.

// IpsetResizeTempPrefix names the temporary sets. Short, so the name stays within ipset's 31 bytes.
const IpsetResizeTempPrefix = "wh_rsz_"

// IpsetShape is what a set's re-create is compared on.
type IpsetShape struct {
	typ, family, maxelem, timeout string
}

// ParseIpsetHeaders reads `ipset list -t` output into the shape of every live set: type, family,
// maxelem and timeout, the parameters the kernel compares when a set is created again. hashsize is
// left out on purpose: the kernel grows it on its own, so the live value drifts from the created one.
func ParseIpsetHeaders(out string) map[string]IpsetShape {
	sets := map[string]IpsetShape{}
	name := ""
	var cur IpsetShape
	flush := func() {
		if name != "" {
			sets[name] = cur
		}
	}
	for _, line := range strings.Split(out, "\n") {
		line = strings.TrimSpace(line)
		switch {
		case strings.HasPrefix(line, "Name:"):
			flush()
			name = strings.TrimSpace(strings.TrimPrefix(line, "Name:"))
			cur = IpsetShape{}
		case strings.HasPrefix(line, "Type:"):
			cur.typ = strings.TrimSpace(strings.TrimPrefix(line, "Type:"))
		case strings.HasPrefix(line, "Header:"):
			cur.family, cur.maxelem, cur.timeout = shapeParams(strings.Fields(strings.TrimPrefix(line, "Header:")))
		}
	}
	flush()
	return sets
}

// shapeParams picks family, maxelem and timeout out of key-value tokens.
func shapeParams(f []string) (family, maxelem, timeout string) {
	maxelem = "65536" // ipset's default when a create line names none
	for i := 0; i+1 < len(f); i++ {
		switch f[i] {
		case "family":
			family = f[i+1]
		case "maxelem":
			maxelem = f[i+1]
		case "timeout":
			timeout = f[i+1]
		}
	}
	if family == "" {
		family = "inet"
	}
	return family, maxelem, timeout
}

// IpsetResizeRestore rewrites a restore stream so that every set whose live shape differs from the
// stream's create line in maxelem or timeout is built under a temporary name and swapped in. A set
// whose type or family differs cannot be swapped and is left alone (the restore reports it as before).
// It returns the stream and the temporary names, which the caller destroys beforehand in case an
// interrupted Apply left one behind.
func IpsetResizeRestore(stream string, live map[string]IpsetShape) (string, []string) {
	if len(live) == 0 {
		return stream, nil
	}
	// A temporary set left by an Apply stopped between swap and destroy holds the old content and is
	// referenced by nothing: name it for the caller to destroy, whatever this stream needs.
	var stale []string
	for name := range live {
		if strings.HasPrefix(name, IpsetResizeTempPrefix) {
			stale = append(stale, name)
		}
	}
	sort.Strings(stale)
	out, names := ipsetResizeRestore(stream, live)
	for _, n := range names {
		if !slices.Contains(stale, n) {
			stale = append(stale, n)
		}
	}
	return out, stale
}

func ipsetResizeRestore(stream string, live map[string]IpsetShape) (string, []string) {
	temp := map[string]string{}
	var order []string
	lines := strings.Split(stream, "\n")
	for _, line := range lines {
		f := strings.Fields(line)
		if len(f) < 3 || f[0] != "create" {
			continue
		}
		cur, ok := live[f[1]]
		if !ok || temp[f[1]] != "" {
			continue
		}
		family, maxelem, timeout := shapeParams(f[3:])
		if cur.typ != f[2] || cur.family != family {
			continue
		}
		if cur.maxelem == maxelem && cur.timeout == timeout {
			continue
		}
		temp[f[1]] = fmt.Sprintf("%s%d", IpsetResizeTempPrefix, len(order))
		order = append(order, f[1])
	}
	if len(order) == 0 {
		return stream, nil
	}
	var b strings.Builder
	for _, line := range lines {
		f := strings.Fields(line)
		if len(f) >= 2 && (f[0] == "create" || f[0] == "add") && temp[f[1]] != "" {
			line = strings.Join(append([]string{f[0], temp[f[1]]}, f[2:]...), " ")
		}
		b.WriteString(line)
		b.WriteString("\n")
	}
	out := strings.TrimRight(b.String(), "\n") + "\n"
	names := make([]string, 0, len(order))
	for _, set := range order {
		out += fmt.Sprintf("swap %s %s\ndestroy %s\n", set, temp[set], temp[set])
		names = append(names, temp[set])
	}
	return out, names
}
