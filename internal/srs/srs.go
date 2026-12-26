// Package srs reads sing-box binary rule-sets (.srs) without the sing-box binary.
//
// The format is sing-box's common/srs (binary.go, ip_set.go, ip_cidr.go) with the domain matcher of
// sing's common/domain (matcher.go, set.go), as written by sing-box 1.8 through 1.14: rule-set
// versions 1 to 5. The layout:
//
//	"SRS" | version u8 | zlib( uvarint ruleCount | rule... )
//	rule      = 0x00 item... 0xFF invert(u8)                       (default)
//	          | 0x01 mode(u8: 0 and, 1 or) uvarint n rule... invert(u8)   (logical)
//	item      = type(u8) payload; the payload by type:
//	  strings   uvarint n, n × (uvarint len, bytes)
//	  u16s      uvarint n, n × u16 big endian; u8s: uvarint n, n bytes
//	  domain    succinct set: reserved u8, uvarint n leaves × u64 BE, uvarint n bitmap × u64 BE,
//	            uvarint n label bytes (a LOUDS trie of the reversed names)
//	  ip set    version u8 (1), u64 BE range count, ranges of (uvarint 4|16, from, uvarint 4|16, to)
//	  prefixes  uvarint n, n × (uvarint 4|16, address, bits u8)
//
// Decode returns what `sing-box rule-set decompile` would print, in the same terms: domain and
// domain_suffix as the matcher's Dump gives them, ip_cidr as the IP set's prefixes. Every other item a
// rule carries is named by its JSON key in Rule.Others, so a caller that cannot express it sees it.
// The AdGuard matcher, which decompile drops silently (its JSON key is "-"), is named
// "adguard_domain".
//
// The input is untrusted (a download): every length is checked against what the data can hold, the
// zlib stream and the output are bounded (Limits), and malformed input is an error, never a panic.
package srs

import (
	"bufio"
	"bytes"
	"compress/zlib"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"math/bits"
	"net/netip"
	"sort"
	"unicode/utf8"
)

// MaxVersion is the newest rule-set version this reader knows (sing-box 1.14's RuleSetVersion5).
const MaxVersion = 5

// ErrUnknownVersion is returned for a rule-set newer than MaxVersion: a caller may hand it to a
// sing-box binary that knows it.
var ErrUnknownVersion = errors.New("srs: unknown rule-set version")

// ErrNotSRS is returned when the input does not start with the SRS magic.
var ErrNotSRS = errors.New("srs: not a sing-box binary rule-set")

// ErrTooLarge is returned when the input or its output passes a Limits bound.
var ErrTooLarge = errors.New("srs: rule-set too large")

// Limits bounds what one Decode may cost. A zero field takes the default.
type Limits struct {
	// MaxDecompressed bounds the zlib stream's output (default 64 MiB).
	MaxDecompressed int64
	// MaxNameBytes bounds the bytes of all names produced from domain matchers (default 64 MiB).
	MaxNameBytes int64
	// MaxPrefixes bounds the prefixes produced from IP sets and prefix lists (default 4 Mi).
	MaxPrefixes int
	// MaxNames bounds the number of those names (default 4 Mi): three bytes of a name cost some 60.
	MaxNames int
	// MaxRules bounds the rules, those inside logical ones included (default 64 Ki). An empty rule is
	// three bytes that compress to nothing: a 9 KB file held three million, 1.3 GB of heap.
	MaxRules int
	// MaxString bounds one string item (default 1 MiB).
	MaxString int
	// Shape reads which matchers each rule has, not what they hold: Domain and IPCIDR then have one
	// placeholder entry at most, and a set of any size takes no memory.
	Shape bool
}

func (l Limits) withDefaults() Limits {
	if l.MaxDecompressed <= 0 {
		l.MaxDecompressed = 64 << 20
	}
	if l.MaxNameBytes <= 0 {
		l.MaxNameBytes = 64 << 20
	}
	if l.MaxPrefixes <= 0 {
		l.MaxPrefixes = 4 << 20
	}
	if l.MaxNames <= 0 {
		l.MaxNames = 4 << 20
	}
	if l.MaxRules <= 0 {
		l.MaxRules = 64 << 10
	}
	if l.MaxString <= 0 {
		l.MaxString = 1 << 20
	}
	return l
}

// RuleSet is a decoded rule-set.
type RuleSet struct {
	Version uint8
	Rules   []Rule
}

// Rule is one headless rule. A logical rule has Logical set, Mode "and" or "or" and its Rules; a
// default rule has the matchers.
type Rule struct {
	Logical bool
	Mode    string
	Rules   []Rule
	Invert  bool

	// Domain and DomainSuffix are as decompile prints them (sing's Matcher.Dump): sorted; a suffix
	// written with a leading dot (subdomains only) keeps it.
	Domain       []string
	DomainSuffix []string
	// IPCIDR is the ip_cidr item's IP set as prefixes, in address order.
	IPCIDR []string
	// Others names, by JSON key, every other item the rule carries (domain_keyword, domain_regex,
	// port, network, source_ip_cidr, adguard_domain, ...), sorted and unique. Their values are read
	// (bounded) and dropped.
	Others []string
}

// Decode reads a .srs rule-set with the default limits.
func Decode(r io.Reader) (*RuleSet, error) { return DecodeLimits(r, Limits{}) }

// DecodeLimits reads a .srs rule-set within lim.
func DecodeLimits(r io.Reader, lim Limits) (*RuleSet, error) {
	lim = lim.withDefaults()
	var head [4]byte
	if _, err := io.ReadFull(r, head[:]); err != nil {
		if errors.Is(err, io.EOF) || errors.Is(err, io.ErrUnexpectedEOF) {
			return nil, ErrNotSRS
		}
		return nil, fmt.Errorf("srs: read header: %w", err)
	}
	if head[0] != 'S' || head[1] != 'R' || head[2] != 'S' {
		return nil, ErrNotSRS
	}
	version := head[3]
	if version > MaxVersion {
		return nil, fmt.Errorf("%w: %d (this reader knows 1 to %d)", ErrUnknownVersion, version, MaxVersion)
	}
	zr, err := zlib.NewReader(r)
	if err != nil {
		return nil, fmt.Errorf("srs: zlib: %w", err)
	}
	defer zr.Close()
	d := &decoder{r: bufio.NewReader(&capReader{r: zr, n: lim.MaxDecompressed}), lim: lim}
	n, err := d.uvarint()
	if err != nil {
		return nil, fmt.Errorf("srs: rule count: %w", err)
	}
	rs := &RuleSet{Version: version}
	for i := uint64(0); i < n; i++ {
		rule, err := d.rule(0)
		if err != nil {
			return nil, fmt.Errorf("srs: rule %d: %w", i, err)
		}
		rs.Rules = append(rs.Rules, rule)
	}
	return rs, nil
}

// capReader fails with ErrTooLarge past n bytes.
type capReader struct {
	r io.Reader
	n int64
}

func (c *capReader) Read(p []byte) (int, error) {
	if c.n <= 0 {
		// Only an error when there is more: a stream that ends exactly at the cap is whole.
		var one [1]byte
		if k, _ := c.r.Read(one[:]); k > 0 {
			return 0, ErrTooLarge
		}
		return 0, io.EOF
	}
	if int64(len(p)) > c.n {
		p = p[:c.n]
	}
	k, err := c.r.Read(p)
	c.n -= int64(k)
	return k, err
}

// errMalformed marks input that no sing-box writes.
var errMalformed = errors.New("malformed")

func malformed(format string, a ...any) error {
	return fmt.Errorf("%w: "+format, append([]any{errMalformed}, a...)...)
}

type decoder struct {
	r         *bufio.Reader
	lim       Limits
	nameBytes int64
	names     int
	prefixes  int
	rules     int
}

// maxLogicalDepth is sing-box 1.14's maxLogicalRuleDepth.
const maxLogicalDepth = 100

// Rule item types (sing-box common/srs/binary.go).
const (
	itemQueryType uint8 = iota
	itemNetwork
	itemDomain
	itemDomainKeyword
	itemDomainRegex
	itemSourceIPCIDR
	itemIPCIDR
	itemSourcePort
	itemSourcePortRange
	itemPort
	itemPortRange
	itemProcessName
	itemProcessPath
	itemPackageName
	itemWIFISSID
	itemWIFIBSSID
	itemAdGuardDomain
	itemProcessPathRegex
	itemNetworkType
	itemNetworkIsExpensive
	itemNetworkIsConstrained
	itemNetworkInterfaceAddress
	itemDefaultInterfaceAddress
	itemPackageNameRegex
	itemFinal uint8 = 0xFF
)

// itemNames are the JSON keys decompile prints the items under.
var itemNames = map[uint8]string{
	itemQueryType:               "query_type",
	itemNetwork:                 "network",
	itemDomainKeyword:           "domain_keyword",
	itemDomainRegex:             "domain_regex",
	itemSourceIPCIDR:            "source_ip_cidr",
	itemSourcePort:              "source_port",
	itemSourcePortRange:         "source_port_range",
	itemPort:                    "port",
	itemPortRange:               "port_range",
	itemProcessName:             "process_name",
	itemProcessPath:             "process_path",
	itemPackageName:             "package_name",
	itemWIFISSID:                "wifi_ssid",
	itemWIFIBSSID:               "wifi_bssid",
	itemAdGuardDomain:           "adguard_domain",
	itemProcessPathRegex:        "process_path_regex",
	itemNetworkType:             "network_type",
	itemNetworkIsExpensive:      "network_is_expensive",
	itemNetworkIsConstrained:    "network_is_constrained",
	itemNetworkInterfaceAddress: "network_interface_address",
	itemDefaultInterfaceAddress: "default_interface_address",
	itemPackageNameRegex:        "package_name_regex",
}

func (d *decoder) rule(depth int) (Rule, error) {
	if depth > maxLogicalDepth {
		return Rule{}, malformed("logical rule nested too deep")
	}
	if d.rules++; d.rules > d.lim.MaxRules {
		return Rule{}, ErrTooLarge
	}
	t, err := d.byte()
	if err != nil {
		return Rule{}, err
	}
	switch t {
	case 0:
		return d.defaultRule()
	case 1:
		return d.logicalRule(depth)
	default:
		return Rule{}, malformed("unknown rule type %d", t)
	}
}

func (d *decoder) logicalRule(depth int) (Rule, error) {
	rule := Rule{Logical: true}
	mode, err := d.byte()
	if err != nil {
		return rule, err
	}
	switch mode {
	case 0:
		rule.Mode = "and"
	case 1:
		rule.Mode = "or"
	default:
		return rule, malformed("unknown logical mode %d", mode)
	}
	n, err := d.uvarint()
	if err != nil {
		return rule, err
	}
	for i := uint64(0); i < n; i++ {
		sub, err := d.rule(depth + 1)
		if err != nil {
			return rule, fmt.Errorf("logical rule %d: %w", i, err)
		}
		rule.Rules = append(rule.Rules, sub)
	}
	inv, err := d.byte()
	if err != nil {
		return rule, err
	}
	rule.Invert = inv != 0
	return rule, nil
}

func (d *decoder) defaultRule() (Rule, error) {
	var rule Rule
	others := map[string]bool{}
	for {
		t, err := d.byte()
		if err != nil {
			return rule, err
		}
		switch t {
		case itemFinal:
			inv, err := d.byte()
			if err != nil {
				return rule, err
			}
			rule.Invert = inv != 0
			for k := range others {
				rule.Others = append(rule.Others, k)
			}
			sort.Strings(rule.Others)
			return rule, nil
		case itemDomain:
			if d.lim.Shape {
				if err := d.skipKeys(); err != nil {
					return rule, fmt.Errorf("domain: %w", err)
				}
				rule.Domain = []string{"*"}
				continue
			}
			keys, err := d.succinctKeys()
			if err != nil {
				return rule, fmt.Errorf("domain: %w", err)
			}
			dom, suf, err := dumpDomains(keys)
			if err != nil {
				return rule, fmt.Errorf("domain: %w", err)
			}
			rule.Domain = append(rule.Domain, dom...)
			rule.DomainSuffix = append(rule.DomainSuffix, suf...)
			continue
		case itemIPCIDR:
			if d.lim.Shape {
				n, err := d.skipRanges()
				if err != nil {
					return rule, fmt.Errorf("ip_cidr: %w", err)
				}
				if n > 0 {
					rule.IPCIDR = []string{"*"}
				}
				continue
			}
			p, err := d.ipSet()
			if err != nil {
				return rule, fmt.Errorf("ip_cidr: %w", err)
			}
			rule.IPCIDR = append(rule.IPCIDR, p...)
			continue
		case itemAdGuardDomain:
			read := func() error { _, err := d.succinctKeys(); return err }
			if d.lim.Shape {
				read = d.skipKeys
			}
			if err := read(); err != nil {
				return rule, fmt.Errorf("adguard_domain: %w", err)
			}
		case itemSourceIPCIDR:
			read := func() error { _, err := d.ipSet(); return err }
			if d.lim.Shape {
				read = func() error { _, err := d.skipRanges(); return err }
			}
			if err := read(); err != nil {
				return rule, fmt.Errorf("source_ip_cidr: %w", err)
			}
		case itemQueryType, itemSourcePort, itemPort:
			if err := d.skipFixed(2); err != nil {
				return rule, fmt.Errorf("%s: %w", itemNames[t], err)
			}
		case itemNetworkType:
			if err := d.skipFixed(1); err != nil {
				return rule, fmt.Errorf("%s: %w", itemNames[t], err)
			}
		case itemNetworkIsExpensive, itemNetworkIsConstrained:
		case itemNetworkInterfaceAddress:
			n, err := d.uvarint()
			if err != nil {
				return rule, err
			}
			for i := uint64(0); i < n; i++ {
				if _, err := d.byte(); err != nil {
					return rule, err
				}
				if err := d.skipPrefixes(); err != nil {
					return rule, fmt.Errorf("%s: %w", itemNames[t], err)
				}
			}
		case itemDefaultInterfaceAddress:
			if err := d.skipPrefixes(); err != nil {
				return rule, fmt.Errorf("%s: %w", itemNames[t], err)
			}
		case itemNetwork, itemDomainKeyword, itemDomainRegex, itemSourcePortRange, itemPortRange,
			itemProcessName, itemProcessPath, itemProcessPathRegex, itemPackageName, itemPackageNameRegex,
			itemWIFISSID, itemWIFIBSSID:
			if err := d.skipStrings(); err != nil {
				return rule, fmt.Errorf("%s: %w", itemNames[t], err)
			}
		default:
			return rule, malformed("unknown rule item type %d", t)
		}
		others[itemNames[t]] = true
	}
}

// --- primitives ---------------------------------------------------------------------------------

func (d *decoder) byte() (byte, error) {
	b, err := d.r.ReadByte()
	return b, eof(err)
}

func (d *decoder) uvarint() (uint64, error) {
	v, err := binary.ReadUvarint(d.r)
	return v, eof(err)
}

// eof turns an early end into ErrUnexpectedEOF: every read here is inside a structure.
func eof(err error) error {
	if errors.Is(err, io.EOF) {
		return io.ErrUnexpectedEOF
	}
	return err
}

// skip discards n bytes without allocating for n.
func (d *decoder) skip(n uint64) error {
	if n > uint64(d.lim.MaxDecompressed) {
		return ErrTooLarge
	}
	k, err := d.r.Discard(int(n))
	if err != nil || uint64(k) != n {
		return eof(err)
	}
	return nil
}

// skipFixed discards a uvarint-counted slice of size-byte elements.
func (d *decoder) skipFixed(size uint64) error {
	n, err := d.uvarint()
	if err != nil {
		return err
	}
	if n > uint64(d.lim.MaxDecompressed)/size {
		return ErrTooLarge
	}
	return d.skip(n * size)
}

func (d *decoder) skipStrings() error {
	n, err := d.uvarint()
	if err != nil {
		return err
	}
	for i := uint64(0); i < n; i++ {
		l, err := d.uvarint()
		if err != nil {
			return err
		}
		if l > uint64(d.lim.MaxString) {
			return ErrTooLarge
		}
		if err := d.skip(l); err != nil {
			return err
		}
	}
	return nil
}

func (d *decoder) skipPrefixes() error {
	n, err := d.uvarint()
	if err != nil {
		return err
	}
	for i := uint64(0); i < n; i++ {
		if _, err := d.addr(); err != nil {
			return err
		}
		if _, err := d.byte(); err != nil {
			return err
		}
	}
	return nil
}

// skipKeys passes over what succinctKeys reads.
func (d *decoder) skipKeys() error {
	if _, err := d.byte(); err != nil {
		return err
	}
	for _, size := range []uint64{8, 8, 1} {
		if err := d.skipFixed(size); err != nil {
			return err
		}
	}
	return nil
}

// skipRanges passes over what ipSet reads and returns how many ranges there were.
func (d *decoder) skipRanges() (uint64, error) {
	if v, err := d.byte(); err != nil || v != 1 {
		if err == nil {
			err = malformed("ip set version %d", v)
		}
		return 0, err
	}
	var nb [8]byte
	if _, err := io.ReadFull(d.r, nb[:]); err != nil {
		return 0, eof(err)
	}
	n := binary.BigEndian.Uint64(nb[:])
	for i := uint64(0); i < n; i++ {
		for range 2 {
			if _, err := d.addr(); err != nil {
				return 0, err
			}
		}
	}
	return n, nil
}

// u64s reads a uvarint-counted slice of big-endian uint64, grown only as the data arrives: the bit
// maps of a name trie, a few bits for each of its nodes (see bytesN).
func (d *decoder) u64s() ([]uint64, error) {
	n, err := d.uvarint()
	if err != nil {
		return nil, err
	}
	if n > uint64(d.lim.MaxNameBytes)/8 {
		return nil, ErrTooLarge
	}
	var out []uint64
	var buf [8]byte
	for i := uint64(0); i < n; i++ {
		if _, err := io.ReadFull(d.r, buf[:]); err != nil {
			return nil, eof(err)
		}
		out = append(out, binary.BigEndian.Uint64(buf[:]))
	}
	return out, nil
}

// bytesN reads a uvarint-counted byte slice, grown only as the data arrives: the labels of a name
// trie, one for each node. Every node is a byte of some name, so more of them than MaxNameBytes is
// too large before any name is built (reading them costs nine bytes each).
func (d *decoder) bytesN() ([]byte, error) {
	n, err := d.uvarint()
	if err != nil {
		return nil, err
	}
	if n > uint64(d.lim.MaxNameBytes) {
		return nil, ErrTooLarge
	}
	var buf bytes.Buffer
	if k, err := io.CopyN(&buf, d.r, int64(n)); err != nil || uint64(k) != n {
		return nil, eof(err)
	}
	return buf.Bytes(), nil
}

// addr reads sing's address: uvarint length (4 or 16), then the bytes (netip.AddrFromSlice: a
// 16-byte IPv4-mapped address stays IPv6, as sing's M.AddrFromIP leaves it).
func (d *decoder) addr() (netip.Addr, error) {
	l, err := d.uvarint()
	if err != nil {
		return netip.Addr{}, err
	}
	if l != 4 && l != 16 {
		return netip.Addr{}, malformed("address length %d", l)
	}
	var b [16]byte
	if _, err := io.ReadFull(d.r, b[:l]); err != nil {
		return netip.Addr{}, eof(err)
	}
	a, _ := netip.AddrFromSlice(b[:l])
	return a, nil
}

// --- IP set ---------------------------------------------------------------------------------------

// ipSet reads sing-box's IP set (netipx.IPSet ranges) and returns its prefixes, as IPSet.Prefixes
// gives them.
func (d *decoder) ipSet() ([]string, error) {
	v, err := d.byte()
	if err != nil {
		return nil, err
	}
	if v != 1 {
		return nil, malformed("ip set version %d", v)
	}
	var nb [8]byte
	if _, err := io.ReadFull(d.r, nb[:]); err != nil {
		return nil, eof(err)
	}
	n := binary.BigEndian.Uint64(nb[:])
	var out []string
	for i := uint64(0); i < n; i++ {
		from, err := d.addr()
		if err != nil {
			return nil, err
		}
		to, err := d.addr()
		if err != nil {
			return nil, err
		}
		if from.BitLen() != to.BitLen() || to.Less(from) {
			return nil, malformed("ip range %s-%s", from, to)
		}
		var ok bool
		if out, ok = appendRange(out, from, to, d.lim.MaxPrefixes-d.prefixes-len(out)); !ok {
			return nil, ErrTooLarge
		}
	}
	d.prefixes += len(out)
	return out, nil
}

// u128 is an address as a 128-bit number (IPv4 in the low 32 bits).
type u128 struct{ hi, lo uint64 }

func toU128(a netip.Addr) u128 {
	b := a.As16()
	if a.Is4() {
		return u128{0, uint64(binary.BigEndian.Uint32(b[12:]))}
	}
	return u128{binary.BigEndian.Uint64(b[:8]), binary.BigEndian.Uint64(b[8:])}
}

func (u u128) addr(v4 bool) netip.Addr {
	if v4 {
		var b [4]byte
		binary.BigEndian.PutUint32(b[:], uint32(u.lo))
		return netip.AddrFrom4(b)
	}
	var b [16]byte
	binary.BigEndian.PutUint64(b[:8], u.hi)
	binary.BigEndian.PutUint64(b[8:], u.lo)
	return netip.AddrFrom16(b)
}

func (u u128) trailingZeros() int {
	if u.lo != 0 {
		return bits.TrailingZeros64(u.lo)
	}
	if u.hi != 0 {
		return 64 + bits.TrailingZeros64(u.hi)
	}
	return 128
}

func (u u128) less(v u128) bool { return u.hi < v.hi || u.hi == v.hi && u.lo < v.lo }

// addPow adds 2^k; ok is false on overflow past 2^128.
func (u u128) addPow(k int) (u128, bool) {
	var add u128
	if k >= 64 {
		add.hi = 1 << uint(k-64)
	} else {
		add.lo = 1 << uint(k)
	}
	lo, c := bits.Add64(u.lo, add.lo, 0)
	hi, c2 := bits.Add64(u.hi, add.hi, c)
	return u128{hi, lo}, c2 == 0
}

// lastOf is u + 2^k - 1 (k < 128 or the whole space).
func (u u128) lastOf(k int) u128 {
	var m u128
	switch {
	case k >= 128:
		m = u128{^uint64(0), ^uint64(0)}
	case k >= 64:
		m = u128{1<<uint(k-64) - 1, ^uint64(0)}
	default:
		m = u128{0, 1<<uint(k) - 1}
	}
	return u128{u.hi | m.hi, u.lo | m.lo}
}

// appendRange appends the fewest prefixes covering from..to, in order (netipx IPRange.Prefixes).
// ok is false when more than budget would be appended.
func appendRange(out []string, from, to netip.Addr, budget int) ([]string, bool) {
	v4 := from.Is4()
	width := 128
	if v4 {
		width = 32
	}
	a, b := toU128(from), toU128(to)
	added := 0
	for {
		k := a.trailingZeros()
		if k > width {
			k = width
		}
		for k > 0 && b.less(a.lastOf(k)) {
			k--
		}
		if added >= budget {
			return out, false
		}
		out = append(out, netip.PrefixFrom(a.addr(v4), width-k).String())
		added++
		last := a.lastOf(k)
		if !last.less(b) {
			return out, true
		}
		next, ok := a.addPow(k)
		if !ok {
			return out, true
		}
		a = next
	}
}

// --- domain matcher -------------------------------------------------------------------------------

const (
	prefixLabel = '\r'
	rootLabel   = '\n'
)

// succinctKeys reads sing's succinct set (a LOUDS trie: for each node in breadth-first order, one 0
// bit per child, then a 1; labels[i] is the label of the i-th 0, whose child is node i+1) and returns
// its keys.
func (d *decoder) succinctKeys() ([]string, error) {
	if _, err := d.byte(); err != nil { // reserved
		return nil, err
	}
	leaves, err := d.u64s()
	if err != nil {
		return nil, err
	}
	bitmap, err := d.u64s()
	if err != nil {
		return nil, err
	}
	labels, err := d.bytesN()
	if err != nil {
		return nil, err
	}
	// sing's own validation: one more 1 than 0 up to the last 1, and a label per 0.
	ones, lastOne := 0, -1
	for i, w := range bitmap {
		ones += bits.OnesCount64(w)
		if w != 0 {
			lastOne = i<<6 | (63 - bits.LeadingZeros64(w))
		}
	}
	zeros := lastOne + 1 - ones
	if ones != zeros+1 || len(labels) != zeros {
		return nil, malformed("succinct set")
	}
	// first[n] is node n's first child, count[n] how many it has.
	nodes := ones
	first := make([]int32, nodes)
	count := make([]int32, nodes)
	node, z := 0, 0
	first[0] = 1
	for i := 0; i <= lastOne; i++ {
		if bitmap[i>>6]&(1<<uint(i&63)) == 0 {
			// The child is node z+1, numbered after its parent in breadth-first order.
			if z+1 <= node {
				return nil, malformed("succinct set order")
			}
			count[node]++
			z++
			continue
		}
		node++
		if node < nodes {
			first[node] = int32(z + 1)
		}
	}
	leaf := func(n int) bool {
		w := n >> 6
		return w < len(leaves) && leaves[w]&(1<<uint(n&63)) != 0
	}
	var keys []string
	if leaf(0) {
		return nil, malformed("empty name")
	}
	type frame struct{ node, next int }
	stack := []frame{{0, 0}}
	var key []byte
	for len(stack) > 0 {
		top := &stack[len(stack)-1]
		if top.next >= int(count[top.node]) {
			stack = stack[:len(stack)-1]
			if len(stack) > 0 {
				key = key[:len(key)-1]
			}
			continue
		}
		child := int(first[top.node]) + top.next
		top.next++
		key = append(key, labels[child-1])
		if leaf(child) {
			d.nameBytes += int64(len(key))
			d.names++
			if d.nameBytes > d.lim.MaxNameBytes || d.names > d.lim.MaxNames {
				return nil, ErrTooLarge
			}
			keys = append(keys, string(key))
		}
		stack = append(stack, frame{child, 0})
	}
	return keys, nil
}

// dumpDomains is sing's Matcher.Dump: the keys are reversed names; a key starting (once reversed)
// with prefixLabel is a suffix written with a leading dot (or, in the version-1 layout, the
// subdomain half of a suffix whose apex is a separate exact key: the two merge back into one
// suffix), one with rootLabel a suffix, any other an exact name.
func dumpDomains(keys []string) (domains, suffixes []string, err error) {
	domainMap := map[string]bool{}
	prefixMap := map[string]bool{}
	for _, k := range keys {
		k = reverseDomain(k)
		switch k[0] {
		case prefixLabel:
			if len(k) == 1 {
				return nil, nil, malformed("empty suffix")
			}
			prefixMap[k[1:]] = true
		case rootLabel:
			suffixes = append(suffixes, k[1:])
		default:
			domainMap[k] = true
		}
	}
	for raw := range prefixMap {
		if raw[0] == '.' {
			if apex := raw[1:]; domainMap[apex] {
				delete(domainMap, apex)
				suffixes = append(suffixes, apex)
				continue
			}
		}
		suffixes = append(suffixes, raw)
	}
	for k := range domainMap {
		domains = append(domains, k)
	}
	sort.Strings(domains)
	sort.Strings(suffixes)
	return domains, suffixes, nil
}

// reverseDomain reverses s rune by rune (sing's reverseDomain); a byte that is not UTF-8 is moved as
// one byte, where sing's would overrun.
func reverseDomain(s string) string {
	b := make([]byte, len(s))
	l := len(s)
	for i := 0; i < l; {
		r, n := utf8.DecodeRuneInString(s[i:])
		if r == utf8.RuneError && n <= 1 {
			n = 1
		}
		copy(b[l-i-n:], s[i:i+n])
		i += n
	}
	return string(b)
}
