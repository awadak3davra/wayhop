package model

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"math/big"
	"strings"
)

// Xray's XHTTP transport (Xray-core infra/conf/transport_method.go, SplitHTTPConfig). A share link
// carries it as type=xhttp with host=, path=, mode= and extra=, the rest of SplitHTTPConfig as JSON
// (v2rayN BaseFmt; 3x-ui sub/service.go buildXhttpExtra). Upstream sing-box has no XHTTP client; the
// sing-box-extended fork (github.com/shtorm-7/sing-box-extended, option/v2ray_transport.go,
// V2RayXHTTPOptions) has one, with the same settings under snake_case names. So an XHTTP endpoint is
// kept in the model as Xray describes it (Transport.Mode, Transport.Extra), and the generator writes
// the fork's transport only for a core that is the fork.

// TransportXHTTP is the Transport.Type of an XHTTP endpoint.
const TransportXHTTP = "xhttp"

// UsesXHTTP reports an endpoint whose transport is XHTTP.
func (e *Endpoint) UsesXHTTP() bool {
	return e != nil && e.Transport != nil && strings.EqualFold(e.Transport.Type, TransportXHTTP)
}

// HoldXHTTP switches e off as held for want of an XHTTP-capable core (Endpoint.XHTTPHeld).
func (e *Endpoint) HoldXHTTP() {
	e.Enabled = false
	e.XHTTPHeld = true
}

// SettleHolds drops the marks that no longer apply: the endpoint is on, or for XHTTPHeld not XHTTP.
func (e *Endpoint) SettleHolds() {
	if e.Enabled {
		e.Held = nil
	}
	if e.Enabled || !e.UsesXHTTP() {
		e.XHTTPHeld = false
	}
}

// XHTTPModes are the modes Xray and the fork accept; "" is auto.
var XHTTPModes = map[string]bool{"": true, "auto": true, "packet-up": true, "stream-up": true, "stream-one": true}

// XHTTPRange is an Xray Int32Range as it came: a number, "n", "a-b", or nothing.
type XHTTPRange struct {
	From, To int
	Set      bool
}

// UnmarshalJSON reads Xray's Int32Range forms; a value Xray refuses is an error.
func (r *XHTTPRange) UnmarshalJSON(b []byte) error {
	from, to, ok := finalMaskRangeValue(b)
	if !ok {
		return errors.New("not a number or a range")
	}
	*r = XHTTPRange{From: from, To: to, Set: from != 0 || to != 0}
	return nil
}

// XHTTPXmux is SplitHTTPConfig's xmux.
type XHTTPXmux struct {
	MaxConcurrency   XHTTPRange `json:"maxConcurrency"`
	MaxConnections   XHTTPRange `json:"maxConnections"`
	CMaxReuseTimes   XHTTPRange `json:"cMaxReuseTimes"`
	HMaxRequestTimes XHTTPRange `json:"hMaxRequestTimes"`
	HMaxReusableSecs XHTTPRange `json:"hMaxReusableSecs"`
	HKeepAlivePeriod int64      `json:"hKeepAlivePeriod"`
}

// XHTTPExtra is the part of SplitHTTPConfig a client reads, as extra= carries it. Server-only fields
// (scMaxBufferedPosts, scStreamUpServerSecs, serverMaxHeaderBytes) are decoded so their type is
// checked, and not carried. DownloadSettings is a second connection for the download direction, a
// whole stream config of its own (XHTTPDownload).
type XHTTPExtra struct {
	Mode                 string            `json:"mode"`
	Headers              map[string]string `json:"headers"`
	XPaddingBytes        XHTTPRange        `json:"xPaddingBytes"`
	XPaddingObfsMode     bool              `json:"xPaddingObfsMode"`
	XPaddingKey          string            `json:"xPaddingKey"`
	XPaddingHeader       string            `json:"xPaddingHeader"`
	XPaddingPlacement    string            `json:"xPaddingPlacement"`
	XPaddingMethod       string            `json:"xPaddingMethod"`
	UplinkHTTPMethod     string            `json:"uplinkHTTPMethod"`
	SessionIDPlacement   string            `json:"sessionIDPlacement"`
	SessionIDKey         string            `json:"sessionIDKey"`
	SessionIDTable       string            `json:"sessionIDTable"`
	SessionIDLength      XHTTPRange        `json:"sessionIDLength"`
	SeqPlacement         string            `json:"seqPlacement"`
	SeqKey               string            `json:"seqKey"`
	UplinkDataPlacement  string            `json:"uplinkDataPlacement"`
	UplinkDataKey        string            `json:"uplinkDataKey"`
	UplinkChunkSize      XHTTPRange        `json:"uplinkChunkSize"`
	NoGRPCHeader         bool              `json:"noGRPCHeader"`
	NoSSEHeader          bool              `json:"noSSEHeader"`
	ScMaxEachPostBytes   XHTTPRange        `json:"scMaxEachPostBytes"`
	ScMinPostsIntervalMs XHTTPRange        `json:"scMinPostsIntervalMs"`
	ScMaxBufferedPosts   int64             `json:"scMaxBufferedPosts"`
	ScStreamUpServerSecs XHTTPRange        `json:"scStreamUpServerSecs"`
	ServerMaxHeaderBytes int32             `json:"serverMaxHeaderBytes"`
	Xmux                 XHTTPXmux         `json:"xmux"`
	DownloadSettings     *XHTTPDownload    `json:"downloadSettings"`
}

// xhttpSessionTables are the fork's (and Xray's) named session ID tables.
var xhttpSessionTables = map[string]string{
	"ALPHABET": "ABCDEFGHIJKLMNOPQRSTUVWXYZ",
	"Alphabet": "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz",
	"BASE36":   "0123456789ABCDEFGHIJKLMNOPQRSTUVWXYZ",
	"Base62":   "0123456789ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz",
	"HEX":      "0123456789ABCDEF",
	"alphabet": "abcdefghijklmnopqrstuvwxyz",
	"base36":   "0123456789abcdefghijklmnopqrstuvwxyz",
	"hex":      "0123456789abcdef",
	"number":   "0123456789",
}

// ParseXHTTPExtra reads a link's extra= for an XHTTP transport in mode, and refuses what Xray's
// SplitHTTPConfig.Build refuses, and what the fork refuses at decode (checkV2RayXHTTPBaseOptions,
// the same checks): one bad value there stops the whole shared config, not just this connection.
// "" is no extra. The error never quotes a value: an extra can carry a header holding a token.
func ParseXHTTPExtra(raw, mode string) (XHTTPExtra, error) {
	var x XHTTPExtra
	if strings.TrimSpace(raw) == "" {
		return x, nil
	}
	if !bytes.HasPrefix(bytes.TrimSpace([]byte(raw)), []byte("{")) {
		return x, errors.New("extra= is not a JSON object")
	}
	if err := json.Unmarshal([]byte(raw), &x); err != nil {
		return XHTTPExtra{}, errors.New("extra= is not Xray's XHTTP settings")
	}
	if err := x.check(mode, "extra="); err != nil {
		return XHTTPExtra{}, err
	}
	if x.DownloadSettings != nil {
		if err := x.DownloadSettings.check(mode); err != nil {
			return XHTTPExtra{}, err
		}
	}
	return x, nil
}

// check is checkV2RayXHTTPBaseOptions of the fork (and SplitHTTPConfig.Build of Xray) for mode. where
// names the settings in an error: "extra=", or the download connection's.
func (x XHTTPExtra) check(mode, where string) error {
	if mode == "" {
		mode = "auto"
	}
	for k := range x.Headers {
		if strings.EqualFold(k, "host") {
			return errors.New(where + ` headers name "Host", which XHTTP takes from host=`)
		}
	}
	if x.XPaddingBytes.Set && (x.XPaddingBytes.From <= 0 || x.XPaddingBytes.To <= 0) {
		return errors.New(where + " turns off xPaddingBytes, which XHTTP cannot do without")
	}
	oneOf := func(field, v string, allowed ...string) error {
		for _, a := range append(allowed, "") {
			if v == a {
				return nil
			}
		}
		return fmt.Errorf("%s has a %s XHTTP does not know", where, field)
	}
	if err := oneOf("xPaddingPlacement", x.XPaddingPlacement, "cookie", "header", "query", "queryInHeader"); err != nil {
		return err
	}
	if err := oneOf("xPaddingMethod", x.XPaddingMethod, "repeat-x", "tokenish"); err != nil {
		return err
	}
	switch x.UplinkDataPlacement {
	case "", "auto", "body":
	case "cookie", "header":
		if mode != "packet-up" {
			return errors.New(where + " places upload data in a " + x.UplinkDataPlacement + ", which only packet-up mode can")
		}
	default:
		return errors.New(where + " has an uplinkDataPlacement XHTTP does not know")
	}
	if strings.EqualFold(x.UplinkHTTPMethod, "GET") && mode != "packet-up" {
		return errors.New(where + " uploads with GET, which only packet-up mode can")
	}
	if err := oneOf("sessionIDPlacement", x.SessionIDPlacement, "path", "cookie", "header", "query"); err != nil {
		return err
	}
	if err := oneOf("seqPlacement", x.SeqPlacement, "path", "cookie", "header", "query"); err != nil {
		return err
	}
	if x.SessionIDTable != "" {
		table := x.SessionIDTable
		if t, ok := xhttpSessionTables[table]; ok {
			table = t
		}
		if x.SessionIDLength.From <= 0 {
			return errors.New(where + " has a sessionIDTable without a sessionIDLength")
		}
		// Stops at the first length that gives room enough: a subscription can name lengths up to
		// 4096, and summing them all cost tens of milliseconds per entry on every save.
		room, enough := new(big.Int), big.NewInt(2<<30)
		for n := x.SessionIDLength.From; n <= x.SessionIDLength.To && n <= 4096 && room.Cmp(enough) < 0; n++ {
			room.Add(room, new(big.Int).Exp(big.NewInt(int64(len(table))), big.NewInt(int64(n)), nil))
		}
		if room.Cmp(enough) < 0 {
			return errors.New(where + " has a sessionIDTable or sessionIDLength too small for distinct sessions")
		}
		for i := 0; i < len(table); i++ {
			if table[i] >= 0x80 {
				return errors.New(where + " has a sessionIDTable that is not ASCII")
			}
		}
	}
	if x.ServerMaxHeaderBytes < 0 {
		return errors.New(where + " has a negative serverMaxHeaderBytes")
	}
	if x.Xmux.MaxConnections.To > 0 && x.Xmux.MaxConcurrency.To > 0 {
		return errors.New(where + " sets xmux maxConnections together with maxConcurrency")
	}
	for _, r := range []XHTTPRange{x.XPaddingBytes, x.SessionIDLength, x.UplinkChunkSize, x.ScMaxEachPostBytes,
		x.ScMinPostsIntervalMs, x.ScStreamUpServerSecs, x.Xmux.MaxConcurrency, x.Xmux.MaxConnections,
		x.Xmux.CMaxReuseTimes, x.Xmux.HMaxRequestTimes, x.Xmux.HMaxReusableSecs} {
		if r.From > r.To {
			return errors.New(where + " has a range whose start is past its end")
		}
	}
	return nil
}

// XHTTPProblem is what is wrong with an XHTTP endpoint's transport, or "" when nothing is: a mode
// neither Xray nor the fork knows, or an extra ParseXHTTPExtra refuses.
func XHTTPProblem(t *Transport) string {
	if t == nil || !strings.EqualFold(t.Type, TransportXHTTP) {
		return ""
	}
	if !XHTTPModes[t.Mode] {
		return "XHTTP mode must be auto, packet-up, stream-up or stream-one"
	}
	if _, err := ParseXHTTPExtra(t.Extra, t.Mode); err != nil {
		return err.Error()
	}
	return ""
}
