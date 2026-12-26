package model

import (
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"strings"
)

// XHTTPDownload is SplitHTTPConfig's downloadSettings: the connection the download direction takes,
// an Xray StreamConfig of its own (Xray-core infra/conf/transport_method.go SplitHTTPConfig,
// infra/conf/transport_internet.go StreamConfig). Xray's dialer (transport/internet/splithttp/
// dialer.go) dials its address and port ("dest2 := *memory2.Destination // just panic") and reads its
// XHTTP settings, so both are required and its network must be XHTTP; nothing is taken from the
// upload side but the mode. sing-box-extended has the same as the transport's "download"
// (option/v2ray_transport.go at v1.14.6-extended-2.7.4, V2RayXHTTPDownloadOptions: its own XHTTP
// settings, server, server_port and tls; transport/v2rayxhttp/client.go NewClient dials it with
// nothing taken from the upload side either). Only what an Xray client reads is decoded: sockopt
// (socket tuning, and a dialerProxy naming an outbound of the Xray config) is not carried.
type XHTTPDownload struct {
	Address           string                `json:"address"`
	Port              int                   `json:"port"`
	Network           string                `json:"network"`
	Method            string                `json:"method"` // Xray's other name for network
	Security          string                `json:"security"`
	TLSSettings       *XHTTPDownloadTLS     `json:"tlsSettings"`
	RealitySettings   *XHTTPDownloadReality `json:"realitySettings"`
	XHTTPSettings     *XHTTPSettings        `json:"xhttpSettings"`
	SplitHTTPSettings *XHTTPSettings        `json:"splithttpSettings"`
}

// XHTTPDownloadAddress is the server an XHTTP endpoint's download connection dials, "" when it has
// none or its settings do not parse.
func (e *Endpoint) XHTTPDownloadAddress() string {
	if !e.UsesXHTTP() {
		return ""
	}
	x, err := ParseXHTTPExtra(e.Transport.Extra, e.Transport.Mode)
	if err != nil || x.DownloadSettings == nil {
		return ""
	}
	return strings.TrimSpace(x.DownloadSettings.Address)
}

// XHTTPDownloadTLS is the client part of Xray's TLSConfig (infra/conf/transport_security.go) the
// download connection can carry. Pins, a name to verify the certificate by and ECH are decoded so
// that check refuses them: dropped, the download connection would trust what the link meant to
// narrow, or show the name ECH was there to hide.
type XHTTPDownloadTLS struct {
	ServerName           string         `json:"serverName"`
	AllowInsecure        bool           `json:"allowInsecure"`
	ALPN                 XrayStringList `json:"alpn"`
	Fingerprint          string         `json:"fingerprint"`
	PinnedPeerCertSha256 string         `json:"pinnedPeerCertSha256"`
	VerifyPeerCertByName string         `json:"verifyPeerCertByName"`
	ECHConfigList        string         `json:"echConfigList"`
}

// XHTTPDownloadReality is the client part of Xray's REALITYConfig (infra/conf/transport_security.go):
// password is the newer name of publicKey and wins when both are set (REALITYConfig.Build). spiderX
// and mldsa65Verify are not carried, as a share link's spx= and pqv= are not: sing-box has neither.
type XHTTPDownloadReality struct {
	ServerName  string `json:"serverName"`
	Fingerprint string `json:"fingerprint"`
	PublicKey   string `json:"publicKey"`
	Password    string `json:"password"`
	ShortID     string `json:"shortId"`
}

// XHTTPSettings is a whole SplitHTTPConfig, as a StreamConfig's xhttpSettings holds it: host, path and
// mode beside the settings an extra carries, and possibly an extra of its own.
type XHTTPSettings struct {
	Host  string          `json:"host"`
	Path  string          `json:"path"`
	Mode  string          `json:"mode"`
	Extra json.RawMessage `json:"extra"`
	XHTTPExtra
}

// XrayStringList is Xray's StringList (infra/conf/common.go): a JSON list, or one string split at
// commas.
type XrayStringList []string

// UnmarshalJSON reads both forms.
func (l *XrayStringList) UnmarshalJSON(b []byte) error {
	var list []string
	if err := json.Unmarshal(b, &list); err == nil {
		*l = list
		return nil
	}
	var s string
	if err := json.Unmarshal(b, &s); err != nil {
		return errors.New("not a string list")
	}
	*l = strings.Split(s, ",")
	return nil
}

// Settings is the download connection's XHTTP settings as Xray builds them: xhttpSettings, else
// splithttpSettings (StreamConfig.Build), and an extra there replaces every field but host, path and
// mode (SplitHTTPConfig.Build).
func (d *XHTTPDownload) Settings() (XHTTPSettings, error) {
	s := d.XHTTPSettings
	if s == nil {
		s = d.SplitHTTPSettings
	}
	if s == nil {
		return XHTTPSettings{}, nil
	}
	if len(s.Extra) == 0 {
		return *s, nil
	}
	var e XHTTPSettings
	if err := json.Unmarshal(s.Extra, &e); err != nil {
		return XHTTPSettings{}, errors.New("extra= downloadSettings has an xhttpSettings extra that is not Xray's XHTTP settings")
	}
	e.Host, e.Path, e.Mode, e.Extra = s.Host, s.Path, s.Mode, nil
	return e, nil
}

// TLS is the download connection's security as a TLS block, nil without one. check has refused a
// security other than none, tls and reality.
func (d *XHTTPDownload) TLS() *TLS {
	switch strings.ToLower(d.Security) {
	case "tls":
		t := &TLS{Enabled: true, Type: "tls"}
		if s := d.TLSSettings; s != nil {
			t.SNI, t.Insecure, t.Fingerprint = s.ServerName, s.AllowInsecure, s.Fingerprint
			for _, a := range s.ALPN {
				if a = strings.TrimSpace(a); a != "" {
					t.ALPN = append(t.ALPN, a)
				}
			}
		}
		return t
	case "reality":
		t := &TLS{Enabled: true, Type: "reality"}
		if r := d.RealitySettings; r != nil {
			t.SNI, t.Fingerprint, t.PublicKey, t.ShortID = r.ServerName, r.Fingerprint, r.PublicKey, r.ShortID
			if r.Password != "" {
				t.PublicKey = r.Password
			}
		}
		return t
	}
	return nil
}

// check refuses what Xray refuses in downloadSettings, what the fork refuses in "download", and what
// the download connection cannot carry. mode is the transport's: the download takes it, and neither
// takes a download in stream-one. The error never quotes a value.
func (d *XHTTPDownload) check(mode string) error {
	const where = "extra= downloadSettings"
	if mode == "stream-one" {
		return errors.New(where + " cannot be used in stream-one mode")
	}
	if strings.TrimSpace(d.Address) == "" {
		return errors.New(where + " has no address")
	}
	if d.Port < 1 || d.Port > 65535 {
		return errors.New(where + " has no port, or one out of range")
	}
	network := d.Network
	if d.Method != "" {
		network = d.Method
	}
	if n := strings.ToLower(network); n != "xhttp" && n != "splithttp" {
		return errors.New(where + " does not name XHTTP as its network")
	}
	switch strings.ToLower(d.Security) {
	case "", "none":
	case "tls":
		if s := d.TLSSettings; s != nil {
			if s.PinnedPeerCertSha256 != "" || s.VerifyPeerCertByName != "" {
				return errors.New(where + " checks the download server's certificate in a way WayHop does not carry for it")
			}
			if s.ECHConfigList != "" {
				return errors.New(where + " uses ECH, which WayHop does not carry for the download connection")
			}
		}
	case "reality":
		t := d.TLS()
		if !realityPublicKey(t.PublicKey) {
			return errors.New(where + " has a REALITY public key that is not 32 bytes of base64")
		}
		if len(t.ShortID) > 16 || len(t.ShortID)%2 != 0 {
			return errors.New(where + " has a REALITY shortId that is not hex of up to 16 digits")
		}
		if _, err := hex.DecodeString(t.ShortID); err != nil {
			return errors.New(where + " has a REALITY shortId that is not hex of up to 16 digits")
		}
	default:
		return errors.New(where + " has a security other than none, tls and reality")
	}
	s, err := d.Settings()
	if err != nil {
		return err
	}
	if !XHTTPModes[s.Mode] {
		return errors.New(where + " has an XHTTP mode Xray does not know")
	}
	return s.check(mode, where)
}

// RealityKeyProblem says why a connection set to TLS "reality" cannot work: its public key is missing
// or is not 32 bytes of base64, and the generator then renders plain TLS for a Reality server. The
// bulk import and a subscription's new entries store such a connection disabled with this reason.
func RealityKeyProblem(e *Endpoint) string {
	if e == nil || e.TLS == nil || e.TLS.Type != "reality" || realityPublicKey(strings.TrimSpace(e.TLS.PublicKey)) {
		return ""
	}
	return "the Reality public key is missing or is not base64 of 32 bytes, so the connection could only fall back to plain TLS"
}

// realityPublicKey reports a REALITY public key: 32 bytes in any base64 alphabet, with or without
// padding (the generator writes it as sing-box reads it).
func realityPublicKey(s string) bool {
	for _, enc := range []*base64.Encoding{base64.RawURLEncoding, base64.StdEncoding, base64.RawStdEncoding, base64.URLEncoding} {
		if b, err := enc.DecodeString(s); err == nil && len(b) == 32 {
			return true
		}
	}
	return false
}
