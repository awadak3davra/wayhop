package importer

import (
	"encoding/json"
	"fmt"
	"strconv"
	"strings"

	"wayhop/internal/model"
	"wayhop/internal/util"
)

// mihomo's XHTTP: a VLESS proxy with `network: xhttp` and `xhttp-opts` (MetaCubeX/mihomo, branch Meta,
// adapter/outbound/vless.go, XHTTPOptions, XHTTPReuseSettings, XHTTPDownloadSettings). The options are
// Xray's SplitHTTPConfig in kebab-case, so they become the extra= a share link carries (model/xhttp.go)
// and go through the same checks (xhttpTransport); the save and the subscription refresh then hold
// the endpoint off on a core without XHTTP as they do a share link's. max-receive-buffer-per-stream
// (mihomo's HTTP/2 receive window) has no Xray or sing-box-extended field and is not carried.

// clashXHTTPNames are xhttp-opts' settings beside path, host, mode, headers and reuse-settings, with
// Xray's name for each.
var clashXHTTPNames = []struct {
	mihomo, xray string
	isBool       bool
}{
	{"no-grpc-header", "noGRPCHeader", true}, {"x-padding-bytes", "xPaddingBytes", false},
	{"x-padding-obfs-mode", "xPaddingObfsMode", true}, {"x-padding-key", "xPaddingKey", false},
	{"x-padding-header", "xPaddingHeader", false}, {"x-padding-placement", "xPaddingPlacement", false},
	{"x-padding-method", "xPaddingMethod", false}, {"uplink-http-method", "uplinkHTTPMethod", false},
	{"session-placement", "sessionIDPlacement", false}, {"session-key", "sessionIDKey", false},
	{"session-table", "sessionIDTable", false}, {"session-length", "sessionIDLength", false},
	{"seq-placement", "seqPlacement", false}, {"seq-key", "seqKey", false},
	{"uplink-data-placement", "uplinkDataPlacement", false}, {"uplink-data-key", "uplinkDataKey", false},
	{"uplink-chunk-size", "uplinkChunkSize", false}, {"sc-max-each-post-bytes", "scMaxEachPostBytes", false},
	{"sc-min-posts-interval-ms", "scMinPostsIntervalMs", false},
}

// clashXHTTPReuseNames are reuse-settings' ranges (mihomo's name for Xray's xmux) with Xray's names;
// h-keep-alive-period is a number of seconds, read apart.
var clashXHTTPReuseNames = [][2]string{{"max-concurrency", "maxConcurrency"}, {"max-connections", "maxConnections"},
	{"c-max-reuse-times", "cMaxReuseTimes"}, {"h-max-request-times", "hMaxRequestTimes"},
	{"h-max-reusable-secs", "hMaxReusableSecs"}}

// clashXHTTP is the XHTTP transport of a proxy with network: xhttp.
func clashXHTTP(p proxyMap) (*model.Transport, error) {
	opts := clashSub(p, "xhttp-opts.")
	extra := clashXHTTPSettings(opts)
	headers := clashSub(opts, "headers.")
	if len(headers) > 0 {
		extra["headers"] = headers
	}
	xmux, err := clashXHTTPReuse(clashSub(opts, "reuse-settings."))
	if err != nil {
		return nil, err
	}
	if xmux != nil {
		extra["xmux"] = xmux
	}
	if ds := clashSub(opts, "download-settings."); len(ds) > 0 {
		d, err := clashXHTTPDownload(p, opts, ds, extra)
		if err != nil {
			return nil, fmt.Errorf("xhttp-opts download-settings: %w", err)
		}
		extra["downloadSettings"] = d
	}
	raw := ""
	if len(extra) > 0 {
		b, err := json.Marshal(extra)
		if err != nil {
			return nil, fmt.Errorf("xhttp-opts: %w", err)
		}
		raw = string(b)
	}
	return xhttpTransport(opts["host"], opts["path"], opts["mode"], raw)
}

// clashSets reports a field k of m with a value; k ending in "." is a mapping, set by any field in it.
func clashSets(m proxyMap, k string) bool {
	for key, v := range m {
		if (key == k || strings.HasSuffix(k, ".") && strings.HasPrefix(key, k)) && strings.TrimSpace(v) != "" {
			return true
		}
	}
	return false
}

// clashSub is the part of p under prefix, with the prefix taken off its keys.
func clashSub(p proxyMap, prefix string) proxyMap {
	out := proxyMap{}
	for k, v := range p {
		if rest, ok := strings.CutPrefix(k, prefix); ok && rest != "" {
			out[rest] = v
		}
	}
	return out
}

// clashXHTTPSettings are opts' settings under Xray's names. A range stays the string mihomo reads it
// as ("100-1000" or "100"), which Xray's Int32Range reads too.
func clashXHTTPSettings(opts proxyMap) map[string]any {
	out := map[string]any{}
	for _, n := range clashXHTTPNames {
		v, ok := opts[n.mihomo]
		switch {
		case !ok:
		case n.isBool:
			if truthy(v) {
				out[n.xray] = true
			}
		case strings.TrimSpace(v) != "":
			out[n.xray] = strings.TrimSpace(v)
		}
	}
	return out
}

// clashXHTTPReuse is reuse-settings as Xray's xmux, nil when it sets nothing.
func clashXHTTPReuse(r proxyMap) (map[string]any, error) {
	out := map[string]any{}
	for _, n := range clashXHTTPReuseNames {
		if v := strings.TrimSpace(r[n[0]]); v != "" {
			out[n[1]] = v
		}
	}
	if v := strings.TrimSpace(r["h-keep-alive-period"]); v != "" {
		n, err := strconv.ParseInt(v, 10, 64)
		if err != nil {
			return nil, fmt.Errorf("xhttp-opts reuse-settings h-keep-alive-period is not a number of seconds")
		}
		if n != 0 {
			out["hKeepAlivePeriod"] = n
		}
	}
	if len(out) == 0 {
		return nil, nil
	}
	return out, nil
}

// clashXHTTPDownloadRefused are download-settings fields (and the proxy's own, which mihomo's download
// connection takes when download-settings leaves them out) that sing-box-extended's download cannot
// carry: ECH, ShadowTLS, Restls and JLS, a client certificate, and a name to check the certificate
// against. Left out, the download connection would show what ECH hides or check less than meant.
var clashXHTTPDownloadRefused = []string{"ech-opts.", "shadow-tls-opts.", "restls-opts.", "jls-opts.",
	"certificate", "private-key", "name-cert-verify"}

// clashXHTTPDownload is Xray's downloadSettings for mihomo's download-settings ds. mihomo's download
// connection takes every field download-settings leaves out from the proxy (VLESS's
// StreamConnContext: lo.FromPtrOr(ds.X, v.option.X), and a copy of the upload's XHTTP settings),
// where Xray's and the fork's take nothing (XHTTPDownload), so each is filled in from the proxy here.
// up is the upload's settings under Xray's names.
func clashXHTTPDownload(p, opts, ds proxyMap, up map[string]any) (map[string]any, error) {
	// own reports a field download-settings sets; field is the value it has, its own or the proxy's.
	own := func(k string) bool { _, ok := ds[k]; return ok }
	field := func(k string) string {
		if own(k) {
			return ds[k]
		}
		return p[k]
	}
	for _, k := range clashXHTTPDownloadRefused {
		m := p
		if clashSets(ds, k) {
			m = ds
		}
		if clashSets(m, k) && (k != "ech-opts." || truthy(m["ech-opts.enable"])) {
			return nil, fmt.Errorf("%s is not carried for the download connection", strings.TrimSuffix(k, "."))
		}
	}
	// mihomo's fingerprint is a certificate pin (clashPins), a browser name there a uTLS fingerprint.
	if fp := strings.TrimSpace(field("fingerprint")); fp != "" && !clashBrowserFingerprints[strings.ToLower(fp)] {
		return nil, fmt.Errorf("a certificate fingerprint is not carried for the download connection")
	}
	port, _ := strconv.Atoi(strings.TrimSpace(field("port")))
	d := map[string]any{"address": strings.TrimSpace(field("server")), "port": port, "network": "xhttp"}

	settings := make(map[string]any, len(up)+4)
	for k, v := range up {
		if k != "headers" && k != "xmux" {
			settings[k] = v
		}
	}
	if h := util.FirstNonEmpty(ds["host"], opts["host"]); h != "" {
		settings["host"] = h
	}
	if pa := util.FirstNonEmpty(ds["path"], opts["path"]); pa != "" {
		settings["path"] = pa
	}
	if h := clashSub(ds, "headers."); len(h) > 0 {
		settings["headers"] = h
	} else if up["headers"] != nil {
		settings["headers"] = up["headers"]
	}
	if r := clashSub(ds, "reuse-settings."); len(r) > 0 {
		xmux, err := clashXHTTPReuse(r)
		if err != nil {
			return nil, err
		}
		if xmux != nil {
			settings["xmux"] = xmux
		}
	} else if up["xmux"] != nil {
		settings["xmux"] = up["xmux"]
	}
	if len(settings) > 0 {
		d["xhttpSettings"] = settings
	}

	// Security, as mihomo picks it for the download connection: tls on or off, REALITY when
	// reality-opts are there (which mihomo refuses without tls).
	tlsOn := truthy(field("tls"))
	reality := clashSub(p, "reality-opts.")
	if r := clashSub(ds, "reality-opts."); len(r) > 0 {
		reality = r
	}
	pbk := util.FirstNonEmpty(reality["public-key"], reality["publicKey"])
	if !tlsOn {
		if pbk != "" {
			return nil, fmt.Errorf("REALITY needs tls")
		}
		return d, nil
	}
	sni := field("servername")
	if !own("servername") {
		sni = util.FirstNonEmpty(p["servername"], p["sni"])
	}
	utls := clashUTLS(ds)
	if utls == "" && !own("client-fingerprint") {
		utls = clashUTLS(p)
	}
	set := func(m map[string]any, k, v string) {
		if v = strings.TrimSpace(v); v != "" {
			m[k] = v
		}
	}
	if pbk != "" {
		r := map[string]any{}
		set(r, "serverName", sni)
		set(r, "fingerprint", utls)
		set(r, "publicKey", pbk)
		set(r, "shortId", util.FirstNonEmpty(reality["short-id"], reality["shortId"]))
		d["security"], d["realitySettings"] = "reality", r
		return d, nil
	}
	s := map[string]any{}
	set(s, "serverName", sni)
	set(s, "fingerprint", utls)
	insecure := clashInsecure(p)
	if own("skip-cert-verify") {
		insecure = truthy(ds["skip-cert-verify"])
	}
	if insecure {
		s["allowInsecure"] = true
	}
	if alpn := clashList(field("alpn")); len(alpn) > 0 {
		s["alpn"] = alpn
	}
	d["security"], d["tlsSettings"] = "tls", s
	return d, nil
}
