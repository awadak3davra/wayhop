package generator

import (
	"fmt"
	"regexp"
	"strings"

	"wayhop/internal/model"
)

// XHTTP (model/xhttp.go) exists only in the sing-box-extended fork. Its transport (option/
// v2ray_transport.go at v1.14.6-extended-2.7.4, V2RayXHTTPOptions) is Xray's SplitHTTPConfig under
// snake_case names, so an endpoint kept as Xray describes it is written field for field. Upstream
// sing-box refuses the transport type and with it the whole shared config, so on any other core the
// outbound is written without a transport: the config loads, this one connection cannot reach its
// server (an XHTTP server does not answer a raw stream), and nothing leaks, since the outbound still
// dials only that server. The save and the subscription refresh keep such an endpoint disabled
// (server gateEndpoint), and the Apply review names one enabled another way (XHTTPNeedsExtended).

// extendedCoreRe finds the fork's version, "<upstream>-extended-<fork>" (updater/variant.go).
var extendedCoreRe = regexp.MustCompile(`\d+\.\d+\.\d+(?:-(?:alpha|beta|rc)(?:\.?\d+)?)?-extended-\d+\.\d+\.\d+`)

// CoreIsExtended reports whether coreVersion (a bare version or the raw `sing-box version` output)
// is the sing-box-extended fork. An unknown version is not.
func CoreIsExtended(coreVersion string) bool { return extendedCoreRe.MatchString(coreVersion) }

// XHTTPNeedsExtended reports an XHTTP endpoint the core named by coreVersion cannot carry. An
// unknown version ("") is not a core without XHTTP: a `sing-box version` that timed out on a cold
// start used to hold every XHTTP endpoint off as if the core were stock, and nothing switched them
// back on. Apply reads the version again (its host snapshot refuses an unidentified core) and its
// review names an XHTTP endpoint the core it found cannot carry.
func XHTTPNeedsExtended(e *model.Endpoint, coreVersion string) bool {
	return e.UsesXHTTP() && transportCapable(e.Protocol) && strings.TrimSpace(coreVersion) != "" &&
		!CoreIsExtended(coreVersion)
}

// XHTTPNeedsExtendedReason is the reason an XHTTP endpoint is kept disabled on such a core.
func XHTTPNeedsExtendedReason(coreVersion string) string {
	have := "the installed core could not be identified"
	if name := strings.TrimSpace(strings.SplitN(coreVersion, "\n", 2)[0]); name != "" {
		have = "this router runs " + name
	}
	return "XHTTP needs sing-box-extended (github.com/shtorm-7/sing-box-extended); " + have +
		", which has no XHTTP. Install sing-box-extended on the Components page, then enable this connection"
}

// xhttpTransport fits an outbound's transport to the core: the fork's XHTTP transport on the fork,
// none elsewhere (see above).
func xhttpTransport(e *model.Endpoint, ob map[string]any, coreVersion string) {
	if !e.UsesXHTTP() || !transportCapable(e.Protocol) {
		return
	}
	if !CoreIsExtended(coreVersion) {
		delete(ob, "transport")
		return
	}
	// Validate refuses an enabled endpoint whose extra does not parse, so an error here is a profile
	// that skipped it: the transport then stays as bare as on another core.
	t, err := xhttpTransportJSON(e.Transport)
	if err != nil {
		delete(ob, "transport")
		return
	}
	ob["transport"] = t
}

// xhttpTransportJSON is the fork's V2RayXHTTPOptions for t. Ranges go out as the fork's badoption.Range
// reads them: a number, or "a-b". x_padding_bytes is always written: the fork refuses a transport
// without it ("x_padding_bytes cannot be disabled", checkV2RayXHTTPBaseOptions reads the raw value),
// where Xray takes its absence as 100-1000, its default and the fork's GetNormalizedXPaddingBytes.
func xhttpTransportJSON(t *model.Transport) (map[string]any, error) {
	x, err := model.ParseXHTTPExtra(t.Extra, t.Mode)
	if err != nil {
		return nil, err
	}
	out := map[string]any{"type": "xhttp"}
	// Xray takes the mode from the link, never from extra (SplitHTTPConfig.Build: extra.Mode = c.Mode).
	if t.Mode != "" {
		out["mode"] = t.Mode
	}
	xhttpBaseJSON(out, t.Host, t.Path, x)
	if d := x.DownloadSettings; d != nil {
		dl, err := xhttpDownloadJSON(d)
		if err != nil {
			return nil, err
		}
		out["download"] = dl
	}
	return out, nil
}

// xhttpDownloadJSON is the fork's V2RayXHTTPDownloadOptions for Xray's downloadSettings: the XHTTP
// settings of the download connection (the fork checks them as it checks the upload's, so they get
// the same default padding), its server and server_port, and its tls (option/v2ray_transport.go at
// v1.14.6-extended-2.7.4; transport/v2rayxhttp/client.go NewClient takes none of them from the
// upload side). The fork's detour has no counterpart in Xray's downloadSettings and is not written.
func xhttpDownloadJSON(d *model.XHTTPDownload) (map[string]any, error) {
	s, err := d.Settings()
	if err != nil {
		return nil, err
	}
	out := map[string]any{"server": d.Address, "server_port": d.Port}
	xhttpBaseJSON(out, s.Host, s.Path, s.XHTTPExtra)
	if tl := tlsJSON(d.TLS()); tl != nil {
		out["tls"] = tl
	}
	return out, nil
}

// xhttpBaseJSON writes the fork's V2RayXHTTPBaseOptions for host, path and x into out.
func xhttpBaseJSON(out map[string]any, host, path string, x model.XHTTPExtra) {
	setStr := func(k, v string) {
		if v != "" {
			out[k] = v
		}
	}
	setRange := func(m map[string]any, k string, r model.XHTTPRange) {
		if !r.Set {
			return
		}
		if r.From == r.To {
			m[k] = r.From
		} else {
			m[k] = fmt.Sprintf("%d-%d", r.From, r.To)
		}
	}
	setStr("host", host)
	setStr("path", path)
	if len(x.Headers) > 0 {
		h := make(map[string]any, len(x.Headers))
		for k, v := range x.Headers {
			h[k] = v
		}
		out["headers"] = h
	}
	if x.XPaddingBytes.Set {
		setRange(out, "x_padding_bytes", x.XPaddingBytes)
	} else {
		out["x_padding_bytes"] = "100-1000"
	}
	if x.XPaddingObfsMode {
		out["x_padding_obfs_mode"] = true
	}
	setStr("x_padding_key", x.XPaddingKey)
	setStr("x_padding_header", x.XPaddingHeader)
	setStr("x_padding_placement", x.XPaddingPlacement)
	setStr("x_padding_method", x.XPaddingMethod)
	setStr("uplink_http_method", x.UplinkHTTPMethod)
	// Xray's sessionIDPlacement/sessionIDKey are the fork's session_placement/session_key.
	setStr("session_placement", x.SessionIDPlacement)
	setStr("session_key", x.SessionIDKey)
	setStr("session_id_table", x.SessionIDTable)
	setRange(out, "session_id_length", x.SessionIDLength)
	setStr("seq_placement", x.SeqPlacement)
	setStr("seq_key", x.SeqKey)
	setStr("uplink_data_placement", x.UplinkDataPlacement)
	setStr("uplink_data_key", x.UplinkDataKey)
	setRange(out, "uplink_chunk_size", x.UplinkChunkSize)
	if x.NoGRPCHeader {
		out["no_grpc_header"] = true
	}
	setRange(out, "sc_max_each_post_bytes", x.ScMaxEachPostBytes)
	setRange(out, "sc_min_posts_interval_ms", x.ScMinPostsIntervalMs)
	xm := map[string]any{}
	setRange(xm, "max_concurrency", x.Xmux.MaxConcurrency)
	setRange(xm, "max_connections", x.Xmux.MaxConnections)
	setRange(xm, "c_max_reuse_times", x.Xmux.CMaxReuseTimes)
	setRange(xm, "h_max_request_times", x.Xmux.HMaxRequestTimes)
	setRange(xm, "h_max_reusable_secs", x.Xmux.HMaxReusableSecs)
	if x.Xmux.HKeepAlivePeriod != 0 {
		xm["h_keep_alive_period"] = x.Xmux.HKeepAlivePeriod
	}
	if len(xm) > 0 {
		out["xmux"] = xm
	}
}
