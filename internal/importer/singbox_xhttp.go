package importer

import (
	"encoding/json"
	"fmt"
	"sort"
	"strings"

	"wayhop/internal/model"
)

// A sing-box-extended outbound's XHTTP transport read back into the model, the inverse of
// generator/xhttp.go: the model keeps XHTTP as Xray describes it (model/xhttp.go), so the fork's
// snake_case options (option/v2ray_transport.go at v1.14.6-extended-2.7.4, V2RayXHTTPBaseOptions and
// V2RayXHTTPDownloadOptions) go back to the SplitHTTPConfig names an extra= carries, and the fork's
// "download" to Xray's downloadSettings.

// xhttpForkNames are the fork's base option names the generator writes, with Xray's name for each.
var xhttpForkNames = map[string]string{
	"headers": "headers", "x_padding_bytes": "xPaddingBytes", "x_padding_obfs_mode": "xPaddingObfsMode",
	"x_padding_key": "xPaddingKey", "x_padding_header": "xPaddingHeader", "x_padding_placement": "xPaddingPlacement",
	"x_padding_method": "xPaddingMethod", "uplink_http_method": "uplinkHTTPMethod",
	"session_placement": "sessionIDPlacement", "session_key": "sessionIDKey", "session_id_table": "sessionIDTable",
	"session_id_length": "sessionIDLength", "seq_placement": "seqPlacement", "seq_key": "seqKey",
	"uplink_data_placement": "uplinkDataPlacement", "uplink_data_key": "uplinkDataKey",
	"uplink_chunk_size": "uplinkChunkSize", "no_grpc_header": "noGRPCHeader",
	"sc_max_each_post_bytes": "scMaxEachPostBytes", "sc_min_posts_interval_ms": "scMinPostsIntervalMs",
}

// xhttpForkXmuxNames are the fork's xmux names (V2RayXHTTPXmuxOptions) with Xray's.
var xhttpForkXmuxNames = map[string]string{
	"max_concurrency": "maxConcurrency", "max_connections": "maxConnections", "c_max_reuse_times": "cMaxReuseTimes",
	"h_max_request_times": "hMaxRequestTimes", "h_max_reusable_secs": "hMaxReusableSecs",
	"h_keep_alive_period": "hKeepAlivePeriod",
}

// xhttpForkServerOnly are base options only an XHTTP server reads; a client has nothing to carry.
var xhttpForkServerOnly = map[string]bool{"no_sse_header": true, "sc_max_buffered_posts": true,
	"sc_stream_up_server_secs": true, "server_max_header_bytes": true, "trusted_x_forwarded_for": true}

// xhttpDefaultPadding is the x_padding_bytes the generator writes when the model has none (Xray's
// default); read back, it is no setting, so the model comes back as it went out.
const xhttpDefaultPadding = "100-1000"

// xhttpFromSingbox is the model's XHTTP transport for the fork's transport block t, refused where a
// share link with the same settings would be (xhttpTransport).
func xhttpFromSingbox(t map[string]any) (*model.Transport, error) {
	extra := xhttpXrayFields(t)
	switch dl := t["download"].(type) {
	case nil:
	case map[string]any:
		ds, err := xhttpDownloadFromSingbox(dl)
		if err != nil {
			return nil, fmt.Errorf("transport.download: %w", err)
		}
		extra["downloadSettings"] = ds
	default:
		return nil, fmt.Errorf("transport.download is not an object")
	}
	raw := ""
	if len(extra) > 0 {
		b, err := json.Marshal(extra)
		if err != nil {
			return nil, fmt.Errorf("transport xhttp: %w", err)
		}
		raw = string(b)
	}
	return xhttpTransport(sbStr(t, "host"), sbStr(t, "path"), sbStr(t, "mode"), raw)
}

// xhttpXrayFields are the fork's base options in t under Xray's names. A value left at its zero (as
// the fork's own example writes every field) is no setting.
func xhttpXrayFields(t map[string]any) map[string]any {
	out := map[string]any{}
	for fork, xray := range xhttpForkNames {
		if v, ok := t[fork]; ok && !sbZero(v) {
			out[xray] = v
		}
	}
	if out["xPaddingBytes"] == xhttpDefaultPadding {
		delete(out, "xPaddingBytes")
	}
	if xm, ok := t["xmux"].(map[string]any); ok {
		x := map[string]any{}
		for fork, xray := range xhttpForkXmuxNames {
			if v, ok := xm[fork]; ok && !sbZero(v) {
				x[xray] = v
			}
		}
		if len(x) > 0 {
			out["xmux"] = x
		}
	}
	return out
}

// xhttpDownloadTLSKeys are the tls fields of a download connection Xray's downloadSettings can say
// (model.XHTTPDownloadTLS, XHTTPDownloadReality). Anything else there (pins, ECH, fragmentation, a
// client certificate) is refused rather than dropped: the download connection would check less, or
// show more, than the config meant it to.
var xhttpDownloadTLSKeys = map[string]bool{"enabled": true, "server_name": true, "insecure": true, "alpn": true,
	"utls": true, "reality": true}

// xhttpDownloadFromSingbox is Xray's downloadSettings for the fork's download dl.
func xhttpDownloadFromSingbox(dl map[string]any) (map[string]any, error) {
	ds := map[string]any{"address": sbStr(dl, "server"), "port": sbInt(dl, "server_port"), "network": "xhttp"}
	settings := xhttpXrayFields(dl)
	if h := sbStr(dl, "host"); h != "" {
		settings["host"] = h
	}
	if p := sbStr(dl, "path"); p != "" {
		settings["path"] = p
	}
	if len(settings) > 0 {
		ds["xhttpSettings"] = settings
	}
	tl, ok := dl["tls"].(map[string]any)
	if !ok || !sbBool(tl, "enabled") {
		return ds, nil
	}
	var extra []string
	for k, v := range tl {
		if !xhttpDownloadTLSKeys[k] && !sbZero(v) {
			extra = append(extra, "tls."+k)
		}
	}
	if len(extra) > 0 {
		sort.Strings(extra)
		return nil, fmt.Errorf("%s not carried for the download connection", strings.Join(extra, ", "))
	}
	// No server fallback for the name: the fork names the download server by default (tls.NewClient
	// with options2.Server), so an absent server_name stays absent.
	t := tlsFromSingbox(dl, "")
	set := func(m map[string]any, k, v string) {
		if v != "" {
			m[k] = v
		}
	}
	if t.Type == "reality" {
		r := map[string]any{}
		set(r, "serverName", t.SNI)
		set(r, "fingerprint", t.Fingerprint)
		set(r, "publicKey", t.PublicKey)
		set(r, "shortId", t.ShortID)
		ds["security"], ds["realitySettings"] = "reality", r
		return ds, nil
	}
	s := map[string]any{}
	set(s, "serverName", t.SNI)
	set(s, "fingerprint", t.Fingerprint)
	if t.Insecure {
		s["allowInsecure"] = true
	}
	if len(t.ALPN) > 0 {
		s["alpn"] = t.ALPN
	}
	ds["security"], ds["tlsSettings"] = "tls", s
	return ds, nil
}

// xhttpSingboxNotes names what an outbound's XHTTP transport set that Xray's settings, and so the
// model, have no field for: the fork's domain_strategy, its HTTP/3 congestion_controller and cwnd,
// and a download's detour (an outbound of the config it came from). The import goes ahead without
// them, and the note says so.
func xhttpSingboxNotes(ob map[string]any) []string {
	t, ok := ob["transport"].(map[string]any)
	if !ok || !strings.EqualFold(sbStr(t, "type"), model.TransportXHTTP) {
		return nil
	}
	known := func(k string) bool {
		_, base := xhttpForkNames[k]
		return base || xhttpForkServerOnly[k] || k == "xmux" || k == "host" || k == "path"
	}
	var dropped []string
	for k, v := range t {
		if !known(k) && k != "type" && k != "mode" && k != "download" && !sbZero(v) {
			dropped = append(dropped, k)
		}
	}
	if dl, ok := t["download"].(map[string]any); ok {
		for k, v := range dl {
			if !known(k) && k != "server" && k != "server_port" && k != "tls" && !sbZero(v) {
				dropped = append(dropped, "download."+k)
			}
		}
	}
	if len(dropped) == 0 {
		return nil
	}
	sort.Strings(dropped)
	return []string{"transport xhttp: " + strings.Join(dropped, ", ") +
		" not carried (Xray's XHTTP settings have no such field)"}
}

// sbZero reports a JSON value that sets nothing: absent, false, 0, "", or an empty list or object.
func sbZero(v any) bool {
	switch t := v.(type) {
	case nil:
		return true
	case bool:
		return !t
	case float64:
		return t == 0
	case string:
		return t == ""
	case []any:
		return len(t) == 0
	case map[string]any:
		return len(t) == 0
	}
	return false
}
