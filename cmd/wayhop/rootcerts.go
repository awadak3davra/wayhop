package main

import "os"

// systemRoots are the places Go looks for root certificates on Linux (crypto/x509). entwareRoots is where
// Entware's ca-bundle, which the install line brings, puts them.
var (
	systemRoots = []string{
		"/etc/ssl/certs/ca-certificates.crt", "/etc/pki/tls/certs/ca-bundle.crt", "/etc/ssl/ca-bundle.pem",
		"/etc/pki/tls/cacert.pem", "/etc/pki/ca-trust/extracted/pem/tls-ca-bundle.pem", "/etc/ssl/cert.pem",
	}
	systemRootDirs = []string{"/etc/ssl/certs", "/etc/pki/tls/certs"}
	entwareRoots   = "/opt/etc/ssl/certs/ca-certificates.crt"
)

// useEntwareRoots points this process, and the core it starts, at Entware's root certificates when the
// firmware has none of its own. Neither looks under /opt by itself, so without this every list download
// and update check failed as an unknown certificate while curl on the same router worked.
func useEntwareRoots() {
	if os.Getenv("SSL_CERT_FILE") != "" || os.Getenv("SSL_CERT_DIR") != "" {
		return
	}
	for _, f := range systemRoots {
		if st, err := os.Stat(f); err == nil && st.Size() > 0 {
			return
		}
	}
	for _, d := range systemRootDirs {
		if e, err := os.ReadDir(d); err == nil && len(e) > 0 {
			return
		}
	}
	if st, err := os.Stat(entwareRoots); err == nil && st.Size() > 0 {
		_ = os.Setenv("SSL_CERT_FILE", entwareRoots)
	}
}
