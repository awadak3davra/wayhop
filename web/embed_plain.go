//go:build !packed_ui

package web

import (
	"embed"
	"io/fs"
)

//go:embed dist
var dist embed.FS

func ui() fs.FS {
	sub, err := fs.Sub(dist, "dist")
	if err != nil {
		// dist is embedded at build time; this cannot fail in a built binary.
		panic(err)
	}
	return sub
}
