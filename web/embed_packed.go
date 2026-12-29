//go:build packed_ui

package web

import (
	_ "embed"
	"io/fs"
	"sync"
)

//go:embed ui.zip
var packed []byte

var ui = sync.OnceValue(func() fs.FS {
	p, err := OpenPacked(packed)
	if err != nil {
		// ui.zip is embedded at build time; this cannot fail in a built binary.
		panic(err)
	}
	return p
})
