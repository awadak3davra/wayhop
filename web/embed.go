// Package web embeds the built front-end assets so wayhop ships as a single binary.
//
// A plain build embeds dist as it is. A build for routers packs it first (go run ./web/pack) and is made
// with the tag packed_ui: the ten languages took nine megabytes of the program as plain text, on flash
// and in the memory an update unpacks into.
package web

import "io/fs"

// FS returns the embedded UI file system rooted at the dist directory.
func FS() fs.FS { return ui() }
