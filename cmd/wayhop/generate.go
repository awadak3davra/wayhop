package main

// `go generate ./cmd/wayhop` packs the panel for a build with the tag packed_ui (web/embed_packed.go): it
// stands at the command so that a package recipe, which generates for what it builds, does it by itself.
//
//go:generate go run -C ../.. ./web/pack
