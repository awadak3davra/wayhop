// Command pack writes web/ui.zip, the panel as a build with the tag packed_ui embeds it. Run it from the
// repository's root before such a build:
//
//	go run ./web/pack && go build -tags packed_ui ./cmd/wayhop
package main

import (
	"bytes"
	"log"
	"os"

	"wayhop/internal/uimin"
	"wayhop/web"
)

func main() {
	var b bytes.Buffer
	if err := web.Pack(&b, os.DirFS("web/dist"), uimin.Minify); err != nil {
		log.Fatal(err)
	}
	if err := os.WriteFile("web/ui.zip", b.Bytes(), 0o644); err != nil { //nolint:gosec // the panel's public files
		log.Fatal(err)
	}
}
