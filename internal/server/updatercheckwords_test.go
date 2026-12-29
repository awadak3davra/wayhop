package server

import (
	"io/fs"
	"os"
	"strings"
	"testing"

	"wayhop/internal/updater"
)

// Why the look for a new WayHop failed is told in the reader's language, in the panel and by the bot: each
// sentence is in page-updater.js's list and has its translation.
func TestWhyTheUpdateCheckFailedIsTranslated(t *testing.T) {
	page, err := os.ReadFile("../../web/dist/page-updater.js")
	if err != nil {
		t.Fatal(err)
	}
	said := []string{hintRefused, hintRoutingNeedsCore, hintNeedsCore, hintListOrExit, noChannelFeed, noChannelMissing,
		(&updater.FetchError{}).Summary()}
	for _, c := range []string{updater.CatDNS, updater.CatConnect, updater.CatTLS, updater.CatTimeout, updater.CatHTTP, updater.CatBody, updater.CatInvalid} {
		said = append(said, (&updater.FetchError{Attempts: []updater.Attempt{{Category: c}}}).Summary())
	}
	ui := os.DirFS("../../web/dist")
	langs, err := fs.Glob(ui, "i18n/*.js")
	if err != nil || len(langs) < 10 {
		t.Fatal(langs, err)
	}
	for _, s := range said {
		if !strings.Contains(string(page), `L("`+s+`")`) {
			t.Errorf("not in page-updater.js: %q", s)
		}
		for _, l := range langs {
			lang := strings.TrimSuffix(strings.TrimPrefix(l, "i18n/"), ".js")
			if lang != "en" && panelWords(ui, lang, s) == s {
				t.Errorf("%s has no words for %q", lang, s)
			}
		}
	}
}
