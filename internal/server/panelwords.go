package server

import (
	"bytes"
	"encoding/json"
	"io/fs"
)

// panelWords is one of the daemon's sentences as the panel's dictionary for lang has it, or unchanged.
// The bot asks for a handful of sentences now and then, so the generated files (some 0.5 MB a language)
// are searched as text and nothing of them is kept: a parsed dictionary would cost a small router
// megabytes for good. The dictionary's keys are the English sentences, written as JSON strings.
func panelWords(ui fs.FS, lang, sentence string) string {
	if ui == nil || sentence == "" {
		return sentence
	}
	var key bytes.Buffer
	enc := json.NewEncoder(&key)
	enc.SetEscapeHTML(false)
	if enc.Encode(sentence) != nil {
		return sentence
	}
	want := append(bytes.TrimSpace(key.Bytes()), ':')
	for _, name := range []string{"i18n/" + lang + "/review.js", "i18n/" + lang + "/page-errors.js", "i18n/" + lang + "/page-updater.js", "i18n/" + lang + ".js"} {
		text, err := fs.ReadFile(ui, name)
		if err != nil {
			continue
		}
		at := bytes.Index(text, want)
		if at < 1 || text[at-1] == '\\' { // the end of a longer key that has a quote in it
			continue
		}
		var said string
		if json.NewDecoder(bytes.NewReader(text[at+len(want):])).Decode(&said) == nil && said != "" {
			return said
		}
	}
	return sentence
}
