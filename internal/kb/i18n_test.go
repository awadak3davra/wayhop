package kb

import (
	"encoding/json"
	"os"
	"path/filepath"
	"testing"
)

// TestEveryEntryHasARussianText keeps the Log analysis cards translated. The panel shows an entry's
// title, explanation and fix through its dictionary (web/dist/page-diagnostics.js kbCard -> hcText),
// keyed by the English exactly as written here, so an entry added or reworded without a Russian text
// would reach the Russian panel in English (UI review cycle 2, wave 7). The other languages fall back
// to English and are not required.
func TestEveryEntryHasARussianText(t *testing.T) {
	path := filepath.Join("..", "..", "web", "i18n", "ru.json")
	raw, err := os.ReadFile(path)
	if os.IsNotExist(err) {
		t.Skipf("%s is not in this tree", path)
	}
	if err != nil {
		t.Fatalf("read %s: %v", path, err)
	}
	var ru map[string]string
	if err := json.Unmarshal(raw, &ru); err != nil {
		t.Fatalf("parse %s: %v", path, err)
	}
	for _, e := range Entries() {
		for field, text := range map[string]string{"title": e.Title, "explanation": e.Explanation, "fix": e.Fix} {
			if text == "" {
				continue
			}
			if v, ok := ru[text]; !ok || v == "" {
				t.Errorf("kb %s: %s has no Russian text in web/i18n/ru.json: %q", e.ID, field, text)
			}
		}
	}
}
