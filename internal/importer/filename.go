package importer

import (
	"path"
	"strings"

	"wayhop/internal/model"
)

// NameAfterFile names the one connection of a file after the file, unless the file's text names it: a
// .conf has nowhere to say a name, and five of one provider would all read "WireGuard 192.0.2.10". The
// file name is text from outside and is cleaned as any imported name (cleanName).
func NameAfterFile(eps []model.Endpoint, file string) {
	if len(eps) != 1 || !namedByImporter(&eps[0]) {
		return
	}
	file = file[strings.LastIndexAny(file, `/\`)+1:]
	switch ext := path.Ext(file); strings.ToLower(ext) {
	case ".conf", ".ovpn", ".json", ".txt", ".yaml", ".yml":
		file = file[:len(file)-len(ext)]
	}
	if n := strings.TrimSpace(cleanName(strings.ToValidUTF8(file, ""))); n != "" {
		eps[0].Name = n
	}
}

// namedByImporter reports that e's name is the one made up here from its protocol and address.
func namedByImporter(e *model.Endpoint) bool {
	switch e.Name {
	case "", e.Server, "WireGuard " + e.Server, "AmneziaWG " + e.Server, strings.ToUpper(string(e.Protocol)) + " " + e.Server:
		return true
	}
	return false
}
