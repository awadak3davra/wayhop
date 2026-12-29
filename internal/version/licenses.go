package version

import _ "embed"

// ThirdParty is the notice of the code of others inside this binary, which their licenses ask to go
// with it. `wayhop licenses` prints it. A new module in go.mod needs its entry: the test asks for it.
//
//go:embed third_party.txt
var ThirdParty string
