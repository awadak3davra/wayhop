module wayhop

go 1.26.0

toolchain go1.27.5

// x/crypto >= 0.57 needs go 1.26; keep the runtime defaults (GODEBUG) the module had under go 1.22.
godebug default=go1.22

require golang.org/x/crypto v0.57.0

require golang.org/x/sys v0.48.0 // indirect
