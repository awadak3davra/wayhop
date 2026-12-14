// Package logring keeps the last lines written to a log in memory, for the panel's log view. Nothing
// here touches the disk: the router's flash is not a log store.
package logring

import (
	"bytes"
	"sync"
)

// maxLine caps one stored line; a longer one keeps its start and is marked cut.
const maxLine = 2048

// Ring is an io.Writer that keeps the last size complete lines written to it.
type Ring struct {
	mu      sync.Mutex
	size    int
	lines   []string
	partial []byte
}

// New is a Ring of size lines.
func New(size int) *Ring { return &Ring{size: size} }

// Daemon holds WayHop's own log: main writes the standard logger to it as well as to stderr.
var Daemon = New(1000)

// Write stores each complete line of p; the rest waits for its newline.
func (r *Ring) Write(p []byte) (int, error) {
	r.mu.Lock()
	defer r.mu.Unlock()
	data := p
	for len(data) > 0 {
		i := bytes.IndexByte(data, '\n')
		if i < 0 {
			if room := maxLine - len(r.partial); room > 0 {
				r.partial = append(r.partial, data[:min(room, len(data))]...)
			}
			break
		}
		if room := maxLine - len(r.partial); room > 0 {
			r.partial = append(r.partial, data[:min(room, i)]...)
		}
		r.push(string(bytes.TrimRight(r.partial, "\r")))
		r.partial = r.partial[:0]
		data = data[i+1:]
	}
	return len(p), nil
}

func (r *Ring) push(line string) {
	if len(line) >= maxLine {
		line += " …"
	}
	r.lines = append(r.lines, line)
	if over := len(r.lines) - r.size; over > 0 {
		r.lines = append(r.lines[:0:0], r.lines[over:]...)
	}
}

// Lines is a copy of the stored lines, oldest first.
func (r *Ring) Lines() []string {
	r.mu.Lock()
	defer r.mu.Unlock()
	return append([]string(nil), r.lines...)
}
