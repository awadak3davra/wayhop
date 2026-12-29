//go:build !linux

package rtwatch

import "context"

// RulesRemoved never tells here: there is no rtnetlink.
func RulesRemoved(context.Context) <-chan struct{} { return nil }

// LinksTurned never tells here either.
func LinksTurned(context.Context, func(name string) bool) <-chan string { return nil }
