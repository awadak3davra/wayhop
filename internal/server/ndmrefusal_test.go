package server

import (
	"context"
	"testing"
)

// ndmc may exit 0 on a command NDM refused, and the refusal is then only its text. NDM words it with
// the subsystem that refused, "<Subsystem> error[<code>]: ...": known only for Command::Base, a
// refused save was reported as a configuration kept, and the next reboot took it back.
func TestNDMRefusalIsReadFromAnySubsystem(t *testing.T) {
	for _, out := range []string{
		"Command::Base error[7405600]: no such command: rout.",
		"Core::Configurator error[268369938]: unable to save the configuration.",
		"Network::RoutingTable error[1638407]: invalid gateway.",
		"Network::Interface::Repository: system failed [0xcffd0091].",
	} {
		runner := &exactKeeneticNDMCRunner{run: func(context.Context, string, string, ...string) (string, error) { return out + "\n", nil }}
		if _, err := runner.ParseBatch(context.Background(), []string{exactKeeneticSaveCommand}); err == nil {
			t.Errorf("a refused command was reported as done: %q", out)
		}
	}
	for _, out := range []string{"", "Core::Configurator: configuration saved.", "Network::RoutingTable: added static route: 203.0.113.9/32 via ISP."} {
		if exactKeeneticSemanticFailure(out) {
			t.Errorf("a done command was read as refused: %q", out)
		}
	}
}
