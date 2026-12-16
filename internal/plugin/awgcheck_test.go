package plugin

import (
	"strings"
	"testing"
)

func awgCheckErrors(f []AWGFinding) []string {
	var out []string
	for _, x := range f {
		if x.Level == "error" {
			out = append(out, x.Param+": "+x.Text)
		}
	}
	return out
}

// A valid 3.1 client has nothing to say.
func TestAWGCheck_ValidIsQuiet(t *testing.T) {
	if f := AWGCheck(awg31Endpoint().Params); len(f) != 0 {
		t.Fatalf("findings on a valid config: %+v", f)
	}
}

// Every settings value awgUAPI refuses is an error here too, so the panel never calls a config fine
// that the userspace path then refuses.
func TestAWGCheck_ErrorsCoverEveryRefusal(t *testing.T) {
	for _, c := range awgRefusalCases {
		if c.notSettings {
			continue
		}
		e := awg31Endpoint()
		c.mod(e.Params)
		if errs := awgCheckErrors(AWGCheck(e.Params)); len(errs) == 0 {
			t.Errorf("%s: no error", c.why)
		}
	}
}

// Everything is said at once, each against its setting.
func TestAWGCheck_SaysEverythingAtOnce(t *testing.T) {
	p := awg31Endpoint().Params
	p["jc"] = 200
	p["h2"] = "150000-350000"
	p["i2"] = "<x 1>"
	p["i4"] = "<r 70000>"
	errs := strings.Join(awgCheckErrors(AWGCheck(p)), "\n")
	for _, want := range []string{"Jc:", "H2:", "I2:", "I4:"} {
		if !strings.Contains(errs, want) {
			t.Errorf("no error for %s in:\n%s", want, errs)
		}
	}
}

// The warnings awgUAPI gives are warnings here, not errors: the tunnel runs with them.
func TestAWGCheck_Warnings(t *testing.T) {
	p := awg31Endpoint().Params
	p["s1"], p["s2"] = 40, 96
	p["random_trailers"] = true
	p["i1"] = "0xc0ffee00c0ffee00"
	f := AWGCheck(p)
	if errs := awgCheckErrors(f); len(errs) != 0 {
		t.Fatalf("errors: %v", errs)
	}
	got := map[string]bool{}
	for _, x := range f {
		got[x.Param] = true
	}
	for _, want := range []string{"S2", "RandomTrailers", "I1"} {
		if !got[want] {
			t.Errorf("no warning for %s: %+v", want, f)
		}
	}
	// With Jc 0 no junk is built, so Jmin above Jmax is not a problem.
	q := awg31Endpoint().Params
	q["jc"], q["jmin"], q["jmax"] = 0, 80, 40
	if errs := awgCheckErrors(AWGCheck(q)); len(errs) != 0 {
		t.Errorf("Jc 0: %v", errs)
	}
}
