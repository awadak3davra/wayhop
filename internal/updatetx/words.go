package updatetx

import (
	"strconv"
	"strings"
	"time"

	"wayhop/internal/localtz"
)

// Phrase is one sentence of a result as the panel and the bot say it: a key of their dictionary, with
// {0} and {1} for its values.
type Phrase struct {
	Tpl  string   `json:"tpl"`
	Args []string `json:"args,omitempty"`
}

// Words are the sentences a result is told in.
type Words []Phrase

// In joins the sentences, each put into the reader's language by say.
func (w Words) In(say func(sentence string) string) string {
	out := make([]string, 0, len(w))
	for _, p := range w {
		s := say(p.Tpl)
		for i, a := range p.Args {
			s = strings.ReplaceAll(s, "{"+strconv.Itoa(i)+"}", a)
		}
		out = append(out, s)
	}
	return strings.Join(out, " ")
}

// The sentences. web/dist/page-updater.js lists them for the translators; a test holds the two together.
const (
	saidRolledBack = "The update to {0} was rolled back at {1}."
	saidFailed     = "The update to {0} failed at {1}."
	saidNoStart    = "The new version does not start on this router."
	saidSilent     = "The new version started, but its panel did not answer."
	saidOther      = "Another program answers at the panel's address."
	saidReboots    = "The router restarted twice before the new version had answered."
	saidPutBack    = "The previous version was put back."
	saidNotPutBack = "The previous version was not put back: if WayHop misbehaves, run its installer again."
	saidPM         = "The package manager could not download or install the new version. Check the router's internet connection and free space, then try again."
	saidLists      = "The package lists could not be refreshed, so nothing new was installed. Check the router's internet connection, then try again."
	saidHeld       = "The package manager keeps the installed version: it is pinned or held there."
	saidUnpin      = "Over SSH, “{0}” allows updates again."
	saidNoRoom     = "The new version could not be put in place."
	saidNoDownload = "The new version could not be downloaded, and nothing was changed. Check the router's internet connection, then try again."
	saidUnsigned   = "The downloaded release could not be confirmed as WayHop's own, so it was not installed and nothing was changed. Try again later; if this repeats, tell the WayHop project."
)

// causes are the ways a reason begins, as verify.sh and the installers write it. judged marks those
// after which the new build was in place, so the reader is told whether the previous one is back.
var causes = []struct {
	begins, say string
	judged      bool
}{
	{"the new build does not stay running", saidNoStart, true},
	{"the new build is not running", saidNoStart, true},
	{"the new build did not start", saidNoStart, true},
	{"the new build runs but does not answer", saidSilent, true},
	{"the new build did not answer", saidSilent, true},
	{"something else answers on ", saidOther, true},
	{"the router restarted again before the new build had proved itself", saidReboots, true},
	{"the package manager exited ", saidPM, false},
	{"the package lists could not all be refreshed", saidLists, false},
	{"the package manager installed nothing new", saidHeld, false},
	{"the new binary could not take the name", saidNoRoom, false},
	{"not confirmed as WayHop's own release", saidUnsigned, false},
	{"download ", saidNoDownload, false},
	{"lookup wayhop ", saidNoDownload, false},
}

// Words is a result worth telling: a rollback or a failure, recent enough to still be news (a week).
// nil for a success or an old result. Reason stays as it was written, for the details: it is English,
// with exit codes and paths, and a reason no cause knows is told as it is.
//
// The time is written in now's zone, with that zone named: a caller passes now in the router's zone
// (localtz.Location). Go's own time.Local is UTC on Keenetic and OpenWrt, so a rollback the router's
// clock put at 22:20 in UTC+3 was reported as 19:20, beside bot times that were right.
func (r Result) Words(now time.Time) Words {
	first := map[string]string{"rolled_back": saidRolledBack, "failed": saidFailed}[r.Result]
	if first == "" || r.At == 0 || now.Sub(time.Unix(r.At, 0)) > 7*24*time.Hour {
		return nil
	}
	to := r.To // a tag, a package's version, or the installers' whole --version line
	if ver, _ := ParseVersionLine(to); ver != "" {
		to = ver
	}
	if to == "" {
		to = "?"
	}
	at := time.Unix(r.At, 0).In(now.Location())
	w := Words{{first, []string{to, at.Format("2006-01-02 15:04") + " (" + localtz.Label(at) + ")"}}}
	judged, known := true, false
	for _, c := range causes {
		if strings.HasPrefix(r.Reason, c.begins) {
			w, judged, known = append(w, Phrase{Tpl: c.say}), c.judged, true
			if c.say == saidHeld && r.By == "apk" {
				w = append(w, Phrase{saidUnpin, []string{"apk add wayhop"}})
			}
			break
		}
	}
	if !known && r.Reason != "" {
		w = append(w, Phrase{"{0}", []string{strings.TrimSuffix(r.Reason, ".") + "."}})
	}
	switch {
	case r.Result == "rolled_back":
		w = append(w, Phrase{Tpl: saidPutBack})
	case known && judged:
		w = append(w, Phrase{Tpl: saidNotPutBack})
	}
	return w
}

// Note is Words in English.
func (r Result) Note(now time.Time) string {
	return r.Words(now).In(func(s string) string { return s })
}
