package updater

import "context"

// feedonly.go is the build a distribution's own feed carries (version.Channel): programs come from the
// router's package manager and from nowhere else. Every way to GitHub ends here, at the two metadata
// calls and the two downloads, so no caller has to remember the rule.

// ErrFeedOnly is the refusal. It is a NativeManagedError because it is the same kind of answer: a
// property of this installation, not a download that failed.
var ErrFeedOnly = &NativeManagedError{Msg: "this WayHop comes from the router's package feed, so it installs and updates programs only with the router's package manager"}

type forServerKey struct{}

// ForServer marks a lookup made for a server the operator is setting up over SSH. Nothing of it
// lands on the router, so a feed build may make it.
func ForServer(ctx context.Context) context.Context {
	return context.WithValue(ctx, forServerKey{}, true)
}

// feedOnlyErr is ErrFeedOnly when this build may not make the request of ctx, else nil.
func (u *Updater) feedOnlyErr(ctx context.Context) error {
	if !u.FeedOnly || ctx.Value(forServerKey{}) != nil {
		return nil
	}
	return ErrFeedOnly
}
