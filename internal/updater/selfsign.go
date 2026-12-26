package updater

import (
	"context"
	"crypto/ed25519"
	"encoding/base64"
	"errors"
	"fmt"
	"slices"
	"strings"
)

// selfsign.go checks WayHop's own releases against the maintainer's signature.
//
// GitHub's digest says the download is the file on the release, and no mirror can forge that. It does
// not say who put the file there: a leaked token that may write releases replaces the archive and its
// digest together, and a router with automatic updates on would run the result as root. The release
// workflow signs SHA256SUMS.txt with a key such a token cannot read, and bootstrap.sh has always
// checked it where the router has usign or signify; the panel's update does the same everywhere.

const releaseSumsName = "SHA256SUMS.txt"

// releaseKey is the key of packaging/feed/keys/wayhop.pub, which bootstrap.sh carries as well. A
// variable for the tests alone.
var releaseKey = "RWRPIiBbFocxjpgLjnQqmDCLsl6UIxNQbLKar75vb/65X5BEh5lnqbxL"

// notOurs marks a refusal of what the release carries, as against a list that could not be read.
func notOurs(err error) error { return fmt.Errorf("not confirmed as WayHop's own release: %w", err) }

// signedRepo reports whether repo is the one whose releases carry that signature. A repository of the
// operator's own (updater.self_repo) has no key here and keeps GitHub's digest alone.
func signedRepo(repo string) bool { return strings.EqualFold(repo, DefaultSelfRepo) }

// assetOfTag refuses an archive of another version than tag. The signature covers the archive's name, not
// the release it lies on: an older release's files, list and signature included, put under a newer tag
// would pass it and take the router back to a build with known holes. bootstrap.sh builds the name from
// the tag and so never had the question.
func assetOfTag(tag, name string) error {
	if !strings.HasPrefix(strings.ToLower(name), "wayhop-"+strings.ToLower(strings.TrimPrefix(tag, "v"))+"-") {
		return notOurs(fmt.Errorf("release %s carries %s, which is another version", tag, name))
	}
	return nil
}

// checkReleaseSignature requires rel's checksum list to be signed and to name asset with the digest
// GitHub reports for it.
func (u *Updater) checkReleaseSignature(ctx context.Context, rel Release, asset Asset) error {
	var sums, sig *Asset
	for _, a := range slices.Concat(rel.Assets, rel.signed) {
		switch a.Name {
		case releaseSumsName:
			sums = &a
		case releaseSumsName + ".sig":
			sig = &a
		}
	}
	if sums == nil || sig == nil {
		return notOurs(fmt.Errorf("release %s carries no signed %s, so there is no telling who built %s", rel.Tag, releaseSumsName, asset.Name))
	}
	check := func(via *Updater) error {
		list, err := via.download(ctx, sums.URL, maxSumsBytes)
		if err != nil {
			return fmt.Errorf("download %s: %w", releaseSumsName, err)
		}
		signature, err := via.download(ctx, sig.URL, 4<<10)
		if err != nil {
			return fmt.Errorf("download %s.sig: %w", releaseSumsName, err)
		}
		if err := verifyUsign(releaseKey, list, signature); err != nil {
			return notOurs(fmt.Errorf("%s of %s: %w", releaseSumsName, rel.Tag, err))
		}
		if err := sumsAgree(list, releaseSumsName, asset); err != nil {
			return notOurs(err)
		}
		return nil
	}
	err := check(u)
	if err != nil && len(u.Mirrors) > 1 && check(&Updater{hc: u.hc, Mirrors: []string{""}}) == nil {
		return nil // a mirror had answered with something of its own
	}
	return err
}

// verifyUsign checks an OpenBSD signify / OpenWrt usign signature: a comment line, then base64 of
// "Ed", an 8-byte key id and the ed25519 signature. pub is the same with the public key.
func verifyUsign(pub string, msg, sigFile []byte) error {
	key, err := base64.StdEncoding.DecodeString(pub)
	if err != nil || len(key) != 2+8+ed25519.PublicKeySize {
		return errors.New("the release key of this build is malformed")
	}
	_, line, _ := strings.Cut(strings.TrimSpace(string(sigFile)), "\n")
	sig, err := base64.StdEncoding.DecodeString(strings.TrimSpace(line))
	if err != nil || len(sig) != 2+8+ed25519.SignatureSize || string(sig[:2]) != "Ed" {
		return errors.New("its signature is not a signature file")
	}
	if string(sig[2:10]) != string(key[2:10]) {
		return errors.New("it is signed with a key that is not WayHop's")
	}
	if !ed25519.Verify(ed25519.PublicKey(key[10:]), msg, sig[10:]) {
		return errors.New("its signature does not match")
	}
	return nil
}
