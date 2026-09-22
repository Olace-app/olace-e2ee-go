//go:build darwin

package keystore

import (
	"os"
	"path/filepath"
	"strings"
)

// probeSafe reports whether it is safe to run the availability probe.
//
// WHY THIS EXISTS: the probe writes, and on macOS go-keyring writes by
// shelling out to /usr/bin/security, which asks the Security framework
// for the default keychain. When there is no default keychain to be
// found, Security does not return an error to the caller -- it puts a
// MODAL DIALOG in front of whoever is at the Mac:
//
//	A keychain cannot be found to store "olace-probe-keystore-available."
//	                                             [Cancel] [Reset To Defaults]
//
// Observed on a real Mac, 2026-09-22. A background daemon must not be
// able to do that. It is a prompt from a process the person may not
// recognise, it arrives with no context, and its prominent button
// rewrites their keychain configuration. The whole point of Available()
// is to decide quietly whether to degrade to the machine-id fallback,
// and the package header already says that is the intended behaviour on
// a host with no usable keystore session. Asking the user is the one
// thing it should never do.
//
// Keychain resolution follows $HOME, which is what makes a cheap check
// possible. Measured the same day, read-only, on the same Mac:
//
//	HOME=<real>     security list-keychains  -> login.keychain-db, System.keychain
//	                security default-keychain -> login.keychain-db
//	HOME=<scratch>  security list-keychains  -> System.keychain only
//	                security default-keychain -> "A default keychain could not
//	                                              be found."
//
// So a stat under $HOME answers it, with no subprocess, no new
// dependency and nothing that could itself raise a dialog.
//
// It looks for ANY keychain file rather than login.keychain-db alone: a
// default keychain can legitimately be renamed, and refusing those hosts
// would push a working Mac onto the weaker machine-id key for no reason.
//
// WHAT THIS DOES AND DOES NOT COVER, because the difference is where
// someone would otherwise spend a day. The condition detected is exactly
// "no keychain FILE under $HOME/Library/Keychains" -- nothing more. So:
//
//	redirected or empty HOME, no keychain files   caught, and measured above
//	a keychain file present but CORRUPT           not caught, still possible
//	a keychain file present but not the DEFAULT   not caught, still possible
//
// The last two pass this gate and can still reach the dialog. That is a
// narrowing, not an elimination, and it is deliberately not called a fix
// for "a broken keychain": this detects a MISSING one. Closing the rest
// would mean asking Security what the default keychain is, which is the
// question that raises the dialog in the first place.
//
// Within the condition it does test, every uncertain answer is false --
// no HOME, an unreadable directory, no keychain files -- which costs the
// machine-id fallback the package header already documents and never a
// dialog. That is the direction this must fail in.
func probeSafe() bool {
	home, err := os.UserHomeDir()
	if err != nil || home == "" {
		return false
	}
	entries, err := os.ReadDir(filepath.Join(home, "Library", "Keychains"))
	if err != nil {
		// No Keychains directory at all. This is the scratch-HOME and
		// sandboxed-HOME case, and it is exactly where the dialog fires.
		return false
	}
	for _, e := range entries {
		name := e.Name()
		if strings.HasSuffix(name, ".keychain-db") || strings.HasSuffix(name, ".keychain") {
			return true
		}
	}
	return false
}
