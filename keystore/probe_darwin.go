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
// Every uncertain case still answers false, which costs the machine-id
// fallback and never a dialog -- the direction this must fail in.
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
