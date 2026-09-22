//go:build !darwin

package keystore

// probeSafe is darwin-only in substance. Linux (libsecret over DBus) and
// Windows (wincred) both return an ERROR to the caller when there is no
// session or no credential store, which is what Available() is written to
// handle; neither interrupts the user to ask. See probe_darwin.go for the
// dialog that made this seam necessary.
func probeSafe() bool { return true }
