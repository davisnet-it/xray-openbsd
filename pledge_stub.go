//go:build !openbsd || !cgo

package main

import "errors"

// For cross-compiled CGO_DISABLED builds the unprivileged web proxy remains
// unpledged. Native OpenBSD CGO builds enable pledge via pledge_openbsd.go.
func applyWebPledge() error { return nil }

var _ = errors.New
