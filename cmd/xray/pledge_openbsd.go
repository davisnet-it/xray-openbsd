//go:build openbsd && cgo

package main

/*
#include <unistd.h>
#include <errno.h>
#include <stdlib.h>
*/
import "C"
import "fmt"
import "unsafe"

func applyWebPledge() error {
	// Only the unprivileged HTTP proxy is pledged. The backend still needs
	// subprocess execution, BPF capture and filesystem access.
	p := C.CString("stdio inet unix rpath")
	defer C.free(unsafe.Pointer(p))
	if C.pledge(p, nil) != 0 {
		return fmt.Errorf("pledge failed")
	}
	return nil
}
