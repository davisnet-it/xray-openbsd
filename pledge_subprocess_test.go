package main

import (
	"os"
	"os/exec"
	"strings"
	"testing"
)

// pledge is irreversible: never invoke it in the go test parent process.
func TestWebPledgeSubprocess(t *testing.T) {
	if os.Getenv("XRAY_PLEDGE_CHILD") == "1" {
		if err := applyWebPledge(); err != nil {
			t.Fatal(err)
		}
		return
	}
	cmd := exec.Command(os.Args[0], "-test.run=^TestWebPledgeSubprocess$", "-test.v")
	cmd.Env = append(os.Environ(), "XRAY_PLEDGE_CHILD=1")
	output, err := cmd.CombinedOutput()
	if err != nil {
		t.Fatalf("pledge child failed: %v: %s", err, strings.TrimSpace(string(output)))
	}
}
