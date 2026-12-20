package main

import (
    "encoding/json"
    "net/http"
)

// Exposes previously persisted observations; does not imply that the 0.6 detector is running.
func potentialScansAPI(w http.ResponseWriter, r *http.Request) {
    if r.Method != http.MethodGet {
        http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
        return
    }
    w.Header().Set("Content-Type", "application/json")
    w.Header().Set("Cache-Control", "no-store")
    _ = json.NewEncoder(w).Encode(storedScans())
}
