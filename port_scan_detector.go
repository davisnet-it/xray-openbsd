package main

import (
	"sync"
	"time"
)

const (
	scanWindow    = 60 * time.Second
	scanThreshold = 10
	maxScanPairs  = 1024
	maxScanPorts  = 1024
)

type scanPair struct {
	ports    map[uint16]time.Time
	lastSeen time.Time
	recorded int
}

var scanDetector = struct {
	sync.Mutex
	pairs map[string]*scanPair
}{
	pairs: make(map[string]*scanPair),
}

var scanQueue = make(chan ScanObservation, 256)

// Called once during application startup.
func startScanWorker(ctxDone <-chan struct{}, wg *sync.WaitGroup) {
	wg.Add(1)
	go func() {
		defer wg.Done()
		for {
			select {
			case observation := <-scanQueue:
				if err := persistScan(observation); err != nil {
					// Do not block packet capture.
					// Logging can be added here.
				}
			case <-ctxDone:
				return
			}
		}
	}()
}

func observePortScan(src, dst string, port uint16, now time.Time) {
	if port == 0 {
		return
	}

	key := src + "|" + dst

	scanDetector.Lock()

	pair := scanDetector.pairs[key]
	if pair == nil {
		if len(scanDetector.pairs) >= maxScanPairs {
			for k, p := range scanDetector.pairs {
				if now.Sub(p.lastSeen) > scanWindow {
					delete(scanDetector.pairs, k)
				}
			}
		}
		if len(scanDetector.pairs) >= maxScanPairs {
			scanDetector.Unlock()
			return
		}
		pair = &scanPair{ports: make(map[uint16]time.Time)}
		scanDetector.pairs[key] = pair
	}
        // A new observation window starts after 60 seconds of inactivity.
if !pair.lastSeen.IsZero() && now.Sub(pair.lastSeen) > scanWindow {
    clear(pair.ports)
    pair.recorded = 0
} else {
    for p, seen := range pair.ports {
        if now.Sub(seen) > scanWindow {
            delete(pair.ports, p)
        }
    }
    if len(pair.ports) == 0 {
        pair.recorded = 0
    }
} 

	if len(pair.ports) == 0 {
		pair.recorded = 0
	}

	if len(pair.ports) < maxScanPorts {
		pair.ports[port] = now
	}

	pair.lastSeen = now
	count := len(pair.ports)

	confirmed := count >= scanThreshold &&
		(pair.recorded == 0 || count >= pair.recorded+10)

	if confirmed {
		pair.recorded = count
	}

	scanDetector.Unlock()

	if confirmed {
		observation := ScanObservation{
			Source:        src,
			Destination:   dst,
			DistinctPorts: count,
			LastSeen:      now,
		}

		select {
		case scanQueue <- observation:
		default:
			// Queue full: never block packet capture.
		}
	}
}
