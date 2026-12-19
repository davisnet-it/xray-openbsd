package main

import (
	"sync"
	"time"
)

type reputationTCPKey struct {
	ip   string
	port uint16
}

type reputationTCPState struct {
	clientNext uint32
	serverNext uint32
	synAckSeen bool
	expires    time.Time
}

var reputationTCP = struct {
	sync.Mutex
	connections map[reputationTCPKey]reputationTCPState
}{
	connections: make(map[reputationTCPKey]reputationTCPState),
}

const (
	reputationHandshakeTimeout = 10 * time.Second
	reputationHandshakeMax     = 8192
)

func reputationHandshakeInbound(
	ip string,
	port uint16,
	seq uint32,
	ack uint32,
	flags byte,
	now time.Time,
) {
	key := reputationTCPKey{ip: ip, port: port}

	reputationTCP.Lock()

	// New SYN, without ACK.
	if flags&0x12 == 0x02 {
		if len(reputationTCP.connections) >= reputationHandshakeMax {
			reputationTCPCleanup(now)
		}

		if len(reputationTCP.connections) < reputationHandshakeMax {
			reputationTCP.connections[key] = reputationTCPState{
				clientNext: seq + 1,
				expires:    now.Add(reputationHandshakeTimeout),
			}
		}

		reputationTCP.Unlock()
		return
	}

	state, found := reputationTCP.connections[key]

	if !found || !now.Before(state.expires) {
		delete(reputationTCP.connections, key)
		reputationTCP.Unlock()
		return
	}

	// Final ACK: validate both TCP sequence and acknowledgment.
	if state.synAckSeen &&
		flags&0x10 != 0 &&
		flags&0x02 == 0 &&
		flags&0x04 == 0 &&
		seq == state.clientNext &&
		ack == state.serverNext {

		delete(reputationTCP.connections, key)
		reputationTCP.Unlock()

		reputationGuardObserve(ip, now)
		return
	}

	reputationTCP.Unlock()
}

func reputationHandshakeOutbound(
	ip string,
	port uint16,
	seq uint32,
	ack uint32,
	flags byte,
	now time.Time,
) {
	if flags&0x12 != 0x12 || flags&0x04 != 0 {
		return
	}

	key := reputationTCPKey{ip: ip, port: port}

	reputationTCP.Lock()
	defer reputationTCP.Unlock()

	state, found := reputationTCP.connections[key]
	if !found || !now.Before(state.expires) {
		return
	}

	if ack != state.clientNext {
		return
	}

	state.serverNext = seq + 1
	state.synAckSeen = true
	reputationTCP.connections[key] = state
}

// Called with reputationTCP mutex already held.
func reputationTCPCleanup(now time.Time) {
	for key, state := range reputationTCP.connections {
		if !now.Before(state.expires) {
			delete(reputationTCP.connections, key)
		}
	}
}
