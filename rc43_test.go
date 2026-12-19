package main

import (
	"bytes"
	"encoding/binary"
	"testing"
)

func TestRC43FritzPCAPFlow(t *testing.T) {
	var b bytes.Buffer
	h := make([]byte, 24)
	binary.LittleEndian.PutUint32(h[:4], 0xa1b2c3d4)
	binary.LittleEndian.PutUint32(h[20:24], 1)
	b.Write(h)
	frame := make([]byte, 14+20+20+10)
	frame[12] = 8
	frame[14] = 0x45
	frame[16] = 0
	frame[17] = 50
	frame[23] = 6
	copy(frame[26:30], []byte{203, 0, 113, 134})
	copy(frame[30:34], []byte{192, 168, 10, 2})
	frame[46] = 0x50
	rec := make([]byte, 16)
	binary.LittleEndian.PutUint32(rec[8:12], uint32(len(frame)))
	b.Write(rec)
	b.Write(frame)
	flows, err := parseFritzFlows(&b, 10)
	if err != nil || len(flows) != 1 || flows[0].Client != "192.168.10.2" || flows[0].Remote != "203.0.113.134" || flows[0].Bytes != 10 || flows[0].Direction != "download" {
		t.Fatalf("flows=%+v err=%v", flows, err)
	}
}
