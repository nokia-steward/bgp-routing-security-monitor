package rtr

import (
	"bufio"
	"bytes"
	"encoding/binary"
	"io"
	"runtime"
	"strings"
	"testing"
)

// rtrHeader returns an RTR header of the given PDU type and length.
func rtrHeader(pduType uint8, length uint32) []byte {
	hdr := make([]byte, rtrHeaderLen)
	hdr[0] = 2
	hdr[1] = pduType
	binary.BigEndian.PutUint32(hdr[4:8], length)
	return hdr
}

// A header announcing a PDU over maxPDULen is rejected before anything is
// allocated for its payload.
func TestReadPDURejectsOversizedLength(t *testing.T) {
	for _, length := range []uint32{maxPDULen + 1, 0x7fffffff, 0xffffffff} {
		r := bufio.NewReader(bytes.NewReader(rtrHeader(PDUASPA, length)))
		var m0, m1 runtime.MemStats
		runtime.ReadMemStats(&m0)
		_, _, _, payload, err := (&Client{}).readPDU(r)
		runtime.ReadMemStats(&m1)
		if err == nil || !strings.Contains(err.Error(), "> maximum") {
			t.Errorf("length %d: err %v, want the maximum named", length, err)
		}
		if payload != nil {
			t.Errorf("length %d: got a %d-byte payload, want none", length, len(payload))
		}
		if got := m1.TotalAlloc - m0.TotalAlloc; got > 1<<20 {
			t.Errorf("length %d: an oversized header allocated %d bytes", length, got)
		}
	}
}

// A PDU of exactly maxPDULen is still read whole.
func TestReadPDUAcceptsMaxLength(t *testing.T) {
	pdu := append(rtrHeader(PDUASPA, maxPDULen), make([]byte, maxPDULen-rtrHeaderLen)...)
	r := bufio.NewReader(bytes.NewReader(pdu))
	_, pduType, _, payload, err := (&Client{}).readPDU(r)
	if err != nil {
		t.Fatalf("a %d-byte PDU: %v", maxPDULen, err)
	}
	if pduType != PDUASPA || len(payload) != maxPDULen-rtrHeaderLen {
		t.Errorf("type %d payload %d bytes, want type %d and %d bytes", pduType, len(payload), PDUASPA, maxPDULen-rtrHeaderLen)
	}
	if _, err := r.ReadByte(); err != io.EOF {
		t.Errorf("bytes left after the PDU (err %v)", err)
	}
}
