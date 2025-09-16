package tlsmini

import (
	"encoding/binary"
	"fmt"
	"io"
	"net"
)

// TLS content types
const (
	ContentTypeChangeCipherSpec = 20
	ContentTypeAlert            = 21
	ContentTypeHandshake        = 22
	ContentTypeApplicationData  = 23
)

var TLS12Version = [2]byte{0x03, 0x03}

type Record struct {
	Type    byte
	Version [2]byte
	Payload []byte
}

// Read one TLS-like record from conn.
func ReadRecord(conn net.Conn) (*Record, error) {
	header := make([]byte, 5)
	if _, err := io.ReadFull(conn, header); err != nil {
		return nil, err
	}
	typ := header[0]
	ver := [2]byte{header[1], header[2]}
	length := binary.BigEndian.Uint16(header[3:5])
	if length > 1<<14 { // sanity (TLS max record 16k)
		return nil, fmt.Errorf("record too large: %d", length)
	}
	payload := make([]byte, length)
	if _, err := io.ReadFull(conn, payload); err != nil {
		return nil, err
	}
	return &Record{Type: typ, Version: ver, Payload: payload}, nil
}

// Write one TLS-like record to conn.
func WriteRecord(conn net.Conn, r *Record) error {
	if len(r.Payload) > 1<<14 {
		return fmt.Errorf("payload too large: %d", len(r.Payload))
	}
	out := make([]byte, 5+len(r.Payload))
	out[0] = r.Type
	out[1] = r.Version[0]
	out[2] = r.Version[1]
	binary.BigEndian.PutUint16(out[3:5], uint16(len(r.Payload)))
	copy(out[5:], r.Payload)
	_, err := conn.Write(out)
	return err
}

// Debug log helper
func LogRecord(prefix string, r *Record) {
	fmt.Printf("[record] %s type=%d ver=%02x%02x len=%d\n",
		prefix, r.Type, r.Version[0], r.Version[1], len(r.Payload))
}