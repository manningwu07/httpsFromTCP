package tlsmini

import (
	"crypto/aes"
	"crypto/cipher"
	"encoding/binary"
	"fmt"
)

// AEAD AES-GCM for TLS 1.2 style records.
// Nonce = fixedIV(4) || seq(8). AAD = seq(8)||type(1)||ver(2)||len(2)
// Payload = explicit_nonce(8) || ciphertext || tag(16)

type AEADState struct {
	aead       cipher.AEAD
	fixedIV    []byte // 4 bytes
	writeSeq   uint64
	readSeq    uint64
	isServer   bool // for logging
	localRole  string
	remoteRole string
}

func NewAEADState(key, fixedIV []byte, isServer bool) (*AEADState, error) {
	block, err := aes.NewCipher(key)
	if err != nil {
		return nil, err
	}
	a, err := cipher.NewGCM(block)
	if err != nil {
		return nil, err
	}
	role := "client"
	peer := "server"
	if isServer {
		role, peer = "server", "client"
	}
	fmt.Printf("[aead] init %s->%s keyLen=%d fixedIV=%x\n", role, peer, len(key), fixedIV)
	return &AEADState{aead: a, fixedIV: fixedIV, isServer: isServer, localRole: role, remoteRole: peer}, nil
}

func (s *AEADState) nonce(seq uint64) []byte {
	nonce := make([]byte, 12)
	copy(nonce[0:4], s.fixedIV)
	binary.BigEndian.PutUint64(nonce[4:], seq)
	return nonce
}

func (s *AEADState) aad(seq uint64, typ byte, ver [2]byte, plainLen int) []byte {
	aad := make([]byte, 13)
	binary.BigEndian.PutUint64(aad[0:8], seq)
	aad[8] = typ
	aad[9] = ver[0]
	aad[10] = ver[1]
	binary.BigEndian.PutUint16(aad[11:13], uint16(plainLen))
	return aad
}

func (s *AEADState) EncryptRecord(typ byte, ver [2]byte, plaintext []byte) *Record {
	seq := s.writeSeq
	s.writeSeq++

	nonce := s.nonce(seq)
	aad := s.aad(seq, typ, ver, len(plaintext))
	explicit := make([]byte, 8)
	binary.BigEndian.PutUint64(explicit, seq)
	ct := s.aead.Seal(nil, nonce, plaintext, aad)
	payload := append(explicit, ct...)
	rec := &Record{Type: typ, Version: ver, Payload: payload}
	fmt.Printf("[aead] %s encrypt type=%d seq=%d plain=%d ct+tag=%d\n",
		s.localRole, typ, seq, len(plaintext), len(ct))
	return rec
}

func (s *AEADState) DecryptRecord(r *Record) ([]byte, error) {
	if len(r.Payload) < 8+16 {
		return nil, fmt.Errorf("short AEAD payload")
	}
	seq := s.readSeq
	s.readSeq++

	explicit := r.Payload[:8]
	_ = explicit
	nonce := s.nonce(seq)
	total := len(r.Payload) - 8
	if total < s.aead.Overhead() {
		return nil, fmt.Errorf("bad AEAD length")
	}
	plainLen := total - s.aead.Overhead()
	aad := s.aad(seq, r.Type, r.Version, plainLen)
	pt, err := s.aead.Open(nil, nonce, r.Payload[8:], aad)
	if err != nil {
		return nil, fmt.Errorf("aead open: %w", err)
	}
	fmt.Printf("[aead] %s decrypt type=%d seq=%d plain=%d\n",
		s.localRole, r.Type, seq, len(pt))
	return pt, nil
}

func (s *AEADState) ResetSeq() {
	s.writeSeq = 0
	s.readSeq = 0
}