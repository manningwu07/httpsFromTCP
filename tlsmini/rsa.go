package tlsmini

import (
	"crypto/rand"
	"encoding/binary"
	"errors"
	"fmt"
	"math/big"
)

type RSAPublicKey struct {
	N *big.Int
	E int
}

type RSAPrivateKey struct {
	Public RSAPublicKey
	D      *big.Int
}

// small RSA key (e=65537) for testing purposes
func GenerateRSA(bits int) (*RSAPrivateKey, error) {
	e := 65537 // Should be set to function but I don't really care
	E := big.NewInt(int64(e))
	var p, q *big.Int
	var err error
	for {
		p, err = rand.Prime(rand.Reader, bits/2)
		if err != nil {
			return nil, err
		}
		q, err = rand.Prime(rand.Reader, bits/2)
		if err != nil {
			return nil, err
		}
		if p.Cmp(q) != 0 {
			break
		}
	}
	n := new(big.Int).Mul(p, q)
	pm1 := new(big.Int).Sub(p, big.NewInt(1))
	qm1 := new(big.Int).Sub(q, big.NewInt(1))
	phi := new(big.Int).Mul(pm1, qm1)
	D := new(big.Int).ModInverse(E, phi)
	if D == nil {
		return nil, errors.New("no mod inverse for e")
	}
	return &RSAPrivateKey{
		Public: RSAPublicKey{N: n, E: e},
		D:      D,
	}, nil
}

// Encrypt premaster secret
func RSAEncryptPKCS1v15(pub RSAPublicKey, msg []byte) ([]byte, error) {
	k := (pub.N.BitLen() + 7) / 8
	if len(msg) > k-11 {
		return nil, fmt.Errorf("message too long: %d > %d", len(msg), k-11)
	}
	// EM = 0x00 || 0x02 || PS || 0x00 || M
	em := make([]byte, k)
	em[0] = 0x00
	em[1] = 0x02
	psLen := k - 3 - len(msg)
	ps := make([]byte, psLen)
	// Fill PS with non-zero random bytes
	for i := range psLen {
		b := byte(0)
		for b == 0 {
			_, _ = rand.Read(ps[i : i+1])
			b = ps[i]
		}
	}
	copy(em[2:], ps)
	em[2+psLen] = 0x00
	copy(em[3+psLen:], msg)

	m := new(big.Int).SetBytes(em)
	e := big.NewInt(int64(pub.E))
	c := new(big.Int).Exp(m, e, pub.N)
	out := c.Bytes()
	if len(out) < k {
		// left pad with zeros
		pad := make([]byte, k-len(out))
		out = append(pad, out...)
	}
	return out, nil
}

// Decrypt premaster secret
func RSADecryptPKCS1v15(priv *RSAPrivateKey, ciphertext []byte) ([]byte, error) {
	k := (priv.Public.N.BitLen() + 7) / 8
	if len(ciphertext) != k {
		return nil, fmt.Errorf("bad ciphertext length: %d != %d", len(ciphertext), k)
	}
	c := new(big.Int).SetBytes(ciphertext)
	m := new(big.Int).Exp(c, priv.D, priv.Public.N)
	em := m.Bytes()
	if len(em) < k {
		pad := make([]byte, k-len(em))
		em = append(pad, em...)
	}
	// Parse 0x00 0x02 PS 0x00 M
	if !(len(em) >= 11 && em[0] == 0x00 && em[1] == 0x02) {
		return nil, errors.New("invalid RSA padding")
	}
	i := 2
	for ; i < len(em); i++ {
		if em[i] == 0x00 {
			break
		}
	}
	if i < 10 || i >= len(em)-1 {
		return nil, errors.New("invalid PS separator")
	}
	return em[i+1:], nil
}

// Helpers to serialize/deserialize public key
func MarshalPublicKey(pub RSAPublicKey) []byte {
	nBytes := pub.N.Bytes()
	out := make([]byte, 2+len(nBytes)+4)
	binary.BigEndian.PutUint16(out[0:2], uint16(len(nBytes)))
	copy(out[2:2+len(nBytes)], nBytes)
	binary.BigEndian.PutUint32(out[2+len(nBytes):], uint32(pub.E))
	return out
}

func UnmarshalPublicKey(b []byte) (RSAPublicKey, error) {
	if len(b) < 2 {
		return RSAPublicKey{}, errors.New("bad pubkey")
	}
	nLen := int(binary.BigEndian.Uint16(b[0:2]))
	if len(b) < 2+nLen+4 {
		return RSAPublicKey{}, errors.New("bad pubkey length")
	}
	n := new(big.Int).SetBytes(b[2 : 2+nLen])
	e := int(binary.BigEndian.Uint32(b[2+nLen:]))
	return RSAPublicKey{N: n, E: e}, nil
}