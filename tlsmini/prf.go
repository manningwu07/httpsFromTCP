package tlsmini

import (
	"crypto/hmac"
	"crypto/sha256"
)

// P_hash per TLS 1.2 (SHA-256)
func pHash(secret, seed []byte, outLen int) []byte {
	var result []byte
	A := seed
	for len(result) < outLen {
		h := hmac.New(sha256.New, secret)
		h.Write(A)
		A = h.Sum(nil)

		h2 := hmac.New(sha256.New, secret)
		h2.Write(A)
		h2.Write(seed)
		result = append(result, h2.Sum(nil)...)
	}
	return result[:outLen]
}

// TLS 1.2 PRF using SHA-256
func tlsPRF(secret []byte, label string, seed []byte, outLen int) []byte {
	full := make([]byte, 0, len(label)+len(seed))
	full = append(full, []byte(label)...)
	full = append(full, seed...)
	return pHash(secret, full, outLen)
}

// Derive master and traffic keys for AES-128-GCM.
// Returns: master(48), cKey(16), sKey(16), cIV(4), sIV(4)
func DeriveKeys(preMaster, clientRandom, serverRandom []byte) (master, cKey, sKey, cIV, sIV []byte) {
	seedMS := append(append([]byte{}, clientRandom...), serverRandom...)
	master = tlsPRF(preMaster, "master secret", seedMS, 48)

	seedKE := append(append([]byte{}, serverRandom...), clientRandom...)
	keyBlock := tlsPRF(master, "key expansion", seedKE, 16+16+4+4)
	cKey = keyBlock[0:16]
	sKey = keyBlock[16:32]
	cIV = keyBlock[32:36]
	sIV = keyBlock[36:40]
	return
}