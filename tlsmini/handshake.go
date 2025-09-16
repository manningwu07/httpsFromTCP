package tlsmini

import (
	"bytes"
	"crypto/rand"
	"crypto/sha256"
	"encoding/binary"
	"fmt"
	"hash"
	"net"
)

// Handshake message types (subset)
const (
	hsClientHello       = 1
	hsServerHello       = 2
	hsCertificateFake   = 11 // used to carry raw RSA public key bytes
	hsServerHelloDone   = 14
	hsClientKeyExchange = 16
	hsFinished          = 20
)

// Cipher suite we "pretend" to use (RSA + AES_128_GCM_SHA256)
const tls_RSA_WITH_AES_128_GCM_SHA256 = 0x009c

type SecureConn struct {
	Conn         net.Conn
	ClientRandom []byte
	ServerRandom []byte

	// AEAD states (write=local -> peer, read=peer -> local)
	// On server:
	//   appWrite = server->client, appRead = client->server
	// On client:
	//   appWrite = client->server, appRead = server->client
	appWrite *AEADState
	appRead  *AEADState

	// Transcript hash (SHA-256) of handshake messages (handshake layer only)
	tHash hash.Hash
	role  string // "server" or "client"
}

func newTranscript() hash.Hash { return sha256.New() }

func (s *SecureConn) addHS(msg []byte) {
	s.tHash.Write(msg)
}

func hsWrap(t byte, body []byte) []byte {
	// Handshake header: type(1) + length(3)
	out := make([]byte, 4+len(body))
	out[0] = t
	out[1] = byte(len(body) >> 16)
	out[2] = byte(len(body) >> 8)
	out[3] = byte(len(body))
	copy(out[4:], body)
	return out
}

func hsUnwrap(b []byte) (t byte, body []byte, err error) {
	if len(b) < 4 {
		return 0, nil, fmt.Errorf("short handshake")
	}
	t = b[0]
	n := int(b[1])<<16 | int(b[2])<<8 | int(b[3])
	if len(b) < 4+n {
		return 0, nil, fmt.Errorf("bad handshake length")
	}
	return t, b[4 : 4+n], nil
}

func buildClientHello() ([]byte, []byte) {
	cr := make([]byte, 32)
	rand.Read(cr)
	body := make([]byte, 0, 64)
	body = append(body, TLS12Version[0], TLS12Version[1]) // version
	body = append(body, cr...) // random
	body = append(body, 0x00) // session id length (0)
	body = append(body, 0x00, 0x02, 0x00, 0x9c) // cipher suites length (2) + one suite 0x009C
	body = append(body, 0x01, 0x00) // compression methods length (1), null(0)
	return hsWrap(hsClientHello, body), cr
}

func parseClientHello(body []byte) (clientRandom []byte, err error) {
	if len(body) < 2+32+1 {
		return nil, fmt.Errorf("clienthello short")
	}
	// ignore version
	clientRandom = append([]byte{}, body[2:34]...)
	return clientRandom, nil
}

func buildServerHello(chosenSuite uint16) ([]byte, []byte) {
	sr := make([]byte, 32)
	rand.Read(sr)
	body := make([]byte, 0, 64)
	body = append(body, TLS12Version[0], TLS12Version[1]) // version
	body = append(body, sr...) //random
	body = append(body, 0x00) // session id length
	body = append(body, byte(chosenSuite>>8), byte(chosenSuite)) // cipher suite
	body = append(body, 0x00) // compression null
	return hsWrap(hsServerHello, body), sr
}

func parseServerHello(body []byte) (serverRandom []byte, suite uint16, err error) {
	if len(body) < 2+32+1+2+1 {
		return nil, 0, fmt.Errorf("serverhello short")
	}
	serverRandom = append([]byte{}, body[2:34]...)
	suite = binary.BigEndian.Uint16(body[34+1 : 34+1+2])
	return serverRandom, suite, nil
}

// "fake certificate": handshake type 11, body is RSAPublicKey{N,E} in our own TLV.
func buildFakeCertificate(pub RSAPublicKey) []byte {
	key := MarshalPublicKey(pub)
	return hsWrap(hsCertificateFake, key)
}

func parseFakeCertificate(body []byte) (RSAPublicKey, error) {
	return UnmarshalPublicKey(body)
}

func buildServerHelloDone() []byte {
	return hsWrap(hsServerHelloDone, nil)
}

func buildClientKeyExchange(encPremaster []byte) []byte {
	// For RSA, body is: 2-byte length + opaque encrypted premaster
	body := make([]byte, 2+len(encPremaster))
	binary.BigEndian.PutUint16(body[0:2], uint16(len(encPremaster)))
	copy(body[2:], encPremaster)
	return hsWrap(hsClientKeyExchange, body)
}

func parseClientKeyExchange(body []byte) ([]byte, error) {
	if len(body) < 2 {
		return nil, fmt.Errorf("cke short")
	}
	n := int(binary.BigEndian.Uint16(body[0:2]))
	if len(body) < 2+n {
		return nil, fmt.Errorf("cke bad len")
	}
	return append([]byte{}, body[2:2+n]...), nil
}

// Finished verify_data = PRF(master, "client finished" or "server finished", Hash(handshakes))[:12]
func buildFinished(master []byte, label string, transcript []byte) []byte {
	verify := tlsPRF(master, label, transcript, 12)
	return hsWrap(hsFinished, verify)
}

func parseFinished(body []byte) []byte {
	return append([]byte{}, body...)
}

type ServerConfig struct {
	RSAPriv *RSAPrivateKey
}

type ClientConfig struct {
	// I just accept it, but real TLS has validation.
}

func ServerHandshake(conn net.Conn, cfg ServerConfig) (*SecureConn, error) {
	sc := &SecureConn{Conn: conn, role: "server", tHash: newTranscript()}

	// Read ClientHello (record: handshake)
	r, err := ReadRecord(conn)
	if err != nil {
		return nil, err
	}
	LogRecord("srv<-", r)
	if r.Type != ContentTypeHandshake {
		return nil, fmt.Errorf("expected handshake")
	}
	ht, body, err := hsUnwrap(r.Payload)
	if err != nil || ht != hsClientHello {
		return nil, fmt.Errorf("bad clienthello: %v", err)
	}
	sc.addHS(r.Payload)
	cr, err := parseClientHello(body)
	if err != nil {
		return nil, err
	}
	sc.ClientRandom = cr
	fmt.Printf("[hs][server] got ClientHello, clientRandom[0..4]=%x\n", cr[:4])

	// Send ServerHello
	sh, sr := buildServerHello(tls_RSA_WITH_AES_128_GCM_SHA256)
	sc.ServerRandom = sr
	if err := WriteRecord(conn, &Record{Type: ContentTypeHandshake, Version: TLS12Version, Payload: sh}); err != nil {
		return nil, err
	}
	sc.addHS(sh)
	fmt.Printf("[hs][server] sent ServerHello, serverRandom[0..4]=%x\n", sr[:4])

	// Send "Certificate" (fake: carries public key)
	cert := buildFakeCertificate(cfg.RSAPriv.Public)
	if err := WriteRecord(conn, &Record{Type: ContentTypeHandshake, Version: TLS12Version, Payload: cert}); err != nil {
		return nil, err
	}
	sc.addHS(cert)

	// Send ServerHelloDone
	shd := buildServerHelloDone()
	if err := WriteRecord(conn, &Record{Type: ContentTypeHandshake, Version: TLS12Version, Payload: shd}); err != nil {
		return nil, err
	}
	sc.addHS(shd)

	// Read ClientKeyExchange
	r, err = ReadRecord(conn)
	if err != nil {
		return nil, err
	}
	LogRecord("srv<-", r)
	if r.Type != ContentTypeHandshake {
		return nil, fmt.Errorf("expected handshake (cke)")
	}
	ht, body, err = hsUnwrap(r.Payload)
	if err != nil || ht != hsClientKeyExchange {
		return nil, fmt.Errorf("bad cke: %v", err)
	}
	sc.addHS(r.Payload)
	encPremaster, err := parseClientKeyExchange(body)
	if err != nil {
		return nil, err
	}
	preMaster, err := RSADecryptPKCS1v15(cfg.RSAPriv, encPremaster)
	if err != nil {
		return nil, err
	}
	if len(preMaster) != 48 {
		return nil, fmt.Errorf("premaster size %d", len(preMaster))
	}
	fmt.Printf("[hs][server] premaster[0..4]=%x\n", preMaster[:4])

	// Derive keys
	master, cKey, sKey, cIV, sIV := DeriveKeys(preMaster, sc.ClientRandom, sc.ServerRandom)
	fmt.Printf("[keys][server] master[0..4]=%x cKey=%x sKey=%x\n", master[:4], cKey[:4], sKey[:4])

	// Read ChangeCipherSpec
	r, err = ReadRecord(conn)
	if err != nil {
		return nil, err
	}
	LogRecord("srv<-", r)
	if r.Type != ContentTypeChangeCipherSpec || len(r.Payload) != 1 || r.Payload[0] != 1 {
		return nil, fmt.Errorf("expected CCS")
	}

	// Initialize AEAD now (client->server read, server->client write)
	appRead, _ := NewAEADState(cKey, cIV, true)
	appWrite, _ := NewAEADState(sKey, sIV, true)
	appRead.ResetSeq()
	appWrite.ResetSeq()
	sc.appRead = appRead
	sc.appWrite = appWrite

	// Read Finished (encrypted Handshake)
	r, err = ReadRecord(conn)
	if err != nil {
		return nil, err
	}
	LogRecord("srv<-enc", r)
	if r.Type != ContentTypeHandshake {
		return nil, fmt.Errorf("expected encrypted handshake finished")
	}
	pt, err := sc.appRead.DecryptRecord(r)
	if err != nil {
		return nil, err
	}
	ht, finBody, err := hsUnwrap(pt)
	if err != nil || ht != hsFinished {
		return nil, fmt.Errorf("bad finished")
	}
	receivedVerify := parseFinished(finBody)

	// Verify client's finished
	tr := sc.tHash.Sum(nil)
	expected := tlsPRF(master, "client finished", tr, 12)
	if !bytes.Equal(expected, receivedVerify) {
		return nil, fmt.Errorf("finished verify mismatch")
	}
	fmt.Printf("[hs][server] verified client Finished\n")

	// 9) Send ChangeCipherSpec
	if err := WriteRecord(conn, &Record{Type: ContentTypeChangeCipherSpec, Version: TLS12Version, Payload: []byte{1}}); err != nil {
		return nil, err
	}
	// 10) Send Finished
	tr2 := sc.tHash.Sum(nil) // same transcript (no Finished included)
	sf := buildFinished(master, "server finished", tr2)
	if err := WriteRecord(conn, sc.appWrite.EncryptRecord(ContentTypeHandshake, TLS12Version, sf)); err != nil {
		return nil, err
	}
	fmt.Printf("[hs][server] sent Finished\n")

	return sc, nil
}

func ClientHandshake(conn net.Conn, _ ClientConfig) (*SecureConn, error) {
	cc := &SecureConn{Conn: conn, role: "client", tHash: newTranscript()}

	// Send ClientHello
	ch, cr := buildClientHello()
	cc.ClientRandom = cr
	if err := WriteRecord(conn, &Record{Type: ContentTypeHandshake, Version: TLS12Version, Payload: ch}); err != nil {
		return nil, err
	}
	cc.addHS(ch)
	fmt.Printf("[hs][client] sent ClientHello, clientRandom[0..4]=%x\n", cr[:4])

	// Read ServerHello
	r, err := ReadRecord(conn)
	if err != nil {
		return nil, err
	}
	LogRecord("cli<-", r)
	if r.Type != ContentTypeHandshake {
		return nil, fmt.Errorf("expected handshake")
	}
	ht, body, err := hsUnwrap(r.Payload)
	if err != nil || ht != hsServerHello {
		return nil, fmt.Errorf("bad serverhello")
	}
	cc.addHS(r.Payload)
	sr, suite, err := parseServerHello(body)
	if err != nil {
		return nil, err
	}
	if suite != tls_RSA_WITH_AES_128_GCM_SHA256 {
		return nil, fmt.Errorf("unsupported suite")
	}
	cc.ServerRandom = sr
	fmt.Printf("[hs][client] got ServerHello, serverRandom[0..4]=%x\n", sr[:4])

	// Read "Certificate" (fake with pubkey)
	r, err = ReadRecord(conn)
	if err != nil {
		return nil, err
	}
	LogRecord("cli<-", r)
	if r.Type != ContentTypeHandshake {
		return nil, fmt.Errorf("expected handshake cert")
	}
	ht, body, err = hsUnwrap(r.Payload)
	if err != nil || ht != hsCertificateFake {
		return nil, fmt.Errorf("expected fake cert")
	}
	cc.addHS(r.Payload)
	serverPub, err := parseFakeCertificate(body)
	if err != nil {
		return nil, err
	}

	// Read ServerHelloDone
	r, err = ReadRecord(conn)
	if err != nil {
		return nil, err
	}
	LogRecord("cli<-", r)
	if r.Type != ContentTypeHandshake {
		return nil, fmt.Errorf("expected handshake shd")
	}
	ht, _, err = hsUnwrap(r.Payload)
	if err != nil || ht != hsServerHelloDone {
		return nil, fmt.Errorf("expected serverhello_done")
	}
	cc.addHS(r.Payload)

	// Create premaster, encrypt with server RSA, send ClientKeyExchange
	preMaster := make([]byte, 48)
	// First two bytes = client version (TLS 1.2)
	preMaster[0] = TLS12Version[0]
	preMaster[1] = TLS12Version[1]
	rand.Read(preMaster[2:])
	enc, err := RSAEncryptPKCS1v15(serverPub, preMaster)
	if err != nil {
		return nil, err
	}
	cke := buildClientKeyExchange(enc)
	if err := WriteRecord(conn, &Record{Type: ContentTypeHandshake, Version: TLS12Version, Payload: cke}); err != nil {
		return nil, err
	}
	cc.addHS(cke)
	fmt.Printf("[hs][client] sent ClientKeyExchange, premaster[0..4]=%x\n", preMaster[:4])

	// Derive keys
	master, cKey, sKey, cIV, sIV := DeriveKeys(preMaster, cc.ClientRandom, cc.ServerRandom)
	fmt.Printf("[keys][client] master[0..4]=%x cKey=%x sKey=%x\n", master[:4], cKey[:4], sKey[:4])

	// Send ChangeCipherSpec
	if err := WriteRecord(conn, &Record{Type: ContentTypeChangeCipherSpec, Version: TLS12Version, Payload: []byte{1}}); err != nil {
		return nil, err
	}

	// Initialize AEAD 
	appWrite, _ := NewAEADState(cKey, cIV, false)
	appRead, _ := NewAEADState(sKey, sIV, false)
	appWrite.ResetSeq()
	appRead.ResetSeq()
	cc.appWrite = appWrite
	cc.appRead = appRead

	// Send encrypted finished
	tr := cc.tHash.Sum(nil)
	cf := buildFinished(master, "client finished", tr)
	if err := WriteRecord(conn, cc.appWrite.EncryptRecord(ContentTypeHandshake, TLS12Version, cf)); err != nil {
		return nil, err
	}
	fmt.Printf("[hs][client] sent Finished\n")

	// Read server CCS
	r, err = ReadRecord(conn)
	if err != nil {
		return nil, err
	}
	LogRecord("cli<-", r)
	if r.Type != ContentTypeChangeCipherSpec {
		return nil, fmt.Errorf("expected CCS from server")
	}

	// Read server Finished (encrypted)
	r, err = ReadRecord(conn)
	if err != nil {
		return nil, err
	}
	LogRecord("cli<-enc", r)
	if r.Type != ContentTypeHandshake {
		return nil, fmt.Errorf("expected encrypted Finished from server")
	}
	pt, err := cc.appRead.DecryptRecord(r)
	if err != nil {
		return nil, err
	}
	ht, body, err = hsUnwrap(pt)
	if err != nil || ht != hsFinished {
		return nil, fmt.Errorf("bad server finished")
	}
	received := parseFinished(body)
	tr2 := cc.tHash.Sum(nil)
	expected := tlsPRF(master, "server finished", tr2, 12)
	if !bytes.Equal(expected, received) {
		return nil, fmt.Errorf("server finished mismatch")
	}
	fmt.Printf("[hs][client] verified server Finished\n")

	return cc, nil
}

// Application data helpers:

func (s *SecureConn) WriteAppData(b []byte) error {
	rec := s.appWrite.EncryptRecord(ContentTypeApplicationData, TLS12Version, b)
	return WriteRecord(s.Conn, rec)
}

func (s *SecureConn) ReadAppData() ([]byte, error) {
	for {
		r, err := ReadRecord(s.Conn)
		if err != nil {
			return nil, err
		}
		LogRecord(s.role+"<-app", r)
		if r.Type != ContentTypeApplicationData {
			// ignore alerts
			continue
		}
		return s.appRead.DecryptRecord(r)
	}
}