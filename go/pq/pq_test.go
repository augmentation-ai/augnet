package pq

import (
	"bytes"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"math/big"
	"time"
	"net"
	"strings"
	"testing"
)

func TestPQRequireAcceptsX25519MLKEM768AndRefusesClassical(t *testing.T) {
	cert, err := NewNodeCert("relay-1.vpqn")
	if err != nil {
		t.Fatalf("NewNodeCert: %v", err)
	}
	pin := Fingerprint(cert.Certificate[0])

	// 1. Positive control: PQ client to PQRequire server succeeds with X25519MLKEM768.
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen: %v", err)
	}
	defer ln.Close()

	srvTLS := tls.NewListener(ln, ServerConfig(cert, PQRequire))
	done := make(chan error, 1)
	go func() {
		c, err := srvTLS.Accept()
		if err != nil {
			done <- err
			return
		}
		defer c.Close()
		tc := c.(*tls.Conn)
		if err := tc.Handshake(); err != nil {
			done <- err
			return
		}
		if !IsPQ(tc.ConnectionState()) {
			done <- errNotPQ
			return
		}
		done <- nil
	}()

	conn, err := tls.Dial("tcp", ln.Addr().String(), ClientConfig(PQRequire, pin))
	if err != nil {
		t.Fatalf("PQ dial failed: %v", err)
	}
	cs := conn.ConnectionState()
	conn.Close()
	if err := <-done; err != nil {
		t.Fatalf("server handshake: %v", err)
	}
	if cs.CurveID != tls.X25519MLKEM768 {
		t.Fatalf("got curve %v, want X25519MLKEM768", cs.CurveID)
	}
	if !IsPQ(cs) {
		t.Fatalf("IsPQ returned false for %v", cs.CurveID)
	}

	// 2. Negative control: classical-only X25519 client MUST be refused by PQRequire server.
	go func() {
		c, err := srvTLS.Accept()
		if err != nil {
			return
		}
		defer c.Close()
		_ = c.(*tls.Conn).Handshake()
	}()
	classicalCfg := &tls.Config{
		MinVersion:         tls.VersionTLS13,
		CurvePreferences:   []tls.CurveID{tls.X25519},
		InsecureSkipVerify: true,
	}
	c2, err := tls.Dial("tcp", ln.Addr().String(), classicalCfg)
	if err == nil {
		c2.Close()
		t.Fatalf("expected classical-only TLS dial to fail against PQRequire server, but it succeeded")
	}

	// 3. Valid-format 64-hex wrong pin, empty pin, and non-64-hex pin MUST ALL fail closed!
	for _, badPin := range []string{
		"",
		"not-valid-hex-pin",
		"0000000000000000",
		strings.Repeat("0", 64),
	} {
		go func() {
			c, err := srvTLS.Accept()
			if err != nil {
				return
			}
			defer c.Close()
			_ = c.(*tls.Conn).Handshake()
		}()
		cBad, err := tls.Dial("tcp", ln.Addr().String(), ClientConfig(PQRequire, badPin))
		if err == nil {
			cBad.Close()
			t.Fatalf("SECURITY FAILURE: ClientConfig accepted invalid/mismatched pin %q", badPin)
		}
	}
}

func TestHybridKEM768RoundTripAndTamperRejection(t *testing.T) {
	kp, err := GenerateHybridKEMKey()
	if err != nil {
		t.Fatalf("GenerateHybridKEMKey: %v", err)
	}
	pubBytes := kp.PublicBytes()
	if len(pubBytes) != HybridPubSize {
		t.Fatalf("pub size = %d, want %d", len(pubBytes), HybridPubSize)
	}

	ct, secretA, err := HybridEncapsulate(pubBytes, []byte("quantnet-hop-1"))
	if err != nil {
		t.Fatalf("HybridEncapsulate: %v", err)
	}
	if len(ct) != HybridCiphertextSize {
		t.Fatalf("ct size = %d, want %d", len(ct), HybridCiphertextSize)
	}

	secretB, err := kp.Decapsulate(ct, []byte("quantnet-hop-1"))
	if err != nil {
		t.Fatalf("Decapsulate: %v", err)
	}
	if !bytes.Equal(secretA, secretB) {
		t.Fatalf("shared secrets do not match")
	}

	// Context separation: different context yields different key.
	secretWrongCtx, err := kp.Decapsulate(ct, []byte("quantnet-hop-2"))
	if err != nil {
		t.Fatalf("Decapsulate wrong ctx: %v", err)
	}
	if bytes.Equal(secretA, secretWrongCtx) {
		t.Fatalf("expected distinct secrets for distinct context strings")
	}

	// Tampered ciphertext yields a completely different shared secret (implicit rejection).
	tampered := append([]byte(nil), ct...)
	tampered[len(tampered)-1] ^= 0xff
	secretTampered, err := kp.Decapsulate(tampered, []byte("quantnet-hop-1"))
	if err != nil {
		t.Fatalf("Decapsulate tampered: %v", err)
	}
	if bytes.Equal(secretA, secretTampered) {
		t.Fatalf("tampered ciphertext matched original secret")
	}
}

func makeCustomCert(t *testing.T, notBefore, notAfter time.Time, eku []x509.ExtKeyUsage, isCA bool) (tls.Certificate, string) {
	t.Helper()
	pub, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatalf("GenerateKey: %v", err)
	}
	tmpl := &x509.Certificate{
		SerialNumber:          big.NewInt(42),
		NotBefore:             notBefore,
		NotAfter:              notAfter,
		DNSNames:              []string{"relay-test.vpqn"},
		KeyUsage:              x509.KeyUsageDigitalSignature,
		ExtKeyUsage:           eku,
		BasicConstraintsValid: true,
		IsCA:                  isCA,
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, pub, priv)
	if err != nil {
		t.Fatalf("CreateCertificate: %v", err)
	}
	return tls.Certificate{Certificate: [][]byte{der}, PrivateKey: priv}, Fingerprint(der)
}

func TestClientConfigRejectsExpiredMissingEKUAndCACerts(t *testing.T) {
	now := time.Now()
	cases := []struct {
		name      string
		notBefore time.Time
		notAfter  time.Time
		eku       []x509.ExtKeyUsage
		isCA      bool
	}{
		{"expired", now.Add(-48 * time.Hour), now.Add(-24 * time.Hour), []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth}, false},
		{"not_yet_valid", now.Add(24 * time.Hour), now.Add(48 * time.Hour), []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth}, false},
		{"missing_server_auth_eku", now.Add(-time.Hour), now.Add(time.Hour), []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth}, false},
		{"is_ca", now.Add(-time.Hour), now.Add(time.Hour), []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth}, true},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			cert, pin := makeCustomCert(t, tc.notBefore, tc.notAfter, tc.eku, tc.isCA)
			ln, err := net.Listen("tcp", "127.0.0.1:0")
			if err != nil {
				t.Fatalf("listen: %v", err)
			}
			defer ln.Close()
			srv := tls.NewListener(ln, ServerConfig(cert, PQRequire))
			go func() {
				c, err := srv.Accept()
				if err != nil {
					return
				}
				defer c.Close()
				_ = c.(*tls.Conn).Handshake()
			}()
			conn, err := tls.Dial("tcp", ln.Addr().String(), ClientConfig(PQRequire, pin))
			if err == nil {
				conn.Close()
				t.Fatalf("expected handshake refusal for %s cert", tc.name)
			}
		})
	}
}

func TestServerConfigDisablesSessionTickets(t *testing.T) {
	cert, err := NewNodeCert("relay-tickets.vpqn")
	if err != nil {
		t.Fatalf("NewNodeCert: %v", err)
	}
	cfg := ServerConfig(cert, PQRequire)
	if !cfg.SessionTicketsDisabled {
		t.Fatalf("expected SessionTicketsDisabled=true on PQ server config")
	}
}

func TestClientConfigAcceptsUppercasePinAndRejectsWhitespaceOnly(t *testing.T) {
	cert, pin := makeCustomCert(t, time.Now().Add(-time.Hour), time.Now().Add(time.Hour), []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth}, false)
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen: %v", err)
	}
	defer ln.Close()
	srv := tls.NewListener(ln, ServerConfig(cert, PQRequire))
	go func() {
		c, err := srv.Accept()
		if err != nil {
			return
		}
		defer c.Close()
		_ = c.(*tls.Conn).Handshake()
	}()
	conn, err := tls.Dial("tcp", ln.Addr().String(), ClientConfig(PQRequire, strings.ToUpper(pin)))
	if err != nil {
		t.Fatalf("uppercase valid pin refused: %v", err)
	}
	conn.Close()

	go func() {
		c, err := srv.Accept()
		if err != nil {
			return
		}
		defer c.Close()
		_ = c.(*tls.Conn).Handshake()
	}()
	c2, err := tls.Dial("tcp", ln.Addr().String(), ClientConfig(PQRequire, "   "))
	if err == nil {
		c2.Close()
		t.Fatalf("whitespace-only pin accepted")
	}
}
