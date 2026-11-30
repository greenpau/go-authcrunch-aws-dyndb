package messaging

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"errors"
	"mime"
	"net"
	"net/http"
	"net/http/httptest"
	"net/mail"
	"strings"
	"testing"

	"github.com/emersion/go-sasl"
	"github.com/emersion/go-smtp"
	"github.com/greenpau/go-authcrunch/pkg/credentials"
	authmessaging "github.com/greenpau/go-authcrunch/pkg/messaging"
)

func TestSMTPTransportValidation(t *testing.T) {
	base := authmessaging.EmailProvider{
		Name: "test", Address: "127.0.0.1:2525", Protocol: "smtp",
		Passwordless: true, SenderEmail: "sender@example.test",
	}
	for _, test := range []struct {
		name  string
		alter func(*authmessaging.EmailProvider)
	}{
		{"remote plaintext", func(c *authmessaging.EmailProvider) { c.Address = "mail.example.test:2525" }},
		{"unverified loopback hostname", func(c *authmessaging.EmailProvider) { c.Address = "localhost:2525" }},
		{"invalid port", func(c *authmessaging.EmailProvider) { c.Address = "127.0.0.1:65536" }},
		{"plaintext auth", func(c *authmessaging.EmailProvider) { c.Passwordless, c.Credentials = false, "mail" }},
		{"invalid Bcc", func(c *authmessaging.EmailProvider) { c.BlindCarbonCopy = []string{"ignored\nfixture"} }},
	} {
		t.Run(test.name, func(t *testing.T) {
			config := base
			test.alter(&config)
			credential := &credentials.GenericCredential{Name: "mail", Username: "user", Password: "fixture"}
			if transport, err := newSMTPTransport(&config, credential); transport != nil || !errors.Is(err, ErrInvalid) {
				t.Fatal("invalid transport was configured", err)
			}
		})
	}
	if transport, err := newSMTPTransport(&base, nil); transport == nil || err != nil || transport.tls != nil {
		t.Fatal("passwordless loopback relay was rejected", err)
	}
}

type authenticatedDeliverySession struct {
	*deliverySession
	authenticated chan<- struct{}
}

func (*authenticatedDeliverySession) AuthMechanisms() []string { return []string{"PLAIN"} }

func (s *authenticatedDeliverySession) Auth(string) (sasl.Server, error) {
	return sasl.NewPlainServer(func(_ string, username, password string) error {
		if username != "smtp-user" || password != "smtp-password" {
			return errors.New("invalid fixture credential")
		}
		s.authenticated <- struct{}{}
		return nil
	}), nil
}

func TestSMTPTransportVerifiesTLSBeforeAuthentication(t *testing.T) {
	certFixture := httptest.NewTLSServer(http.NotFoundHandler())
	t.Cleanup(certFixture.Close)
	listener, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	authenticated := make(chan struct{}, 2)
	out := make(chan capturedMail, 2)
	backend := smtp.BackendFunc(func(*smtp.Conn) (smtp.Session, error) {
		return &authenticatedDeliverySession{deliverySession: &deliverySession{out: out}, authenticated: authenticated}, nil
	})
	server := smtp.NewServer(backend)
	t.Cleanup(func() { _ = server.Close() })
	tlsListener := tls.NewListener(listener, &tls.Config{
		Certificates: certFixture.TLS.Certificates, MinVersion: tls.VersionTLS12,
	})
	go func() { _ = server.Serve(tlsListener) }()
	transport, err := newSMTPTransport(&authmessaging.EmailProvider{
		Name: "transport", Address: listener.Addr().String(), Protocol: "smtps",
		SenderEmail: "sender@example.test", Credentials: "test-credentials",
	}, &credentials.GenericCredential{Name: "test-credentials", Username: "smtp-user", Password: "smtp-password"})
	if err != nil {
		t.Fatal(err)
	}
	message := &Message{Subject: "Test", Body: "Message", Recipients: []string{"alice@example.test"}}
	ctx, cancel := context.WithTimeout(t.Context(), queueTimeout)
	defer cancel()
	if err := transport.send(ctx, message); err == nil || len(authenticated) != 0 {
		t.Fatal("untrusted TLS connection used SMTP credentials", err)
	}

	// The test adds only this server certificate to its private TLS roots.
	roots := x509.NewCertPool()
	roots.AddCert(certFixture.Certificate())
	transport.tls.RootCAs = roots
	if err := transport.send(ctx, message); err != nil {
		t.Fatal("valid SMTP TLS transport failed", err)
	}
	if len(authenticated) != 1 || len(out) != 1 {
		t.Fatal("trusted TLS connection did not authenticate and send")
	}
}

func TestSMTPPreservesAndFoldsHeaderValues(t *testing.T) {
	cases := []struct {
		name    string
		sender  string
		subject string
	}{
		{"literal ASCII and escaped display name", strings.Repeat("\\\"", 256), "Release notes =?UTF-8?Q?literal?= follow"},
		{"Unicode split across words", strings.Repeat("Équipe 🚀 ", 20) + "support", strings.Repeat("Mise à jour suivie ", 20) + "terminée"},
	}
	for _, test := range cases {
		t.Run(test.name, func(t *testing.T) {
			transport, err := newSMTPTransport(&authmessaging.EmailProvider{
				Name: "transport", Address: "127.0.0.1:25", Protocol: "smtp", Passwordless: true,
				SenderEmail: "sender@example.test", SenderName: test.sender,
			}, nil)
			if err != nil {
				t.Fatal(err)
			}
			data := transport.formatMessage(&Message{
				Subject: test.subject, Body: "body", Recipients: []string{"user@example.test"},
			})
			headers, _, _ := strings.Cut(data, "\r\n\r\n")
			for _, line := range strings.Split(headers, "\r\n") {
				if len(line) > 998 || (strings.HasPrefix(line, " =?") && len(line) > 76) {
					t.Errorf("SMTP header line exceeds its limit: %d", len(line))
				}
			}
			message, err := mail.ReadMessage(strings.NewReader(data))
			if err != nil {
				t.Fatal(err)
			}
			decoder := new(mime.WordDecoder)
			subject, err := decoder.DecodeHeader(message.Header.Get("Subject"))
			if err != nil || subject != test.subject {
				t.Error("literal subject failed to round trip", err)
			}
			sender, err := message.Header.AddressList("From")
			if err != nil || len(sender) != 1 || sender[0].Name != test.sender {
				t.Error("sender display name failed to round trip", err)
			}
		})
	}
}
