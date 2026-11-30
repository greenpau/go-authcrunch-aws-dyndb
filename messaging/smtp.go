package messaging

import (
	"context"
	"crypto/rand"
	"crypto/tls"
	"encoding/base64"
	"fmt"
	"mime"
	"net"
	"net/mail"
	"net/netip"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/emersion/go-sasl"
	"github.com/emersion/go-smtp"
	"github.com/greenpau/go-authcrunch-aws-dyndb/dynamo"
	"github.com/greenpau/go-authcrunch/pkg/credentials"
	authmessaging "github.com/greenpau/go-authcrunch/pkg/messaging"
)

const smtpQuitTimeout = time.Second

type smtpTransport struct {
	address    string
	sender     string
	fromHeader string
	bcc        []string
	tls        *tls.Config
	credential *credentials.GenericCredential
}

func newSMTPTransport(provider *authmessaging.EmailProvider, credential *credentials.GenericCredential) (*smtpTransport, error) {
	if provider == nil {
		return nil, ErrInvalid
	}
	config := *provider
	config.Templates = nil
	if config.Validate() != nil || !validMailAddress(config.SenderEmail) ||
		(config.SenderName != "" && !dynamo.ValidText(config.SenderName, 512)) {
		return nil, ErrInvalid
	}
	host, port, err := net.SplitHostPort(config.Address)
	portNumber, portErr := strconv.ParseUint(port, 10, 16)
	if err != nil || portErr != nil || portNumber == 0 || !dynamo.ValidText(host, 253) {
		return nil, ErrInvalid
	}
	if config.Protocol == "smtp" {
		ip, err := netip.ParseAddr(host)
		if err != nil || !ip.IsLoopback() || !config.Passwordless {
			return nil, ErrInvalid
		}
	}
	for _, address := range config.BlindCarbonCopy {
		if !validMailAddress(address) {
			return nil, ErrInvalid
		}
	}
	transport := &smtpTransport{
		address: config.Address, sender: config.SenderEmail, fromHeader: formatSender(config.SenderEmail, config.SenderName),
		bcc: slices.Clone(config.BlindCarbonCopy),
	}
	if config.Protocol == "smtps" {
		transport.tls = &tls.Config{MinVersion: tls.VersionTLS12, ServerName: host}
	}
	if !config.Passwordless {
		if credential == nil || credential.Name != config.Credentials || credential.Username == "" ||
			credential.Password == "" || strings.ContainsRune(credential.Username, 0) || strings.ContainsRune(credential.Password, 0) {
			return nil, ErrInvalid
		}
		copy := *credential
		transport.credential = &copy
	}
	return transport, nil
}

func (t *smtpTransport) send(ctx context.Context, message *Message) error {
	dialer := &net.Dialer{}
	dial := dialer.DialContext
	if t.tls != nil {
		tlsDialer := &tls.Dialer{NetDialer: dialer, Config: t.tls}
		dial = tlsDialer.DialContext
	}
	conn, err := dial(ctx, "tcp", t.address)
	if err != nil {
		return err
	}
	defer conn.Close()
	// Closing the connection interrupts protocol operations even when the
	// SMTP client sets its own command deadlines.
	stop := context.AfterFunc(ctx, func() { _ = conn.Close() })
	defer stop()

	client := smtp.NewClient(conn)
	if t.credential != nil {
		supported, mechanisms := client.Extension("AUTH")
		if !supported || !slices.Contains(strings.Fields(mechanisms), "PLAIN") {
			return ErrInvalid
		}
		auth := sasl.NewPlainClient("", t.credential.Username, t.credential.Password)
		if err := client.Auth(auth); err != nil {
			return err
		}
	}
	recipients := envelopeRecipients(message.Recipients, t.bcc)
	if err := client.SendMail(t.sender, recipients, strings.NewReader(t.formatMessage(message))); err != nil {
		return err
	}
	// The final DATA reply establishes acceptance. Bound best-effort cleanup
	// so a quiet SMTP peer cannot delay durable acknowledgement.
	client.CommandTimeout = smtpQuitTimeout
	_ = client.Quit()
	return nil
}

func envelopeRecipients(primary, bcc []string) []string {
	result := make([]string, 0, len(primary)+len(bcc))
	seen := make(map[string]bool, cap(result))
	for _, group := range [][]string{primary, bcc} {
		for _, address := range group {
			if !seen[address] {
				result = append(result, address)
				seen[address] = true
			}
		}
	}
	return result
}

func (t *smtpTransport) formatMessage(message *Message) string {
	// Keep the visible recipient list separate from the SMTP envelope.
	subject, _ := foldHeaderText(message.Subject, false)
	to := strings.Join(message.Recipients, ",\r\n ")
	return fmt.Sprintf(
		"MIME-Version: 1.0\r\nDate: %s\r\nFrom:%s\r\nSubject:%s\r\n"+
			"Thread-Topic: Account Registration.\r\nMessage-ID: <%s.%s>\r\nTo: %s\r\n"+
			"Content-Transfer-Encoding: quoted-printable\r\nContent-Type: text/html; charset=\"utf-8\"\r\n\r\n%s",
		time.Now().Format(time.RFC1123Z), t.fromHeader, subject, rand.Text(), t.sender, to, message.Body,
	)
}

func formatSender(address, name string) string {
	const headerLimit = 998
	sender := mail.Address{Address: address, Name: name}
	quoted := sender.String()
	encoded, folded := foldHeaderText(name, len("From: ")+len(quoted) > headerLimit)
	if folded {
		sender.Name = ""
		return encoded + "\r\n " + sender.String()
	}
	return " " + quoted
}

// foldHeaderText encodes Unicode and forces encoding when literal ASCII
// could be decoded as an encoded word or does not fit as a quoted sender.
func foldHeaderText(value string, force bool) (string, bool) {
	encoded := mime.BEncoding.Encode("UTF-8", value)
	if encoded != value {
		return "\r\n " + strings.ReplaceAll(encoded, " ", "\r\n "), true
	}
	if !force && !strings.Contains(value, "=?") {
		return " " + value, false
	}

	// MIME leaves printable ASCII unencoded. Force base64 words of at most
	// 75 characters without interpreting any literal marker as a word.
	const prefix, suffix = "=?UTF-8?B?", "?="
	const chunkSize = (75 - len(prefix) - len(suffix)) / 4 * 3
	var folded strings.Builder
	for len(value) > 0 {
		size := min(chunkSize, len(value))
		folded.WriteString("\r\n " + prefix + base64.StdEncoding.EncodeToString([]byte(value[:size])) + suffix)
		value = value[size:]
	}
	return folded.String(), true
}

func validMailAddress(address string) bool {
	if !dynamo.ValidText(address, 320) {
		return false
	}
	parsed, err := mail.ParseAddress(address)
	return err == nil && parsed.Address == address
}
