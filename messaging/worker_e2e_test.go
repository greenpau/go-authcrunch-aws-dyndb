package messaging

import (
	"bytes"
	"context"
	"errors"
	"io"
	"net"
	"net/mail"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/emersion/go-smtp"
	"github.com/greenpau/go-authcrunch-aws-dyndb/dynamo"
	"github.com/greenpau/go-authcrunch-aws-dyndb/internal/testdynamo"
	"github.com/greenpau/go-authcrunch-aws-dyndb/internal/testunit"
	authmessaging "github.com/greenpau/go-authcrunch/pkg/messaging"
)

type capturedMail struct {
	from       string
	recipients []string
	body       string
}

type deliverySession struct {
	out     chan<- capturedMail
	message capturedMail
}

func (s *deliverySession) Reset()        { s.message = capturedMail{} }
func (s *deliverySession) Logout() error { return nil }

func (s *deliverySession) Mail(from string, _ *smtp.MailOptions) error {
	s.message.from = from
	return nil
}

func (s *deliverySession) Rcpt(to string, _ *smtp.RcptOptions) error {
	s.message.recipients = append(s.message.recipients, to)
	return nil
}

func (s *deliverySession) Data(r io.Reader) error {
	data, err := io.ReadAll(r)
	if err != nil {
		return err
	}
	s.message.body = string(data)
	s.out <- s.message
	return nil
}

type stalledQuitListener struct {
	net.Listener
	started chan<- struct{}
	release <-chan struct{}
}

func (l stalledQuitListener) Accept() (net.Conn, error) {
	conn, err := l.Listener.Accept()
	if err != nil {
		return nil, err
	}
	return stalledQuitConn{Conn: conn, started: l.started, release: l.release}, nil
}

type stalledQuitConn struct {
	net.Conn
	started chan<- struct{}
	release <-chan struct{}
}

func (c stalledQuitConn) Write(data []byte) (int, error) {
	if bytes.HasPrefix(data, []byte("221 ")) {
		c.started <- struct{}{}
		<-c.release
		_ = c.Close()
		return 0, io.ErrClosedPipe
	}
	return c.Conn.Write(data)
}

func workerOutbox(t *testing.T, client *dynamo.Client) *Outbox {
	t.Helper()
	outbox, err := NewWithClient(t.Context(), &Config{Name: "smtp", DynamoDB: client.Config()}, client)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = outbox.Close() })
	if err := outbox.Send(&authmessaging.SendInput{
		Subject: "Confirmation", Body: "<p>Mail=20body</p>", Recipients: []string{"alice@example.test"},
	}); err != nil {
		t.Fatal(err)
	}
	return outbox
}

func TestDynamoDBSMTPDeliveryAndAcknowledgement(t *testing.T) {
	checkSMTPDeliveryAndAcknowledgement(t, testdynamo.Open(t))
}

func TestSMTPDeliveryAndAcknowledgement(t *testing.T) {
	checkSMTPDeliveryAndAcknowledgement(t, testunit.Open(t))
}

func checkSMTPDeliveryAndAcknowledgement(t *testing.T, backend *dynamo.Client) {
	t.Helper()
	outbox := workerOutbox(t, backend)
	listener, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	out := make(chan capturedMail, 2)
	server := smtp.NewServer(smtp.BackendFunc(func(*smtp.Conn) (smtp.Session, error) {
		return &deliverySession{out: out}, nil
	}))
	server.Domain = "mail.example.test"
	quitStarted := make(chan struct{}, 2)
	releaseQuit := make(chan struct{})
	t.Cleanup(func() {
		close(releaseQuit)
		_ = server.Close()
	})
	go func() {
		_ = server.Serve(stalledQuitListener{Listener: listener, started: quitStarted, release: releaseQuit})
	}()
	displayName := strings.Repeat("\\\"", 256)
	transport := &authmessaging.EmailProvider{
		Name: "transport", Address: listener.Addr().String(), Protocol: "smtp", Passwordless: true,
		SenderEmail:     "sender@example.test",
		SenderName:      displayName,
		BlindCarbonCopy: []string{"auditor@example.test", "alice@example.test", "auditor@example.test"},
	}
	worker, err := StartSMTPWorker(outbox, transport, nil, nil)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = worker.Close() })

	select {
	case received := <-out:
		if received.from != "sender@example.test" || !slices.Equal(received.recipients, []string{"alice@example.test", "auditor@example.test"}) {
			t.Fatal("unexpected SMTP envelope")
		}
		header, err := mail.ReadMessage(strings.NewReader(received.body))
		if err != nil {
			t.Fatal("invalid SMTP headers", err)
		}
		from, err := header.Header.AddressList("From")
		if err != nil || len(from) != 1 || from[0].Name != displayName {
			t.Fatal("SMTP delivery changed the sender display name", err)
		}
		headerLines, _, _ := strings.Cut(received.body, "\r\n\r\n")
		for _, line := range strings.Split(headerLines, "\r\n") {
			if len(line) > 998 {
				t.Fatal("SMTP delivery sent an overlong header line")
			}
		}
		if header.Header.Get("To") != "alice@example.test" || header.Header.Get("Bcc") != "" || strings.Contains(received.body, "auditor@example.test") {
			t.Fatal("blind recipient leaked into the delivered message")
		}
		for _, fragment := range []string{"Subject: Confirmation", "Content-Transfer-Encoding: quoted-printable", "<p>Mail=20body</p>"} {
			if !strings.Contains(received.body, fragment) {
				t.Fatal("delivery failed to preserve MIME/content")
			}
		}
	case <-time.After(5 * time.Second):
		t.Fatal("SMTP delivery did not reach the recipient")
	}
	select {
	case <-quitStarted:
	case <-time.After(5 * time.Second):
		t.Fatal("test SMTP server did not receive QUIT")
	}
	deadline := time.Now().Add(5 * time.Second)
	for {
		state, _, err := outbox.readState(t.Context())
		if err != nil {
			t.Fatal(err)
		}
		if state.Count == 0 {
			break
		}
		if time.Now().After(deadline) {
			t.Fatal("accepted SMTP delivery was not acknowledged while QUIT was stalled")
		}
		time.Sleep(10 * time.Millisecond)
	}
	if err := worker.Close(); err != nil {
		t.Fatal(err)
	}
	if len(out) != 0 {
		t.Fatal("worker sent duplicate mail")
	}
}

func TestDynamoDBSMTPWorkerCloseCancelsSocket(t *testing.T) {
	checkSMTPWorkerCancellationClosesSocket(t, testdynamo.Open(t), false)
}

func TestSMTPWorkerCloseCancelsSocket(t *testing.T) {
	checkSMTPWorkerCancellationClosesSocket(t, testunit.Open(t), false)
}

func TestDynamoDBSMTPWorkerParentCancellationClosesSocket(t *testing.T) {
	checkSMTPWorkerCancellationClosesSocket(t, testdynamo.Open(t), true)
}

func TestSMTPWorkerParentCancellationClosesSocket(t *testing.T) {
	checkSMTPWorkerCancellationClosesSocket(t, testunit.Open(t), true)
}

func checkSMTPWorkerCancellationClosesSocket(t *testing.T, backend *dynamo.Client, cancelParent bool) {
	t.Helper()
	outbox := workerOutbox(t, backend)
	listener, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = listener.Close() })
	transport := &authmessaging.EmailProvider{
		Name: "transport", Address: listener.Addr().String(), Protocol: "smtp", Passwordless: true,
		SenderEmail: "sender@example.test",
	}
	parent, cancel := context.WithCancel(t.Context())
	defer cancel()
	worker, err := StartSMTPWorkerContext(parent, outbox, transport, nil, nil)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = worker.Close() })
	if err := listener.(*net.TCPListener).SetDeadline(time.Now().Add(5 * time.Second)); err != nil {
		t.Fatal(err)
	}
	connection, err := listener.Accept()
	if err != nil {
		t.Fatal(err)
	}
	defer connection.Close()

	if cancelParent {
		cancel()
	} else {
		go func() { _ = worker.Close() }()
	}
	select {
	case <-worker.done:
	case <-time.After(2 * time.Second):
		t.Fatal("worker shutdown stalled on SMTP greeting")
	}
	if err := connection.SetReadDeadline(time.Now().Add(time.Second)); err != nil {
		t.Fatal(err)
	}
	if _, err := connection.Read(make([]byte, 1)); !errors.Is(err, io.EOF) {
		t.Fatal("shutdown did not close SMTP connection", err)
	}
	state, _, err := outbox.readState(t.Context())
	if err != nil || state.Count != 1 {
		t.Fatal("cancelled SMTP delivery caused acknowledgement", err)
	}
	if _, err := outbox.Claim(t.Context()); !errors.Is(err, ErrEmpty) {
		t.Fatal("cancelled work released before lease expiry", err)
	}
}

func TestSMTPWorkerRejectsCancelledParent(t *testing.T) {
	outbox := workerOutbox(t, testunit.Open(t))
	transport := &authmessaging.EmailProvider{
		Name: "transport", Address: "127.0.0.1:1", Protocol: "smtp", Passwordless: true,
		SenderEmail: "sender@example.test",
	}
	ctx, cancel := context.WithCancel(t.Context())
	cancel()
	if worker, err := StartSMTPWorkerContext(ctx, outbox, transport, nil, nil); worker != nil || !errors.Is(err, context.Canceled) {
		t.Fatal("started a worker with an already cancelled parent", err)
	}
	if _, err := outbox.Claim(t.Context()); err != nil {
		t.Fatal("worker leased work before reporting cancellation", err)
	}
}
