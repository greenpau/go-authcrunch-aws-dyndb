package messaging

import (
	"context"
	"errors"
	"time"

	"github.com/greenpau/go-authcrunch/pkg/credentials"
	authmessaging "github.com/greenpau/go-authcrunch/pkg/messaging"
	"go.uber.org/zap"
)

const (
	deliveryTimeout = 15 * time.Second
	queueTimeout    = 5 * time.Second
	pollInterval    = time.Second
)

// Worker sends from a borrowed outbox. Close the worker before the outbox.
type Worker struct {
	cancel context.CancelFunc
	done   chan struct{}
}

// StartSMTPWorker starts a worker using a private transport snapshot. It
// requires verified implicit TLS or a passwordless numeric loopback relay.
// SMTP acceptance followed by interruption before acknowledgement may deliver twice.
func StartSMTPWorker(outbox *Outbox, transport *authmessaging.EmailProvider, credential *credentials.GenericCredential, logger *zap.Logger) (*Worker, error) {
	return StartSMTPWorkerContext(context.Background(), outbox, transport, credential, logger)
}

// StartSMTPWorkerContext binds delivery to the caller's lifetime. Cancellation
// stops claims and interrupts SMTP I/O. Call Close to join the worker and allow
// any accepted delivery to finish its bounded acknowledgement before outbox
// disposal.
func StartSMTPWorkerContext(ctx context.Context, outbox *Outbox, transport *authmessaging.EmailProvider, credential *credentials.GenericCredential, logger *zap.Logger) (*Worker, error) {
	if ctx == nil || outbox == nil || outbox.Validate() != nil {
		return nil, ErrInvalid
	}
	smtp, err := newSMTPTransport(transport, credential)
	if err != nil {
		return nil, err
	}
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	ctx, cancel := context.WithCancel(ctx)
	worker := &Worker{cancel: cancel, done: make(chan struct{})}
	go func() {
		defer close(worker.done)
		for ctx.Err() == nil {
			if deliver(ctx, outbox, smtp, logger) {
				continue
			}
			select {
			case <-ctx.Done():
				return
			case <-time.After(pollInterval):
			}
		}
	}()
	return worker, nil
}

// Close cancels actual transport I/O and waits for bounded acknowledgement work.
func (w *Worker) Close() error {
	if w != nil && w.cancel != nil {
		w.cancel()
		<-w.done
	}
	return nil
}

func deliver(ctx context.Context, outbox *Outbox, transport *smtpTransport, logger *zap.Logger) bool {
	claimCtx, cancel := context.WithTimeout(ctx, queueTimeout)
	message, err := outbox.Claim(claimCtx)
	cancel()
	if err != nil {
		if !errors.Is(err, ErrEmpty) && ctx.Err() == nil {
			warn(logger, "DynamoDB outbox claim failed")
		}
		return false
	}
	deadline := time.Unix(message.LeaseExpiresAt, 0).Add(-queueTimeout)
	now := time.Now()
	if !deadline.After(now) {
		warn(logger, "DynamoDB outbox lease has insufficient delivery time")
		return false
	}
	deadline = deadlineEarlier(deadline, now.Add(deliveryTimeout))
	deliveryCtx, cancel := context.WithDeadline(ctx, deadline)
	err = transport.send(deliveryCtx, message)
	cancel()
	if err != nil {
		if ctx.Err() == nil {
			warn(logger, "DynamoDB outbox delivery failed")
		}
		return false
	}

	// Shutdown can race a successful SMTP response. Allow acknowledgement
	// through its own bounded context while the queue is still available.
	ackCtx, cancel := context.WithTimeout(context.Background(), queueTimeout)
	defer cancel()
	if err := outbox.Acknowledge(ackCtx, message.ID, message.Lease); err != nil {
		warn(logger, "DynamoDB outbox acknowledgement failed")
		return false
	}
	return true
}

func deadlineEarlier(first, second time.Time) time.Time {
	if first.Before(second) {
		return first
	}
	return second
}

func warn(logger *zap.Logger, message string) {
	if logger != nil {
		logger.Warn(message)
	}
}
