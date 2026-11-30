package documentsstore

import (
	"context"
	"crypto/rand"
	"encoding/base64"
	"encoding/json"
	"errors"
	"sync/atomic"
	"time"

	"github.com/greenpau/go-authcrunch-aws-dyndb/dynamo"
	"github.com/greenpau/go-authcrunch/pkg/authn/documents"
)

const metadataSchema = 1

var (
	controlKey     = dynamo.Key{Partition: "settings", ID: "vault"}
	errUnavailable = documents.ErrUnavailable
	errUncertain   = documents.ErrCommitUncertain
)

type metadataDB interface {
	Get(context.Context, dynamo.Key, any) (string, error)
	Query(context.Context, string, string, string, int) ([]dynamo.Record, string, error)
	Commit(context.Context, ...dynamo.Mutation) error
}

type usage struct {
	Files int
	Bytes int64
}

func (u usage) valid() bool {
	return u.Files >= 0 && u.Files <= 1000000 && u.Bytes >= int64(u.Files)*16 &&
		u.Bytes <= 1<<50 && (u.Files != 0 || u.Bytes == 0)
}

func (u *usage) UnmarshalJSON(data []byte) error {
	var fields struct {
		Files *int
		Bytes *int64
	}
	if err := json.Unmarshal(data, &fields); err != nil || fields.Files == nil || fields.Bytes == nil {
		return errUnavailable
	}
	current := usage{Files: *fields.Files, Bytes: *fields.Bytes}
	if !current.valid() {
		return errUnavailable
	}
	*u = current
	return nil
}

type vaultControl struct {
	Schema  int
	Binding string
	Portal  string
	Usage   usage
	Keys    int
	Sources int
}

func (c *vaultControl) UnmarshalJSON(data []byte) error {
	var fields struct {
		Schema  int
		Binding string
		Portal  string
		Usage   *usage
		Keys    *int
		Sources *int
	}
	if err := json.Unmarshal(data, &fields); err != nil || fields.Usage == nil || fields.Keys == nil || fields.Sources == nil {
		return errUnavailable
	}
	if fields.Schema != metadataSchema || !documents.ValidID(fields.Binding) || !documents.ValidID(fields.Portal) ||
		*fields.Keys < 0 || *fields.Keys > 1000000 || *fields.Sources < 0 || *fields.Sources > 1000000 {
		return errUnavailable
	}
	*c = vaultControl{
		Schema: fields.Schema, Binding: fields.Binding, Portal: fields.Portal,
		Usage: *fields.Usage, Keys: *fields.Keys, Sources: *fields.Sources,
	}
	return nil
}

type metadata struct {
	db      metadataDB
	binding string
	portal  string
	timeout time.Duration
	closed  atomic.Bool
}

type snapshot struct {
	control   vaultControl
	mutations []dynamo.Mutation
}

func newDocumentID() string {
	var bytes [32]byte
	_, _ = rand.Read(bytes[:])
	return base64.RawURLEncoding.EncodeToString(bytes[:])
}

func openMetadata(ctx context.Context, db metadataDB, binding string, timeout time.Duration) (*metadata, error) {
	if ctx == nil || db == nil || !documents.ValidID(binding) || timeout <= 0 {
		return nil, documents.ErrConfig
	}
	ctx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()
	m := &metadata{db: db, binding: binding, timeout: timeout}
	for ctx.Err() == nil {
		var control vaultControl
		_, err := db.Get(ctx, controlKey, &control)
		if err == nil {
			if control.Binding != binding {
				return nil, documents.ErrConfig
			}
			m.portal = control.Portal
			return m, nil
		}
		if !errors.Is(err, dynamo.ErrNotFound) {
			return nil, metadataError(ctx, err)
		}
		// A missing settings row in an occupied scope must not reset quotas
		// or change the cryptographic identity of an existing portal.
		for _, partition := range []string{"accounts", "files", "expiry", "retired"} {
			records, _, err := db.Query(ctx, partition, "", "", 1)
			if err != nil {
				return nil, metadataError(ctx, err)
			}
			if len(records) != 0 {
				// A peer may have initialized the scope since the first read.
				_, err = db.Get(ctx, controlKey, &control)
				if err != nil {
					return nil, metadataError(ctx, err)
				}
				break
			}
		}
		if control.Portal != "" {
			continue
		}
		control = vaultControl{Schema: metadataSchema, Binding: binding, Portal: newDocumentID()}
		err = db.Commit(ctx, dynamo.Mutation{Key: controlKey, Value: control})
		if err == nil {
			m.portal = control.Portal
			return m, nil
		}
		if !errors.Is(err, dynamo.ErrConflict) {
			return nil, metadataError(ctx, err)
		}
	}
	return nil, ctx.Err()
}

// Every metadata mutation advances the control revision. A matching revision
// before and after reading brackets a coherent snapshot across partitions.
func (m *metadata) run(ctx context.Context, action func(context.Context, *snapshot) error) error {
	if ctx == nil || m == nil || m.closed.Load() {
		return errUnavailable
	}
	ctx, cancel := context.WithTimeout(ctx, m.timeout)
	defer cancel()
	for ctx.Err() == nil && !m.closed.Load() {
		control, revision, err := m.control(ctx)
		if err != nil {
			return err
		}
		view := &snapshot{control: control}
		result := action(ctx, view)
		if result != nil || len(view.mutations) == 0 {
			_, latest, err := m.control(ctx)
			if err != nil {
				return err
			}
			if latest == revision {
				if err := ctx.Err(); err != nil {
					return err
				}
				if m.closed.Load() {
					return errUnavailable
				}
				return result
			}
			continue
		}
		if m.closed.Load() {
			return errUnavailable
		}
		view.mutations = append(view.mutations, dynamo.Mutation{
			Key: controlKey, Version: revision, Value: view.control,
		})
		err = m.db.Commit(ctx, view.mutations...)
		if !errors.Is(err, dynamo.ErrConflict) {
			if err != nil {
				return metadataError(ctx, err)
			}
			if ctx.Err() != nil || m.closed.Load() {
				return errUncertain
			}
			return nil
		}
		timer := time.NewTimer(4 * time.Millisecond)
		select {
		case <-timer.C:
		case <-ctx.Done():
			timer.Stop()
		}
	}
	if err := ctx.Err(); err != nil {
		return err
	}
	return errUnavailable
}

func (m *metadata) control(ctx context.Context) (vaultControl, string, error) {
	var control vaultControl
	revision, err := m.db.Get(ctx, controlKey, &control)
	if err != nil {
		return vaultControl{}, "", metadataError(ctx, err)
	}
	if control.Binding != m.binding || control.Portal != m.portal {
		return vaultControl{}, "", errUnavailable
	}
	return control, revision, nil
}

func metadataError(ctx context.Context, err error) error {
	if errors.Is(err, dynamo.ErrUncertain) {
		return errUncertain
	}
	if err := ctx.Err(); err != nil {
		return err
	}
	return errUnavailable
}
