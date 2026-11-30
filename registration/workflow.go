package registration

import (
	"context"
	"crypto/sha256"
	"encoding/json"
	"errors"
	"maps"
	"reflect"
	"strings"
	"sync/atomic"

	"github.com/greenpau/go-authcrunch-aws-dyndb/dynamo"
	"github.com/greenpau/go-authcrunch-aws-dyndb/identitystore"
	"github.com/greenpau/go-authcrunch/pkg/credentials"
	"github.com/greenpau/go-authcrunch/pkg/messaging"
	"github.com/greenpau/go-authcrunch/pkg/registry"
	"github.com/greenpau/go-authcrunch/pkg/requests"
	"go.uber.org/zap"
)

var (
	// ErrInvalid indicates malformed configuration or registration input.
	ErrInvalid = errors.New("invalid DynamoDB registration input")
	// ErrDenied hides missing, expired, locked and spent confirmations.
	ErrDenied = errors.New("DynamoDB registration confirmation denied")
	// ErrConflict refuses to overwrite a previously issued registration ID.
	ErrConflict = errors.New("DynamoDB registration already exists")
	// ErrFull indicates the registration lifetime history bound was reached.
	ErrFull = errors.New("DynamoDB registration capacity reached")
	// ErrUnsupported indicates an operation outside the email confirmation flow.
	ErrUnsupported = errors.New("unsupported DynamoDB registration operation")
	// ErrUnavailable indicates a failed dependency or unreadable record.
	ErrUnavailable = errors.New("DynamoDB registration storage unavailable")
	// ErrCommitUncertain indicates confirmation or enrollment needs reconciliation.
	ErrCommitUncertain = dynamo.ErrUncertain
)

// Outbox is the borrowed notification provider used to deliver confirmation mail.
// Its AsMap metadata must identify the configured queue under "name".
type Outbox interface {
	messaging.Provider
	CheckReady(context.Context) error
}

// Workflow provides durable email confirmation with caller-owned dependencies.
type Workflow struct {
	config   Config
	db       *dynamo.Store
	store    *identitystore.Store
	outbox   Outbox
	renderer *registry.LocalUserRegistryProvider
	binding  [32]byte
	closed   atomic.Bool
}

// New binds the pending workflow to the named DynamoDB identity store and outbox.
func New(ctx context.Context, config *Config, store *identitystore.Store, outbox Outbox) (*Workflow, error) {
	c, err := workflowConfig(ctx, config, store, outbox)
	if err != nil {
		return nil, err
	}
	client, err := dynamo.Open(ctx, c.DynamoDB)
	if err != nil {
		return nil, err
	}
	return openWorkflow(ctx, c, client, store, outbox)
}

// NewWithClient binds the pending workflow using an existing matching DynamoDB client.
func NewWithClient(ctx context.Context, config *Config, client *dynamo.Client, store *identitystore.Store, outbox Outbox) (*Workflow, error) {
	if client == nil {
		return nil, ErrInvalid
	}
	c, err := workflowConfig(ctx, config, store, outbox)
	if err != nil {
		return nil, err
	}
	return openWorkflow(ctx, c, client, store, outbox)
}

func workflowConfig(ctx context.Context, config *Config, store *identitystore.Store, outbox Outbox) (Config, error) {
	if config == nil || ctx == nil || store == nil || !validOutbox(outbox) {
		return Config{}, ErrInvalid
	}
	c := *config
	if err := c.Validate(); err != nil {
		return Config{}, err
	}
	if store.GetName() != c.IdentityStore || store.GetRealm() != c.Realm || outbox.AsMap()["name"] != c.EmailProvider {
		return Config{}, ErrInvalid
	}
	return c, nil
}

func openWorkflow(ctx context.Context, c Config, client *dynamo.Client, store *identitystore.Store, outbox Outbox) (*Workflow, error) {
	connected := client.Config()
	if c.DynamoDB.Table != connected.Table || c.DynamoDB.Namespace != connected.Namespace || c.DynamoDB.Endpoint != connected.Endpoint ||
		(c.DynamoDB.Region != "" && c.DynamoDB.Region != connected.Region) {
		return nil, ErrInvalid
	}
	c.DynamoDB.Region = connected.Region
	descriptor, err := store.ExternalConfig()
	if err != nil {
		return nil, err
	}
	binding, err := json.Marshal([]string{c.Name, c.IdentityStore, c.Realm, c.EmailProvider, c.PublicOrigin, c.BasePath, descriptor.ConfigDigest})
	if err != nil {
		return nil, ErrInvalid
	}
	db, err := client.Scope("registration", c.Name)
	if err != nil {
		return nil, err
	}
	configuration := &messaging.Config{}
	if err := configuration.AddProvider(c.EmailProvider, outbox); err != nil {
		return nil, ErrInvalid
	}
	if err := configuration.Validate(); err != nil {
		return nil, ErrInvalid
	}
	renderer := &registry.LocalUserRegistryProvider{EmailProviderName: c.EmailProvider}
	if err := renderer.SetMessaging(configuration); err != nil {
		return nil, ErrInvalid
	}
	w := &Workflow{config: c, db: db, store: store, outbox: outbox, renderer: renderer, binding: sha256.Sum256(binding)}
	if err := w.CheckReady(ctx); err != nil {
		return nil, err
	}
	return w, nil
}

func validOutbox(outbox Outbox) bool {
	// Require an instantiated pointer so SetMessaging can check object identity.
	value := reflect.ValueOf(outbox)
	return value.Kind() == reflect.Ptr && !value.IsNil()
}

// ExternalConfig returns the descriptor used for explicit AuthCrunch server injection.
func (w *Workflow) ExternalConfig() (*registry.ExternalUserRegistryConfig, error) {
	return registry.NewExternalUserRegistryConfig(w.GetName(), w.Kind(), w.GetIdentityStoreName(), w.GetRealmName(), w.GetEmailProvider(), w.config)
}

func (w *Workflow) operation(ctx context.Context) (context.Context, context.CancelFunc, error) {
	if w == nil || w.db == nil || w.closed.Load() {
		return nil, nil, ErrUnavailable
	}
	if ctx == nil {
		return nil, nil, ErrInvalid
	}
	if err := ctx.Err(); err != nil {
		return nil, nil, err
	}
	bounded, cancel := context.WithTimeout(ctx, w.config.DynamoDB.Timeout)
	return bounded, cancel, nil
}

func unavailable(err error) error {
	if err == nil || errors.Is(err, context.Canceled) || errors.Is(err, context.DeadlineExceeded) {
		return err
	}
	return errors.Join(ErrUnavailable, err)
}

// Notify uses the bound pending account and canonical link for a confirmation email.
func (w *Workflow) Notify(data map[string]string) error {
	if data["template"] != "registration_confirmation" || !registrationIDPattern.MatchString(data["registration_id"]) ||
		!registrationCodePattern.MatchString(data["registration_code"]) {
		return ErrUnsupported
	}
	ctx, cancel, err := w.operation(context.Background())
	if err != nil {
		return err
	}
	defer cancel()
	entry, _, err := w.read(ctx, w.key(data["registration_id"]))
	if err != nil {
		return err
	}
	if !entry.live() || entry.State != pendingState || !entry.matches(data["registration_id"], data["registration_code"]) {
		return ErrDenied
	}
	safe := maps.Clone(data)
	safe["username"] = entry.Username
	safe["email"] = entry.Email
	safe["realm_name"] = w.config.Realm
	safe["registration_url"] = w.config.PublicOrigin + strings.TrimSuffix(w.config.BasePath, "/") + "/register"
	if err := w.renderer.Notify(safe); err != nil {
		return ErrUnavailable
	}
	return nil
}

// CheckReady checks the pending table, bound account store and outbox.
func (w *Workflow) CheckReady(ctx context.Context) error {
	ctx, cancel, err := w.operation(ctx)
	if err != nil {
		return err
	}
	defer cancel()
	if err := w.store.CheckReady(ctx); err != nil {
		return unavailable(err)
	}
	if err := w.outbox.CheckReady(ctx); err != nil {
		return unavailable(err)
	}
	if err := w.db.CheckReady(ctx); err != nil {
		return unavailable(err)
	}
	var count pendingCount
	_, err = w.db.Get(ctx, w.countKey(), &count)
	if err != nil && !errors.Is(err, dynamo.ErrNotFound) {
		return unavailable(err)
	}
	if count.Total < 0 || count.Total > maxPending || (err == nil && count.Total == 0) {
		return ErrUnavailable
	}
	return nil
}

// Validate checks the opened workflow's readiness.
func (w *Workflow) Validate() error { return w.CheckReady(context.Background()) }

// Activate checks readiness. The workflow has no background worker.
func (w *Workflow) Activate(*zap.Logger) error { return w.Validate() }

// AsMap reports selection identifiers without origins, codes or credentials.
func (w *Workflow) AsMap() map[string]any {
	return map[string]any{"name": w.GetName(), "kind": w.Kind(), "identity_store": w.GetIdentityStoreName(), "realm": w.GetRealmName()}
}

// Kind identifies this implementation of email-confirmed registration.
func (w *Workflow) Kind() string { return "dynamodb" }

// GetName returns the configured registry name.
func (w *Workflow) GetName() string { return w.config.Name }

// GetIdentityStoreName returns the immutable enrollment destination.
func (w *Workflow) GetIdentityStoreName() string { return w.config.IdentityStore }

// GetRealmName returns the bound account realm.
func (w *Workflow) GetRealmName() string { return w.config.Realm }

// SetRealmName preserves the established store and realm binding.
func (w *Workflow) SetRealmName(string) {}

// GetEmailProvider returns the bound notification provider name.
func (w *Workflow) GetEmailProvider() string { return w.config.EmailProvider }

// SetMessaging validates the existing binding without touching the renderer.
func (w *Workflow) SetMessaging(c *messaging.Config) error {
	if c == nil {
		return ErrInvalid
	}
	p, ok := c.ExtractProvider(w.GetEmailProvider()).(Outbox)
	if !ok || !validOutbox(p) || p != w.outbox {
		return ErrInvalid
	}
	return nil
}

// SetCredentials accepts the default empty transport binding.
func (w *Workflow) SetCredentials(c *credentials.Config) error {
	if c != nil {
		return ErrUnsupported
	}
	return nil
}

// AddUser rejects direct enrollment outside the confirmation operation.
func (w *Workflow) AddUser(*requests.Request) error { return ErrUnsupported }

// GetUsernamePolicyRegex returns the public registration username grammar.
func (w *Workflow) GetUsernamePolicyRegex() string { return `[a-z0-9]{3,25}` }

// GetUsernamePolicySummary describes the registration username bounds.
func (w *Workflow) GetUsernamePolicySummary() string { return "3–25 lowercase letters or digits" }

// GetPasswordPolicyRegex supplies the form hint. Storage enforces the byte bound.
func (w *Workflow) GetPasswordPolicyRegex() string { return `.{12,72}` }

// GetPasswordPolicySummary describes registration password bounds.
func (w *Workflow) GetPasswordPolicySummary() string { return "12–72 UTF-8 bytes" }

// GetTitle returns the registration page title.
func (w *Workflow) GetTitle() string { return "Create an account" }

// GetCode returns the empty optional shared invitation code.
func (w *Workflow) GetCode() string { return "" }

// GetRequireAcceptTerms reports the registration terms setting.
func (w *Workflow) GetRequireAcceptTerms() bool { return false }

// GetTermsConditionsLink lets the portal use its default link.
func (w *Workflow) GetTermsConditionsLink() string { return "" }

// GetPrivacyPolicyLink lets the portal use its default link.
func (w *Workflow) GetPrivacyPolicyLink() string { return "" }

// GetRequireDomainMX reports the DNS validation setting.
func (w *Workflow) GetRequireDomainMX() bool { return false }

// GetDomainRestrictions reports the open enrollment policy.
func (w *Workflow) GetDomainRestrictions() []string { return nil }

// GetAdminEmails reports the empty administrative approval list.
func (w *Workflow) GetAdminEmails() []string { return nil }

// Close rejects new workflow operations and leaves borrowed dependencies open.
func (w *Workflow) Close() error {
	if w != nil {
		w.closed.Store(true)
	}
	return nil
}

var _ registry.Provider = (*Workflow)(nil)
var _ registry.ConfirmationProvider = (*Workflow)(nil)
