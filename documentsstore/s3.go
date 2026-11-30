package documentsstore

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/base64"
	"errors"
	"io"
	"net/http"
	"net/netip"
	"net/url"
	"regexp"
	"strconv"
	"strings"
	"time"

	"github.com/aws/aws-sdk-go-v2/aws"
	awshttp "github.com/aws/aws-sdk-go-v2/aws/transport/http"
	"github.com/aws/aws-sdk-go-v2/config"
	"github.com/aws/aws-sdk-go-v2/service/s3"
	"github.com/aws/aws-sdk-go-v2/service/s3/types"
	"github.com/aws/smithy-go"
	smithyhttp "github.com/aws/smithy-go/transport/http"
	"github.com/greenpau/go-authcrunch-aws-dyndb/dynamo"
	"github.com/greenpau/go-authcrunch/pkg/authn/documents"
)

var (
	// ErrS3Config indicates invalid S3 configuration or bucket settings.
	ErrS3Config = errors.New("invalid AuthCrunch documents S3 configuration")

	errBlobInvalid     = errors.New("invalid documents ciphertext operation")
	errBlobNotFound    = errors.New("documents ciphertext object not found")
	errBlobConflict    = errors.New("documents ciphertext object already exists or is being written")
	errBlobUncertain   = errors.New("documents ciphertext write outcome uncertain")
	errBlobUnavailable = errors.New("documents ciphertext backend unavailable")
)

var (
	s3BucketName = regexp.MustCompile(`^[a-z0-9][a-z0-9.-]{1,61}[a-z0-9]$`)
	s3RegionName = regexp.MustCompile(`^[a-z][a-z0-9-]{1,62}$`)
	s3AccountID  = regexp.MustCompile(`^[0-9]{12}$`)
	s3ObjectPath = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9._-]*(/[A-Za-z0-9][A-Za-z0-9._-]*)*$`)
)

const maxCiphertextSize = documents.ChunkSize + 16

// S3Config identifies a private general-purpose bucket and logical key prefix.
// Leave Region empty to use the standard AWS SDK region configuration. An
// explicit custom Endpoint enables path-style requests, with plain HTTP only
// allowed on literal loopback addresses. Drain all live stores before changing
// the bucket's versioning mode.
type S3Config struct {
	Bucket              string        `json:"bucket" yaml:"bucket" xml:"bucket"`
	Region              string        `json:"region,omitempty" yaml:"region,omitempty" xml:"region,omitempty"`
	Prefix              string        `json:"prefix,omitempty" yaml:"prefix,omitempty" xml:"prefix,omitempty"`
	Endpoint            string        `json:"endpoint,omitempty" yaml:"endpoint,omitempty" xml:"endpoint,omitempty"`
	ExpectedBucketOwner string        `json:"expected_bucket_owner,omitempty" yaml:"expected_bucket_owner,omitempty" xml:"expected_bucket_owner,omitempty"`
	Timeout             time.Duration `json:"timeout,omitempty" yaml:"timeout,omitempty" xml:"timeout,omitempty"`
}

// Validate checks configuration and applies defaults without contacting AWS.
func (c *S3Config) Validate() error {
	if c == nil || !validS3Bucket(c.Bucket) {
		return ErrS3Config
	}
	prefix, timeout := c.Prefix, c.Timeout
	if prefix == "" {
		prefix = "authcrunch-documents"
	}
	if timeout == 0 {
		timeout = 10 * time.Second
	}
	if len(prefix) > 512 || !s3ObjectPath.MatchString(prefix) || timeout < time.Millisecond || timeout > time.Minute {
		return ErrS3Config
	}
	if c.Region != "" && !s3RegionName.MatchString(c.Region) ||
		c.ExpectedBucketOwner != "" && !s3AccountID.MatchString(c.ExpectedBucketOwner) ||
		c.Endpoint != "" && !validS3Endpoint(c.Endpoint) {
		return ErrS3Config
	}
	c.Prefix, c.Timeout = prefix, timeout
	return nil
}

func validS3Bucket(bucket string) bool {
	if !s3BucketName.MatchString(bucket) || strings.Contains(bucket, "..") {
		return false
	}
	if _, err := netip.ParseAddr(bucket); err == nil {
		return false
	}
	for _, prefix := range []string{"xn--", "sthree-", "amzn-s3-demo-"} {
		if strings.HasPrefix(bucket, prefix) {
			return false
		}
	}
	for _, suffix := range []string{"-s3alias", "--ol-s3", ".mrap", "--x-s3", "--table-s3"} {
		if strings.HasSuffix(bucket, suffix) {
			return false
		}
	}
	return true
}

func validS3Endpoint(raw string) bool {
	u, err := url.Parse(raw)
	if err != nil || !dynamo.ValidText(raw, 2048) || u.Opaque != "" || u.User != nil ||
		u.RawQuery != "" || u.ForceQuery || strings.Contains(raw, "#") ||
		u.Hostname() == "" || strings.HasSuffix(u.Host, ":") || u.RawPath != "" ||
		(u.Path != "" && u.Path != "/") {
		return false
	}
	if port := u.Port(); port != "" {
		v, err := strconv.ParseUint(port, 10, 16)
		if err != nil || v == 0 {
			return false
		}
	}
	if u.Scheme == "https" {
		return true
	}
	addr, _ := netip.ParseAddr(u.Hostname())
	return u.Scheme == "http" && addr.IsLoopback()
}

type s3BlobStore struct {
	config     S3Config
	region     string
	versioning types.BucketVersioningStatus
	api        *s3.Client
}

type s3HTTPClient struct{ *http.Client }

func (c s3HTTPClient) Do(req *http.Request) (*http.Response, error) {
	if _, ok := req.Body.(io.WriterTo); ok && req.Body != http.NoBody {
		// A Smithy body may close when an early response arrives. net/http
		// accepts EOF from Read as exhaustion during its length check.
		req = req.Clone(req.Context())
		req.Body = struct{ io.ReadCloser }{req.Body}
	}
	return c.Client.Do(req)
}

func openS3(ctx context.Context, cfg S3Config) (*s3BlobStore, error) {
	if err := cfg.Validate(); err != nil {
		return nil, err
	}
	ctx, cancel := context.WithTimeout(ctx, cfg.Timeout)
	defer cancel()
	var opts []func(*config.LoadOptions) error
	if cfg.Region != "" {
		opts = append(opts, config.WithRegion(cfg.Region))
	}
	awsConfig, err := config.LoadDefaultConfig(ctx, opts...)
	if err != nil {
		return nil, blobUnavailable(ctx)
	}
	if !s3RegionName.MatchString(awsConfig.Region) {
		return nil, ErrS3Config
	}
	var redirectPolicySet bool
	api := s3.NewFromConfig(awsConfig, func(o *s3.Options) {
		// Keep endpoint selection explicit, including when an operator has
		// configured service-wide endpoint overrides in a shared AWS profile.
		o.BaseEndpoint = nil
		if cfg.Endpoint != "" {
			o.BaseEndpoint = aws.String(cfg.Endpoint)
			o.UsePathStyle = true
		}
		builder, ok := o.HTTPClient.(*awshttp.BuildableClient)
		if !ok {
			return
		}
		httpClient, ok := builder.Freeze().(*http.Client)
		if !ok {
			return
		}
		httpClient.CheckRedirect = func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }
		o.HTTPClient = s3HTTPClient{httpClient}
		redirectPolicySet = true
	})
	if !redirectPolicySet {
		return nil, errBlobUnavailable
	}
	store := &s3BlobStore{config: cfg, region: awsConfig.Region, api: api}
	versioning, err := store.checkBucket(ctx)
	if err != nil {
		return nil, err
	}
	store.versioning = versioning
	return store, nil
}

func (s *s3BlobStore) checkReady(ctx context.Context) error {
	versioning, err := s.checkBucket(ctx)
	if err != nil {
		return err
	}
	if versioning != s.versioning {
		return ErrS3Config
	}
	return nil
}

func (s *s3BlobStore) checkBucket(ctx context.Context) (types.BucketVersioningStatus, error) {
	ctx, cancel := context.WithTimeout(ctx, s.config.Timeout)
	defer cancel()
	result, err := s.api.HeadBucket(ctx, &s3.HeadBucketInput{
		Bucket:              aws.String(s.config.Bucket),
		ExpectedBucketOwner: optionalS3String(s.config.ExpectedBucketOwner),
	})
	if err != nil {
		return "", blobUnavailable(ctx)
	}
	if region := aws.ToString(result.BucketRegion); region != "" && region != s.region {
		return "", ErrS3Config
	}
	versioning, err := s.api.GetBucketVersioning(ctx, &s3.GetBucketVersioningInput{
		Bucket:              aws.String(s.config.Bucket),
		ExpectedBucketOwner: optionalS3String(s.config.ExpectedBucketOwner),
	})
	if err != nil {
		return "", blobUnavailable(ctx)
	}
	if versioning.MFADelete == types.MFADeleteStatusEnabled {
		return "", ErrS3Config
	}
	switch versioning.Status {
	case "", types.BucketVersioningStatusEnabled, types.BucketVersioningStatusSuspended:
		return versioning.Status, nil
	default:
		return "", ErrS3Config
	}
}

func (s *s3BlobStore) put(ctx context.Context, key string, ciphertext []byte) (string, error) {
	if !s.validKey(key) || !validCiphertextSize(len(ciphertext)) {
		return "", errBlobInvalid
	}
	ctx, cancel := context.WithTimeout(ctx, s.config.Timeout)
	defer cancel()
	if err := ctx.Err(); err != nil {
		return "", blobUnavailable(ctx)
	}
	result, err := s.writeObject(ctx, key, bytes.Clone(ciphertext), nil, nil)
	if err != nil {
		return "", err
	}
	versionID, valid := s.writtenVersion(result.VersionId)
	if !valid {
		return "", blobUncertain(ctx)
	}
	return versionID, nil
}

func (s *s3BlobStore) writeObject(ctx context.Context, key string, data []byte, etag *string, metadata map[string]string) (*s3.PutObjectOutput, error) {
	digest := sha256.Sum256(data)
	checksum := base64.StdEncoding.EncodeToString(digest[:])
	input := &s3.PutObjectInput{
		Bucket:              aws.String(s.config.Bucket),
		Key:                 aws.String(s.config.Prefix + "/" + key),
		ExpectedBucketOwner: optionalS3String(s.config.ExpectedBucketOwner),
		Body:                bytes.NewReader(data),
		ContentLength:       aws.Int64(int64(len(data))),
		ContentType:         aws.String("application/octet-stream"),
		ChecksumAlgorithm:   types.ChecksumAlgorithmSha256,
		ChecksumSHA256:      aws.String(checksum),
		Metadata:            metadata,
	}
	if etag == nil {
		input.IfNoneMatch = aws.String("*")
	} else {
		input.IfMatch = etag
	}
	result, err := s.api.PutObject(ctx, input, func(o *s3.Options) {
		// A lost reply followed by a retry could turn a committed write into
		// a precondition failure. Return the first operation's outcome.
		o.Retryer = aws.NopRetryer{}
	})
	if err != nil {
		return nil, classifyS3Put(ctx, err, etag != nil)
	}
	if aws.ToString(result.ChecksumSHA256) != checksum {
		return nil, blobUncertain(ctx)
	}
	return result, nil
}

// reconcile verifies an attempt's current object after a lost PUT reply or a
// conditional conflict. Attempt keys must be exclusive and never reused. This
// is only a positive confirmation when the expected ciphertext is visible.
func (s *s3BlobStore) reconcile(ctx context.Context, key string, size int, digest [32]byte) (string, error) {
	if !s.validKey(key) || !validCiphertextSize(size) {
		return "", errBlobInvalid
	}
	ctx, cancel := context.WithTimeout(ctx, s.config.Timeout)
	defer cancel()
	result, err := s.headObject(ctx, key)
	if err != nil {
		return "", err
	}
	versionID, valid := s.observedVersion(result.VersionId)
	if !valid || aws.ToBool(result.DeleteMarker) || result.ContentLength == nil ||
		*result.ContentLength != int64(size) || aws.ToString(result.ChecksumSHA256) != base64.StdEncoding.EncodeToString(digest[:]) {
		return "", errBlobUnavailable
	}
	return versionID, nil
}

func (s *s3BlobStore) headObject(ctx context.Context, key string) (*s3.HeadObjectOutput, error) {
	result, err := s.api.HeadObject(ctx, &s3.HeadObjectInput{
		Bucket:              aws.String(s.config.Bucket),
		Key:                 aws.String(s.config.Prefix + "/" + key),
		ExpectedBucketOwner: optionalS3String(s.config.ExpectedBucketOwner),
		ChecksumMode:        types.ChecksumModeEnabled,
	})
	if err != nil {
		var response *smithyhttp.ResponseError
		if errors.As(err, &response) && response.HTTPStatusCode() == http.StatusNotFound {
			return nil, errBlobNotFound
		}
		return nil, blobUnavailable(ctx)
	}
	return result, nil
}

func (s *s3BlobStore) get(ctx context.Context, key, versionID string, size int, digest [32]byte) ([]byte, error) {
	if !s.validKey(key) || !validS3Version(versionID) || !validCiphertextSize(size) {
		return nil, errBlobInvalid
	}
	ctx, cancel := context.WithTimeout(ctx, s.config.Timeout)
	defer cancel()
	version := s.objectVersion(versionID)
	result, err := s.api.GetObject(ctx, &s3.GetObjectInput{
		Bucket:              aws.String(s.config.Bucket),
		Key:                 aws.String(s.config.Prefix + "/" + key),
		ExpectedBucketOwner: optionalS3String(s.config.ExpectedBucketOwner),
		VersionId:           version,
		ChecksumMode:        types.ChecksumModeEnabled,
	})
	if err != nil {
		if missingS3Object(err) {
			return nil, errBlobNotFound
		}
		return nil, blobUnavailable(ctx)
	}
	defer result.Body.Close()
	if !sameS3Version(version, result.VersionId) || result.ContentLength == nil || *result.ContentLength != int64(size) {
		return nil, errBlobUnavailable
	}
	data, err := io.ReadAll(io.LimitReader(result.Body, int64(size)+1))
	if err != nil || len(data) != size || sha256.Sum256(data) != digest {
		return nil, blobUnavailable(ctx)
	}
	return data, nil
}

func (s *s3BlobStore) delete(ctx context.Context, key, versionID string) error {
	if !s.validKey(key) || !validS3Version(versionID) {
		return errBlobInvalid
	}
	ctx, cancel := context.WithTimeout(ctx, s.config.Timeout)
	defer cancel()
	version := s.objectVersion(versionID)
	result, err := s.api.DeleteObject(ctx, &s3.DeleteObjectInput{
		Bucket:              aws.String(s.config.Bucket),
		Key:                 aws.String(s.config.Prefix + "/" + key),
		ExpectedBucketOwner: optionalS3String(s.config.ExpectedBucketOwner),
		VersionId:           version,
	})
	if err != nil {
		if missingS3Object(err) {
			return nil
		}
		return blobUnavailable(ctx)
	}
	// A key-only delete must remove the unversioned object. If versioning
	// changed, S3 may instead create a delete marker and retain the bytes.
	if aws.ToBool(result.DeleteMarker) || result.VersionId != nil && !sameS3Version(version, result.VersionId) {
		return errBlobUnavailable
	}
	return nil
}

func classifyS3Put(ctx context.Context, err error, matchingETag bool) error {
	var apiErr smithy.APIError
	if errors.As(err, &apiErr) && apiErr.ErrorCode() == "RequestTimeout" {
		return blobUncertain(ctx)
	}
	var response *smithyhttp.ResponseError
	if errors.As(err, &response) {
		status := response.HTTPStatusCode()
		if status == http.StatusPreconditionFailed || status == http.StatusConflict || matchingETag && status == http.StatusNotFound {
			return errBlobConflict
		}
		if status >= 400 && status < 500 && status != http.StatusRequestTimeout {
			return blobUnavailable(ctx)
		}
	}
	return blobUncertain(ctx)
}

func missingS3Object(err error) bool {
	var apiErr smithy.APIError
	return errors.As(err, &apiErr) && (apiErr.ErrorCode() == "NoSuchKey" || apiErr.ErrorCode() == "NoSuchVersion")
}

func blobUnavailable(ctx context.Context) error {
	return errors.Join(errBlobUnavailable, ctx.Err())
}

func blobUncertain(ctx context.Context) error {
	return errors.Join(errBlobUncertain, ctx.Err())
}

func (s *s3BlobStore) validKey(key string) bool {
	return len(s.config.Prefix)+1+len(key) <= 1024 && s3ObjectPath.MatchString(key)
}

func validS3Version(value string) bool { return value == "" || dynamo.ValidText(value, 1024) }

func (s *s3BlobStore) writtenVersion(versionID *string) (string, bool) {
	value := aws.ToString(versionID)
	null := value == "" || value == "null"
	switch s.versioning {
	case "":
		return "", null
	case types.BucketVersioningStatusSuspended:
		return "null", null
	default:
		return value, !null && validS3Version(value)
	}
}

func (s *s3BlobStore) observedVersion(versionID *string) (string, bool) {
	value := aws.ToString(versionID)
	if value == "" || s.versioning == "" {
		return s.writtenVersion(versionID)
	}
	// A bucket mode change preserves opaque IDs from enabled mode and the
	// explicit null version from unversioned or suspended mode.
	return value, validS3Version(value)
}

func (s *s3BlobStore) objectVersion(versionID string) *string {
	if versionID == "" && s.versioning != "" {
		// An object created before versioning was enabled occupies S3's null
		// version. Preserve that reference when reopening in a new mode.
		return aws.String("null")
	}
	return optionalS3String(versionID)
}

func sameS3Version(requested, received *string) bool {
	want, got := aws.ToString(requested), aws.ToString(received)
	return want == got || want == "" && got == "null" || want == "null" && got == ""
}

func validCiphertextSize(size int) bool { return size >= 16 && size <= maxCiphertextSize }

func optionalS3String(value string) *string {
	if value == "" {
		return nil
	}
	return aws.String(value)
}
