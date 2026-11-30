package documentsstore

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/base64"
	"encoding/pem"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"sync/atomic"
	"testing"
	"time"
)

const (
	s3TestBucket = "private-vault"
	s3TestOwner  = "123456789012"
	s3TestRegion = "us-east-2"
	s3TestPrefix = "staging/team"
	s3TestKey    = "d9f78383/42"
)

func TestS3Config(t *testing.T) {
	var nilConfig *S3Config
	if err := nilConfig.Validate(); !errors.Is(err, ErrS3Config) {
		t.Fatalf("nil config = %v", err)
	}
	for _, bucket := range []string{"private-vault", "vault.some-team", "prod-123456789012-us-east-2-an"} {
		cfg := S3Config{Bucket: bucket}
		if err := cfg.Validate(); err != nil || cfg.Prefix != "authcrunch-documents" || cfg.Timeout != 10*time.Second {
			t.Fatalf("config = %+v, %v", cfg, err)
		}
	}
	for _, bucket := range []string{"", "aa", "Vault", "a..bucket", "192.0.2.1", "xn--vault", "sthree-vault", "amzn-s3-demo-vault", "vault-s3alias", "vault--ol-s3", "vault.mrap", "vault--x-s3", "vault--table-s3"} {
		t.Run("bad bucket/"+bucket, func(t *testing.T) {
			cfg := S3Config{Bucket: bucket}
			if err := cfg.Validate(); !errors.Is(err, ErrS3Config) {
				t.Fatalf("config = %+v, %v", cfg, err)
			}
		})
	}
	for _, cfg := range []S3Config{
		{Prefix: " /staging"}, {Prefix: "a/../b"}, {Prefix: "abc/"}, {Prefix: "a//b"}, {Prefix: strings.Repeat("a", 513)},
		{Timeout: time.Nanosecond}, {Timeout: time.Minute + time.Second}, {Region: "US-East"}, {ExpectedBucketOwner: "123x"},
		{Endpoint: "http://localhost:9090"}, {Endpoint: "http://192.0.2.1"}, {Endpoint: "https://example.test/vault"},
		{Endpoint: "https://user:private@example.test"}, {Endpoint: "https://example.test?token=value"},
		{Endpoint: "https://example.test#fragment"}, {Endpoint: "https://example.test:0"}, {Endpoint: "https://example.test:"},
		{Endpoint: "https://example.test:66000"}, {Endpoint: "https://example.test/%2f"}, {Endpoint: "//example.test"},
	} {
		cfg.Bucket = s3TestBucket
		before := cfg
		if err := cfg.Validate(); !errors.Is(err, ErrS3Config) || cfg != before {
			t.Fatalf("invalid config mutated or accepted: %+v, %v", cfg, err)
		}
	}
	for _, endpoint := range []string{"https://s3.example.test", "https://s3.example.test:9443/", "http://127.0.0.1:9090", "http://[::1]:9090/"} {
		cfg := S3Config{Bucket: s3TestBucket, Region: s3TestRegion, Prefix: s3TestPrefix, Endpoint: endpoint, ExpectedBucketOwner: s3TestOwner, Timeout: time.Second}
		before := cfg
		if err := cfg.Validate(); err != nil || cfg != before {
			t.Fatalf("valid config = %+v, %v", cfg, err)
		}
	}
}

func TestS3SDKLifecycle(t *testing.T) {
	for _, tc := range []struct{ mode, version string }{
		{"", ""}, {"Enabled", "opaque+/version=123"}, {"Suspended", "null"},
	} {
		t.Run("mode="+tc.mode, func(t *testing.T) {
			version := tc.version
			wireVersion := version
			if version == "null" {
				wireVersion = ""
			}
			ciphertext := bytes.Repeat([]byte{0xaa}, maxCiphertextSize)
			digest := sha256.Sum256(ciphertext)
			checksum := base64.StdEncoding.EncodeToString(digest[:])
			var exists atomic.Bool
			var puts atomic.Int32
			store := newS3TestStoreMode(t, tc.mode, func(w http.ResponseWriter, r *http.Request) {
				if r.URL.Path != "/"+s3TestBucket+"/"+s3TestPrefix+"/"+s3TestKey {
					t.Errorf("wrong key path %q", r.URL.Path)
				}
				switch r.Method {
				case http.MethodPut:
					puts.Add(1)
					if r.URL.Query().Has("versionId") || r.Header.Get("If-None-Match") != "*" ||
						r.Header.Get("Content-Type") != "application/octet-stream" || r.Header.Get("x-amz-acl") != "" ||
						r.Header.Get("x-amz-checksum-sha256") != checksum || r.ContentLength != int64(len(ciphertext)) {
						t.Errorf("unexpected PUT headers %v, length %d, query %q", r.Header, r.ContentLength, r.URL.RawQuery)
					}
					data, err := io.ReadAll(r.Body)
					if err != nil || !bytes.Equal(data, ciphertext) {
						t.Errorf("PUT bytes %d, %v", len(data), err)
					}
					if !exists.CompareAndSwap(false, true) {
						writeS3TestError(w, http.StatusPreconditionFailed, "PreconditionFailed")
						return
					}
					if wireVersion != "" {
						w.Header().Set("x-amz-version-id", wireVersion)
					}
					w.Header().Set("x-amz-checksum-sha256", checksum)
				case http.MethodHead:
					checkS3TestVersion(t, r, "")
					if r.Header.Get("x-amz-checksum-mode") != "ENABLED" {
						t.Errorf("HEAD without checksum mode")
					}
					if wireVersion != "" {
						w.Header().Set("x-amz-version-id", wireVersion)
					}
					w.Header().Set("x-amz-checksum-sha256", checksum)
					w.Header().Set("Content-Length", strconv.Itoa(len(ciphertext)))
				case http.MethodGet:
					checkS3TestVersion(t, r, version)
					if r.Header.Get("x-amz-checksum-mode") != "ENABLED" {
						t.Errorf("GET without checksum mode")
					}
					if !exists.Load() {
						writeS3TestError(w, http.StatusNotFound, "NoSuchKey")
						return
					}
					writeS3TestObject(w, version, ciphertext, len(ciphertext))
				case http.MethodDelete:
					checkS3TestVersion(t, r, version)
					exists.Store(false)
					if version != "" {
						w.Header().Set("x-amz-version-id", version)
					}
					w.WriteHeader(http.StatusNoContent)
				default:
					t.Errorf("unexpected method %q", r.Method)
					w.WriteHeader(http.StatusBadRequest)
				}
			})
			if got, err := store.put(t.Context(), s3TestKey, ciphertext); err != nil || got != version {
				t.Fatalf("put = %q, %v", got, err)
			}
			if got, err := store.put(t.Context(), s3TestKey, ciphertext); got != "" || !errors.Is(err, errBlobConflict) {
				t.Fatalf("duplicate put = %q, %v", got, err)
			}
			if puts.Load() != 2 {
				t.Fatalf("PUT count = %d", puts.Load())
			}
			if got, err := store.reconcile(t.Context(), s3TestKey, len(ciphertext), digest); err != nil || got != version {
				t.Fatalf("reconcile = %q, %v", got, err)
			}
			if got, err := store.get(t.Context(), s3TestKey, version, len(ciphertext), digest); err != nil || !bytes.Equal(got, ciphertext) {
				t.Fatalf("get = %d bytes, %v", len(got), err)
			}
			if err := store.delete(t.Context(), s3TestKey, version); err != nil {
				t.Fatalf("delete = %v", err)
			}
			if got, err := store.get(t.Context(), s3TestKey, version, len(ciphertext), digest); got != nil || !errors.Is(err, errBlobNotFound) {
				t.Fatalf("get after delete = %d bytes, %v", len(got), err)
			}
		})
	}
}

func TestS3RejectsInvalidOperations(t *testing.T) {
	store := newS3TestStore(t, func(w http.ResponseWriter, r *http.Request) {
		t.Errorf("invalid operation reached S3: %s %s", r.Method, r.URL.Path)
		w.WriteHeader(http.StatusBadRequest)
	})
	for _, key := range []string{"/outside", "x/../outside", "", "x//y", "x?x=y", strings.Repeat("k", 1024)} {
		if version, err := store.put(t.Context(), key, make([]byte, 16)); version != "" || !errors.Is(err, errBlobInvalid) {
			t.Fatalf("invalid key put = %q, %v", version, err)
		}
		if err := store.delete(t.Context(), key, ""); !errors.Is(err, errBlobInvalid) {
			t.Fatalf("invalid key delete = %v", err)
		}
		if version, err := store.reconcile(t.Context(), key, 16, [32]byte{}); version != "" || !errors.Is(err, errBlobInvalid) {
			t.Fatalf("invalid key reconcile = %q, %v", version, err)
		}
	}
	for _, size := range []int{0, 15, maxCiphertextSize + 1} {
		if version, err := store.put(t.Context(), s3TestKey, make([]byte, size)); version != "" || !errors.Is(err, errBlobInvalid) {
			t.Fatalf("invalid size put = %q, %v", version, err)
		}
		if data, err := store.get(t.Context(), s3TestKey, "", size, [32]byte{}); data != nil || !errors.Is(err, errBlobInvalid) {
			t.Fatalf("invalid size get = %v, %v", data, err)
		}
	}
	for _, version := range []string{"trailing ", "\n", strings.Repeat("x", 1025)} {
		if data, err := store.get(t.Context(), s3TestKey, version, 16, [32]byte{}); data != nil || !errors.Is(err, errBlobInvalid) {
			t.Fatalf("invalid version get = %v, %v", data, err)
		}
		if err := store.delete(t.Context(), s3TestKey, version); !errors.Is(err, errBlobInvalid) {
			t.Fatalf("invalid version delete = %v", err)
		}
	}
	ctx, cancel := context.WithCancel(t.Context())
	cancel()
	if version, err := store.put(ctx, s3TestKey, make([]byte, 16)); version != "" || !errors.Is(err, errBlobUnavailable) || !errors.Is(err, context.Canceled) {
		t.Fatalf("canceled put = %q, %v", version, err)
	}
}

func TestS3PutOutcomeAndRedirect(t *testing.T) {
	var followed atomic.Bool
	redirect := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		followed.Store(true)
		w.WriteHeader(http.StatusNoContent)
	}))
	t.Cleanup(redirect.Close)
	for _, tc := range []struct {
		name    string
		respond func(http.ResponseWriter)
		want    error
	}{
		{"conflicting request", func(w http.ResponseWriter) { writeS3TestError(w, http.StatusConflict, "ConditionalRequestConflict") }, errBlobConflict},
		{"forbidden", func(w http.ResponseWriter) { writeS3TestError(w, http.StatusForbidden, "AccessDenied") }, errBlobUnavailable},
		{"timeout", func(w http.ResponseWriter) { writeS3TestError(w, http.StatusRequestTimeout, "RequestTimeout") }, errBlobUncertain},
		{"S3 socket timeout", func(w http.ResponseWriter) { writeS3TestError(w, http.StatusBadRequest, "RequestTimeout") }, errBlobUncertain},
		{"server failure", func(w http.ResponseWriter) { writeS3TestError(w, http.StatusServiceUnavailable, "ServiceUnavailable") }, errBlobUncertain},
		{"missing checksum", func(w http.ResponseWriter) { w.WriteHeader(http.StatusOK) }, errBlobUncertain},
		{"wrong checksum", func(w http.ResponseWriter) { w.Header().Set("x-amz-checksum-sha256", "incorrect") }, errBlobUncertain},
		{"oversize version", func(w http.ResponseWriter) {
			w.Header().Set("x-amz-checksum-sha256", s3TestChecksum(make([]byte, 16)))
			w.Header().Set("x-amz-version-id", strings.Repeat("x", 1025))
		}, errBlobUncertain},
		{"redirect", func(w http.ResponseWriter) {
			w.Header().Set("Location", redirect.URL)
			w.WriteHeader(http.StatusTemporaryRedirect)
		}, errBlobUncertain},
		{"redirect changes method", func(w http.ResponseWriter) {
			w.Header().Set("Location", redirect.URL)
			w.WriteHeader(http.StatusFound)
		}, errBlobUncertain},
	} {
		t.Run(tc.name, func(t *testing.T) {
			var calls atomic.Int32
			store := newS3TestStore(t, func(w http.ResponseWriter, r *http.Request) {
				calls.Add(1)
				tc.respond(w)
			})
			if version, err := store.put(t.Context(), s3TestKey, make([]byte, 16)); version != "" || !errors.Is(err, tc.want) || strings.Contains(err.Error(), "private-detail") {
				t.Fatalf("put = %q, %v, want %v", version, err, tc.want)
			}
			if got := calls.Load(); got != 1 {
				t.Fatalf("PUT sent %d times", got)
			}
		})
	}
	if followed.Load() {
		t.Fatal("redirect leaked an SDK request")
	}
}

func TestS3GetVerification(t *testing.T) {
	ciphertext := bytes.Repeat([]byte{0x17}, 64)
	digest := sha256.Sum256(ciphertext)
	for _, tc := range []struct {
		name    string
		respond func(http.ResponseWriter)
		want    error
	}{
		{"wrong version", func(w http.ResponseWriter) { writeS3TestObject(w, "newest", ciphertext, len(ciphertext)) }, errBlobUnavailable},
		{"wrong length", func(w http.ResponseWriter) { writeS3TestObject(w, "committed", ciphertext[:32], 32) }, errBlobUnavailable},
		{"truncated body", func(w http.ResponseWriter) { writeS3TestObject(w, "committed", ciphertext[:32], 64) }, errBlobUnavailable},
		{"wrong digest with valid S3 checksum", func(w http.ResponseWriter) { writeS3TestObject(w, "committed", make([]byte, 64), 64) }, errBlobUnavailable},
		{"unbounded stream", func(w http.ResponseWriter) {
			w.Header().Set("x-amz-version-id", "committed")
			w.(http.Flusher).Flush()
			_, _ = w.Write(ciphertext)
		}, errBlobUnavailable},
		{"missing version", func(w http.ResponseWriter) { writeS3TestError(w, http.StatusNotFound, "NoSuchVersion") }, errBlobNotFound},
		{"missing bucket", func(w http.ResponseWriter) { writeS3TestError(w, http.StatusNotFound, "NoSuchBucket") }, errBlobUnavailable},
	} {
		t.Run(tc.name, func(t *testing.T) {
			store := newS3TestStore(t, func(w http.ResponseWriter, r *http.Request) {
				checkS3TestVersion(t, r, "committed")
				tc.respond(w)
			})
			if data, err := store.get(t.Context(), s3TestKey, "committed", len(ciphertext), digest); data != nil || !errors.Is(err, tc.want) || strings.Contains(err.Error(), "private-detail") {
				t.Fatalf("get = %v, %v, want %v", data, err, tc.want)
			}
		})
	}
}

func TestS3ReconcileVerification(t *testing.T) {
	ciphertext := bytes.Repeat([]byte{0xa7}, 64)
	digest := sha256.Sum256(ciphertext)
	checksum := s3TestChecksum(ciphertext)
	for _, tc := range []struct {
		name, version, length, checksum, marker string
		status                                  int
		want                                    error
	}{
		{name: "absent", status: http.StatusNotFound, want: errBlobNotFound},
		{name: "forbidden", status: http.StatusForbidden, want: errBlobUnavailable},
		{name: "missing version", length: "64", checksum: checksum, want: errBlobUnavailable},
		{name: "missing digest", version: "put-version", length: "64", want: errBlobUnavailable},
		{name: "wrong digest", version: "put-version", length: "64", checksum: "incorrect", want: errBlobUnavailable},
		{name: "wrong size", version: "put-version", length: "32", checksum: checksum, want: errBlobUnavailable},
		{name: "marker", version: "put-version", length: "64", checksum: checksum, marker: "true", want: errBlobUnavailable},
	} {
		t.Run(tc.name, func(t *testing.T) {
			store := newS3TestStoreMode(t, "Enabled", func(w http.ResponseWriter, r *http.Request) {
				if r.Method != http.MethodHead || r.URL.Path != "/"+s3TestBucket+"/"+s3TestPrefix+"/"+s3TestKey || r.URL.RawQuery != "" {
					t.Errorf("unexpected reconciliation request: %s %s?%s", r.Method, r.URL.Path, r.URL.RawQuery)
				}
				if r.Header.Get("x-amz-checksum-mode") != "ENABLED" {
					t.Errorf("HEAD without checksum mode")
				}
				if tc.status != 0 {
					w.WriteHeader(tc.status)
					return
				}
				w.Header().Set("x-amz-version-id", tc.version)
				w.Header().Set("Content-Length", tc.length)
				w.Header().Set("x-amz-checksum-sha256", tc.checksum)
				if tc.marker != "" {
					w.Header().Set("x-amz-delete-marker", tc.marker)
				}
			})
			if version, err := store.reconcile(t.Context(), s3TestKey, len(ciphertext), digest); version != "" || !errors.Is(err, tc.want) {
				t.Fatalf("reconcile = %q, %v, want %v", version, err, tc.want)
			}
		})
	}
}

func TestS3ReconcilePreservesVersionWrittenBeforeModeChange(t *testing.T) {
	for _, tc := range []struct{ mode, version string }{{"Suspended", "previous+/version"}, {"Enabled", "null"}} {
		t.Run(tc.mode, func(t *testing.T) {
			ciphertext := bytes.Repeat([]byte{0xe3}, 48)
			store := newS3TestStoreMode(t, tc.mode, func(w http.ResponseWriter, r *http.Request) {
				switch r.Method {
				case http.MethodHead:
					checkS3TestVersion(t, r, "")
				case http.MethodGet:
					checkS3TestVersion(t, r, tc.version)
				default:
					t.Errorf("unexpected method %s", r.Method)
				}
				writeS3TestObject(w, tc.version, ciphertext, len(ciphertext))
			})
			digest := sha256.Sum256(ciphertext)
			version, err := store.reconcile(t.Context(), s3TestKey, len(ciphertext), digest)
			if err != nil || version != tc.version {
				t.Fatalf("reconcile = %q, %v", version, err)
			}
			got, err := store.get(t.Context(), s3TestKey, version, len(ciphertext), digest)
			if err != nil || !bytes.Equal(got, ciphertext) {
				t.Fatalf("verified read of prior mode's object = %d bytes, %v", len(got), err)
			}
		})
	}
}

func TestS3DeleteOutcomes(t *testing.T) {
	for _, tc := range []struct {
		name    string
		version string
		respond func(http.ResponseWriter)
		want    error
	}{
		{"idempotent missing version", "previous", func(w http.ResponseWriter) { writeS3TestError(w, http.StatusNotFound, "NoSuchVersion") }, nil},
		{"wrong version result", "previous", func(w http.ResponseWriter) {
			w.Header().Set("x-amz-version-id", "newest")
			w.WriteHeader(http.StatusNoContent)
		}, errBlobUnavailable},
		{"key-only delete created a marker", "", func(w http.ResponseWriter) {
			w.Header().Set("x-amz-delete-marker", "true")
			w.WriteHeader(http.StatusNoContent)
		}, errBlobUnavailable},
		{"denied version deletion", "previous", func(w http.ResponseWriter) { writeS3TestError(w, http.StatusForbidden, "AccessDenied") }, errBlobUnavailable},
	} {
		t.Run(tc.name, func(t *testing.T) {
			store := newS3TestStore(t, func(w http.ResponseWriter, r *http.Request) {
				checkS3TestVersion(t, r, tc.version)
				tc.respond(w)
			})
			if err := store.delete(t.Context(), s3TestKey, tc.version); !errors.Is(err, tc.want) || err != nil && strings.Contains(err.Error(), "private-detail") {
				t.Fatalf("delete = %v, want %v", err, tc.want)
			}
		})
	}
}

func TestS3OpenReadiness(t *testing.T) {
	setupS3TestEnv(t)
	if store, err := openS3(t.Context(), S3Config{}); store != nil || !errors.Is(err, ErrS3Config) {
		t.Fatalf("empty config open = %v, %v", store, err)
	}
	for _, tc := range []struct {
		name             string
		region           string
		status           int
		versioning       string
		versioningStatus int
		mfaDelete        bool
		want             error
	}{
		{"authenticated bucket", s3TestRegion, http.StatusOK, "", http.StatusOK, false, nil},
		{"owner mismatch", s3TestRegion, http.StatusForbidden, "", 0, false, errBlobUnavailable},
		{"region mismatch", "us-west-2", http.StatusOK, "", 0, false, ErrS3Config},
		{"versioning inaccessible", s3TestRegion, http.StatusOK, "", http.StatusForbidden, false, errBlobUnavailable},
		{"unknown versioning mode", s3TestRegion, http.StatusOK, "Unknown", http.StatusOK, false, ErrS3Config},
		{"MFA delete", s3TestRegion, http.StatusOK, "Enabled", http.StatusOK, true, ErrS3Config},
	} {
		t.Run(tc.name, func(t *testing.T) {
			server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				checkS3TestRequest(t, r)
				if r.Method == http.MethodGet && r.URL.Path == "/"+s3TestBucket && r.URL.Query().Has("versioning") && tc.versioningStatus != 0 {
					if tc.mfaDelete {
						_, _ = io.WriteString(w, "<VersioningConfiguration><Status>Enabled</Status><MfaDelete>Enabled</MfaDelete></VersioningConfiguration>")
					} else if tc.versioningStatus == http.StatusOK {
						writeS3TestVersioning(w, tc.versioning)
					} else {
						writeS3TestError(w, tc.versioningStatus, "AccessDenied")
					}
					return
				}
				if r.Method != http.MethodHead || r.URL.Path != "/"+s3TestBucket {
					t.Errorf("unexpected readiness request %s %s", r.Method, r.URL.Path)
				}
				w.Header().Set("x-amz-bucket-region", tc.region)
				w.WriteHeader(tc.status)
			}))
			defer server.Close()
			cfg := S3Config{Bucket: s3TestBucket, Endpoint: server.URL, ExpectedBucketOwner: s3TestOwner}
			store, err := openS3(t.Context(), cfg)
			if (store == nil) != (tc.want != nil) || !errors.Is(err, tc.want) {
				t.Fatalf("open = %v, %v, want %v", store, err, tc.want)
			}
			if cfg.Region != "" || cfg.Timeout != 0 || cfg.Prefix != "" {
				t.Fatalf("caller config changed: %+v", cfg)
			}
			if tc.want == nil {
				if err := store.checkReady(t.Context()); err != nil {
					t.Fatalf("check ready: %v", err)
				}
			}
		})
	}
	t.Setenv("AWS_REGION", "")
	if store, err := openS3(t.Context(), S3Config{Bucket: s3TestBucket}); store != nil || !errors.Is(err, ErrS3Config) {
		t.Fatalf("missing region open = %v, %v", store, err)
	}
	broken := filepath.Join(t.TempDir(), "missing-ca.pem")
	t.Setenv("AWS_CA_BUNDLE", broken)
	if store, err := openS3(t.Context(), S3Config{Bucket: s3TestBucket, Region: s3TestRegion}); store != nil || !errors.Is(err, errBlobUnavailable) || strings.Contains(err.Error(), broken) {
		t.Fatalf("broken SDK config open = %v, %v", store, err)
	}
}

func TestS3PersistentVersionAcrossBucketMode(t *testing.T) {
	setupS3TestEnv(t)
	ciphertext := bytes.Repeat([]byte{0xc2}, 32)
	var versioned atomic.Bool
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		checkS3TestRequest(t, r)
		if r.URL.Path == "/"+s3TestBucket {
			if r.Method == http.MethodHead {
				return
			}
			if versioned.Load() {
				writeS3TestVersioning(w, "Enabled")
			} else {
				writeS3TestVersioning(w, "")
			}
			return
		}
		checkS3TestVersion(t, r, "null")
		if r.Method == http.MethodGet {
			writeS3TestObject(w, "null", ciphertext, len(ciphertext))
		} else {
			w.Header().Set("x-amz-version-id", "null")
			w.WriteHeader(http.StatusNoContent)
		}
	}))
	defer server.Close()
	cfg := S3Config{Bucket: s3TestBucket, Prefix: s3TestPrefix, Region: s3TestRegion, Endpoint: server.URL, ExpectedBucketOwner: s3TestOwner}
	oldStore, err := openS3(t.Context(), cfg)
	if err != nil {
		t.Fatal(err)
	}
	versioned.Store(true)
	if err := oldStore.checkReady(t.Context()); !errors.Is(err, ErrS3Config) {
		t.Fatalf("check ready after mode change = %v", err)
	}
	newStore, err := openS3(t.Context(), cfg)
	if err != nil {
		t.Fatal(err)
	}
	if data, err := newStore.get(t.Context(), s3TestKey, "", len(ciphertext), sha256.Sum256(ciphertext)); err != nil || !bytes.Equal(data, ciphertext) {
		t.Fatalf("read former unversioned object = %d, %v", len(data), err)
	}
	if err := newStore.delete(t.Context(), s3TestKey, ""); err != nil {
		t.Fatalf("delete former unversioned object = %v", err)
	}
}

func TestS3CustomTrustedTLSBundle(t *testing.T) {
	setupS3TestEnv(t)
	server := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		checkS3TestRequest(t, r)
		if r.Method == http.MethodGet && r.URL.Query().Has("versioning") {
			writeS3TestVersioning(w, "")
		}
	}))
	defer server.Close()
	caPath := filepath.Join(t.TempDir(), "ca.pem")
	cert := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: server.Certificate().Raw})
	if err := os.WriteFile(caPath, cert, 0600); err != nil {
		t.Fatal(err)
	}
	t.Setenv("AWS_CA_BUNDLE", caPath)
	if _, err := openS3(t.Context(), S3Config{Bucket: s3TestBucket, Endpoint: server.URL, ExpectedBucketOwner: s3TestOwner}); err != nil {
		t.Fatalf("open explicit HTTPS endpoint with trusted root: %v", err)
	}
}

func TestS3DeadlineAndLostReply(t *testing.T) {
	t.Run("deadline", func(t *testing.T) {
		store := newS3TestStore(t, func(w http.ResponseWriter, r *http.Request) {
			<-r.Context().Done()
		})
		ctx, cancel := context.WithTimeout(t.Context(), 30*time.Millisecond)
		defer cancel()
		if data, err := store.get(ctx, s3TestKey, "", 16, [32]byte{}); data != nil || !errors.Is(err, errBlobUnavailable) || !errors.Is(err, context.DeadlineExceeded) {
			t.Fatalf("slow get = %v, %v", data, err)
		}
	})
	t.Run("deadline after upload reached service", func(t *testing.T) {
		var received atomic.Bool
		store := newS3TestStore(t, func(w http.ResponseWriter, r *http.Request) {
			if _, err := io.Copy(io.Discard, r.Body); err != nil {
				t.Errorf("server failed to read PUT: %v", err)
			}
			received.Store(true)
			<-r.Context().Done()
		})
		ctx, cancel := context.WithTimeout(t.Context(), 150*time.Millisecond)
		defer cancel()
		version, err := store.put(ctx, s3TestKey, make([]byte, 16))
		if version != "" || !received.Load() || !errors.Is(err, errBlobUncertain) || !errors.Is(err, context.DeadlineExceeded) {
			t.Fatalf("deadline after PUT = %q, %v, received=%v", version, err, received.Load())
		}
	})
	t.Run("lost reply", func(t *testing.T) {
		var puts atomic.Int32
		store := newS3TestStore(t, func(w http.ResponseWriter, r *http.Request) {
			puts.Add(1)
			if _, err := io.Copy(io.Discard, r.Body); err != nil {
				t.Errorf("server failed to read PUT: %v", err)
			}
			conn, _, err := w.(http.Hijacker).Hijack()
			if err != nil {
				t.Errorf("hijack: %v", err)
				return
			}
			_ = conn.Close()
		})
		version, err := store.put(t.Context(), s3TestKey, make([]byte, 16))
		if version != "" || !errors.Is(err, errBlobUncertain) || puts.Load() != 1 {
			t.Fatalf("lost PUT reply = %q, %v after %d requests", version, err, puts.Load())
		}
	})
}

func newS3TestStore(t *testing.T, handler http.HandlerFunc) *s3BlobStore {
	t.Helper()
	return newS3TestStoreMode(t, "", handler)
}

func newS3TestStoreMode(t *testing.T, mode string, handler http.HandlerFunc) *s3BlobStore {
	t.Helper()
	return newS3TestStoreChangingMode(t, func() string { return mode }, handler)
}

func newS3TestStoreChangingMode(t *testing.T, mode func() string, handler http.HandlerFunc) *s3BlobStore {
	t.Helper()
	setupS3TestEnv(t)
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		checkS3TestRequest(t, r)
		if r.Method == http.MethodHead && r.URL.Path == "/"+s3TestBucket {
			w.Header().Set("x-amz-bucket-region", s3TestRegion)
			return
		}
		if r.Method == http.MethodGet && r.URL.Path == "/"+s3TestBucket && r.URL.Query().Has("versioning") {
			writeS3TestVersioning(w, mode())
			return
		}
		handler(w, r)
	}))
	t.Cleanup(server.Close)
	store, err := openS3(t.Context(), S3Config{
		Bucket: s3TestBucket, Prefix: s3TestPrefix, Region: s3TestRegion, Endpoint: server.URL,
		ExpectedBucketOwner: s3TestOwner, Timeout: 3 * time.Second,
	})
	if err != nil {
		t.Fatalf("open test S3: %v", err)
	}
	return store
}

func setupS3TestEnv(t *testing.T) {
	t.Helper()
	dir := t.TempDir()
	t.Setenv("AWS_CONFIG_FILE", filepath.Join(dir, "config"))
	t.Setenv("AWS_SHARED_CREDENTIALS_FILE", filepath.Join(dir, "credentials"))
	t.Setenv("AWS_PROFILE", "")
	t.Setenv("AWS_DEFAULT_PROFILE", "")
	t.Setenv("AWS_ACCESS_KEY_ID", "s3-test-key")
	t.Setenv("AWS_SECRET_ACCESS_KEY", "s3-test-secret")
	t.Setenv("AWS_SESSION_TOKEN", "")
	t.Setenv("AWS_REGION", s3TestRegion)
	t.Setenv("AWS_DEFAULT_REGION", "")
	t.Setenv("AWS_RETRY_MODE", "standard")
	t.Setenv("AWS_MAX_ATTEMPTS", "3")
	t.Setenv("AWS_CA_BUNDLE", "")
	t.Setenv("AWS_ENDPOINT_URL", "http://127.0.0.1:1")
	t.Setenv("AWS_ENDPOINT_URL_S3", "http://127.0.0.1:1")
}

func writeS3TestVersioning(w http.ResponseWriter, mode string) {
	w.Header().Set("Content-Type", "application/xml")
	_, _ = fmt.Fprintf(w, "<VersioningConfiguration xmlns=\"http://s3.amazonaws.com/doc/2006-03-01/\"><Status>%s</Status></VersioningConfiguration>", mode)
}

func checkS3TestRequest(t *testing.T, r *http.Request) {
	t.Helper()
	auth := r.Header.Get("Authorization")
	if !strings.HasPrefix(auth, "AWS4-HMAC-SHA256 Credential=s3-test-key/") || !strings.Contains(auth, "/"+s3TestRegion+"/s3/aws4_request") {
		t.Errorf("SDK request missing signature in configured region: %q", auth)
	}
	if got := r.Header.Get("x-amz-expected-bucket-owner"); got != s3TestOwner {
		t.Errorf("expected bucket owner = %q", got)
	}
}

func checkS3TestVersion(t *testing.T, r *http.Request, version string) {
	t.Helper()
	query := r.URL.Query()
	if query.Get("versionId") != version || query.Has("versionId") != (version != "") {
		t.Errorf("S3 version query = %q, want %q", r.URL.RawQuery, version)
	}
}

func s3TestChecksum(body []byte) string {
	digest := sha256.Sum256(body)
	return base64.StdEncoding.EncodeToString(digest[:])
}

func writeS3TestObject(w http.ResponseWriter, version string, data []byte, size int) {
	if version != "" {
		w.Header().Set("x-amz-version-id", version)
	}
	w.Header().Set("Content-Length", strconv.Itoa(size))
	w.Header().Set("x-amz-checksum-sha256", s3TestChecksum(data))
	_, _ = w.Write(data)
}

func writeS3TestError(w http.ResponseWriter, status int, code string) {
	w.Header().Set("Content-Type", "application/xml")
	w.WriteHeader(status)
	_, _ = fmt.Fprintf(w, "<Error><Code>%s</Code><Message>private-detail</Message></Error>", code)
}
