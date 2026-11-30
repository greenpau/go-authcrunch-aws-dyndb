package documentsstore

import (
	"context"
	"errors"
	"fmt"
	"io"
	"net/http"
	"strconv"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/aws/aws-sdk-go-v2/aws"
	"github.com/aws/aws-sdk-go-v2/service/s3"
	"github.com/aws/aws-sdk-go-v2/service/s3/types"
)

func TestS3RetireFencesDelayedPut(t *testing.T) {
	started := make(chan struct{})
	release := make(chan struct{})
	var releaseOnce sync.Once
	defer releaseOnce.Do(func() { close(release) })
	var marker atomic.Bool
	var markerPuts atomic.Int32
	store := newS3TestStore(t, func(w http.ResponseWriter, r *http.Request) {
		switch r.Method {
		case http.MethodHead:
			if !marker.Load() {
				w.WriteHeader(http.StatusNotFound)
				return
			}
			writeS3RetiredHead(w, "")
		case http.MethodPut:
			if r.Header.Get("x-amz-meta-"+retiredS3Metadata) == "1" {
				checkS3MarkerPut(t, r, "")
				markerPuts.Add(1)
				marker.Store(true)
				w.Header().Set("x-amz-checksum-sha256", s3TestChecksum(nil))
				return
			}
			data, err := io.ReadAll(r.Body)
			if err != nil || len(data) != 64 || r.Header.Get("If-None-Match") != "*" {
				t.Errorf("unexpected delayed ciphertext PUT: %d bytes, %v", len(data), err)
			}
			close(started)
			<-release
			if marker.Load() {
				writeS3TestError(w, http.StatusPreconditionFailed, "PreconditionFailed")
				return
			}
			w.Header().Set("x-amz-checksum-sha256", s3TestChecksum(data))
		default:
			t.Errorf("unexpected method %q", r.Method)
			w.WriteHeader(http.StatusBadRequest)
		}
	})
	put := make(chan error, 1)
	go func() {
		_, err := store.put(t.Context(), s3TestKey, make([]byte, 64))
		put <- err
	}()
	select {
	case <-started:
	case err := <-put:
		t.Fatalf("PUT stopped before reaching S3: %v", err)
	case <-time.After(2 * time.Second):
		t.Fatal("delayed PUT never reached S3")
	}
	if err := store.retire(t.Context(), s3TestKey); err != nil {
		t.Fatalf("retire before delayed PUT finishes: %v", err)
	}
	releaseOnce.Do(func() { close(release) })
	if err := <-put; !errors.Is(err, errBlobConflict) {
		t.Fatalf("in-flight PUT passed the retirement fence: %v", err)
	}
	if err := store.retire(t.Context(), s3TestKey); err != nil || markerPuts.Load() != 1 {
		t.Fatalf("repeat retire = %v, after %d marker PUTs", err, markerPuts.Load())
	}
}

func TestS3RetireRecoversCompetingWriteAndLostReply(t *testing.T) {
	var phase atomic.Int32
	store := newS3TestStore(t, func(w http.ResponseWriter, r *http.Request) {
		stage := phase.Load()
		switch r.Method {
		case http.MethodHead:
			switch stage {
			case 0, 2:
				w.WriteHeader(http.StatusNotFound)
			case 1:
				w.Header().Set("ETag", `"competing-data"`)
				w.Header().Set("Content-Length", "64")
			default:
				writeS3RetiredHead(w, "")
			}
		case http.MethodPut:
			switch stage {
			case 0:
				checkS3MarkerPut(t, r, "")
				phase.Store(1)
				writeS3TestError(w, http.StatusConflict, "ConditionalRequestConflict")
			case 1:
				checkS3MarkerPut(t, r, `"competing-data"`)
				phase.Store(2)
				writeS3TestError(w, http.StatusNotFound, "NoSuchKey")
			case 2:
				checkS3MarkerPut(t, r, "")
				phase.Store(3)
				conn, _, err := w.(http.Hijacker).Hijack()
				if err != nil {
					t.Errorf("hijack: %v", err)
					return
				}
				_ = conn.Close()
			default:
				t.Errorf("marker was rewritten after ambiguous success")
				w.WriteHeader(http.StatusBadRequest)
			}
		default:
			t.Errorf("unexpected method %q", r.Method)
			w.WriteHeader(http.StatusBadRequest)
		}
	})
	if err := store.retire(t.Context(), s3TestKey); err != nil || phase.Load() != 3 {
		t.Fatalf("retire = %v, after phase %d", err, phase.Load())
	}
}

func TestS3RetireRetainsUncertainWriteThroughConflict(t *testing.T) {
	var puts atomic.Int32
	store := newS3TestStore(t, func(w http.ResponseWriter, r *http.Request) {
		switch r.Method {
		case http.MethodHead:
			if puts.Load() == 2 {
				w.WriteHeader(http.StatusForbidden)
				return
			}
			w.WriteHeader(http.StatusNotFound)
		case http.MethodPut:
			checkS3MarkerPut(t, r, "")
			if puts.Add(1) == 1 {
				writeS3TestError(w, http.StatusServiceUnavailable, "ServiceUnavailable")
				return
			}
			writeS3TestError(w, http.StatusPreconditionFailed, "PreconditionFailed")
		default:
			t.Errorf("unexpected method %q", r.Method)
			w.WriteHeader(http.StatusBadRequest)
		}
	})
	if err := store.retire(t.Context(), s3TestKey); !errors.Is(err, errBlobUncertain) || !errors.Is(err, errBlobUnavailable) || puts.Load() != 2 {
		t.Fatalf("retire = %v, after %d PUTs", err, puts.Load())
	}
}

func TestS3RetireDeletesOnlyExactPriorDataVersions(t *testing.T) {
	for _, tc := range []struct{ startMode, restartMode, marker string }{
		{"Enabled", "Enabled", "marker+/version"},
		{"Suspended", "Suspended", "null"},
		{"Enabled", "Suspended", "marker+/version"},
		{"Suspended", "Enabled", "null"},
	} {
		t.Run(tc.startMode+"/"+tc.restartMode, func(t *testing.T) {
			fullKey := s3TestPrefix + "/" + s3TestKey
			const dataVersion = "previous+/data"
			var hasMarker, removed atomic.Bool
			var puts, deletes, laterPages atomic.Int32
			var restarting atomic.Bool
			mode := func() string {
				if restarting.Load() {
					return tc.restartMode
				}
				return tc.startMode
			}
			store := newS3TestStoreChangingMode(t, mode, func(w http.ResponseWriter, r *http.Request) {
				if r.Method == http.MethodGet && r.URL.Query().Has("versions") {
					if got := r.URL.Query().Get("prefix"); got != fullKey || r.URL.Path != "/"+s3TestBucket || !hasMarker.Load() {
						t.Errorf("invalid version listing path %q prefix %q", r.URL.Path, got)
					}
					w.Header().Set("Content-Type", "application/xml")
					_, _ = io.WriteString(w, "<ListVersionsResult>")
					if marker := r.URL.Query().Get("key-marker"); marker != "" {
						laterPages.Add(1)
						if marker != fullKey || r.URL.Query().Get("version-id-marker") != tc.marker {
							t.Errorf("unexpected version cursor %q", r.URL.RawQuery)
						}
						writeS3TestVersion(w, fullKey, dataVersion, false, 64)
						writeS3TestVersion(w, fullKey+"-neighbor", "keep", true, 64)
					} else {
						if !removed.Load() {
							_, _ = fmt.Fprintf(w, "<IsTruncated>true</IsTruncated><NextKeyMarker>%s</NextKeyMarker><NextVersionIdMarker>%s</NextVersionIdMarker>", fullKey, tc.marker)
						}
						writeS3TestVersion(w, fullKey, tc.marker, true, 0)
					}
					_, _ = io.WriteString(w, "</ListVersionsResult>")
					return
				}
				if r.URL.Path != "/"+s3TestBucket+"/"+fullKey {
					t.Errorf("unexpected exact object path %q", r.URL.Path)
				}
				switch r.Method {
				case http.MethodHead:
					if hasMarker.Load() {
						version := tc.marker
						if version == "null" && mode() == "Suspended" {
							version = ""
						}
						writeS3RetiredHead(w, version)
						return
					}
					w.Header().Set("ETag", `"current-data"`)
					w.Header().Set("Content-Length", "64")
				case http.MethodPut:
					checkS3MarkerPut(t, r, `"current-data"`)
					puts.Add(1)
					hasMarker.Store(true)
					w.Header().Set("x-amz-checksum-sha256", s3TestChecksum(nil))
				case http.MethodDelete:
					checkS3TestVersion(t, r, dataVersion)
					if deletes.Add(1) == 1 {
						writeS3TestError(w, http.StatusForbidden, "AccessDenied")
						return
					}
					removed.Store(true)
					w.WriteHeader(http.StatusNoContent)
				default:
					t.Errorf("unexpected method %q", r.Method)
					w.WriteHeader(http.StatusBadRequest)
				}
			})
			if err := store.retire(t.Context(), s3TestKey); !errors.Is(err, errBlobUnavailable) || !hasMarker.Load() || removed.Load() {
				t.Fatalf("first retire = %v, marker %v, removed %v", err, hasMarker.Load(), removed.Load())
			}
			restarting.Store(true)
			restarted, err := openS3(t.Context(), store.config)
			if err != nil {
				t.Fatalf("open S3 after version mode transition: %v", err)
			}
			if err := restarted.retire(t.Context(), s3TestKey); err != nil || !removed.Load() || puts.Load() != 1 || deletes.Load() != 2 || laterPages.Load() != 2 {
				t.Fatalf("restart retire = %v, deleted %v, PUTs %d, DELETEs %d, pages %d", err, removed.Load(), puts.Load(), deletes.Load(), laterPages.Load())
			}
		})
	}
}

func TestS3RetireRejectsUncertainFence(t *testing.T) {
	for _, tc := range []struct {
		name, listing string
		head, list    int
	}{
		{name: "unavailable HEAD", head: http.StatusForbidden},
		{name: "missing data ETag", head: http.StatusAccepted},
		{name: "unavailable listing", list: http.StatusForbidden},
		{name: "missing marker", listing: "<ListVersionsResult/>"},
		{name: "missing cursor", listing: "<ListVersionsResult><IsTruncated>true</IsTruncated></ListVersionsResult>"},
		{name: "duplicate cursor", listing: "<ListVersionsResult><IsTruncated>true</IsTruncated><NextKeyMarker>key</NextKeyMarker></ListVersionsResult>"},
		{name: "old version without established fence", listing: "<ListVersionsResult><Version><Key>staging/team/d9f78383/42</Key><VersionId>older</VersionId><IsLatest>false</IsLatest><Size>64</Size></Version></ListVersionsResult>"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			store := newS3TestStoreMode(t, "Enabled", func(w http.ResponseWriter, r *http.Request) {
				switch r.Method {
				case http.MethodHead:
					if tc.head != 0 {
						w.WriteHeader(tc.head)
						return
					}
					writeS3RetiredHead(w, "marker")
				case http.MethodGet:
					if tc.list != 0 {
						writeS3TestError(w, tc.list, "AccessDenied")
						return
					}
					_, _ = io.WriteString(w, tc.listing)
				default:
					t.Errorf("unsafe operation during failed retirement: %s", r.Method)
					w.WriteHeader(http.StatusBadRequest)
				}
			})
			if err := store.retire(t.Context(), s3TestKey); !errors.Is(err, errBlobUnavailable) {
				t.Fatalf("retire = %v", err)
			}
		})
	}
}

func TestS3RetireValidationAndDeadline(t *testing.T) {
	var puts atomic.Int32
	store := newS3TestStore(t, func(w http.ResponseWriter, r *http.Request) {
		switch r.Method {
		case http.MethodHead:
			w.WriteHeader(http.StatusNotFound)
		case http.MethodPut:
			puts.Add(1)
			writeS3TestError(w, http.StatusPreconditionFailed, "PreconditionFailed")
		default:
			t.Errorf("unexpected method %q", r.Method)
			w.WriteHeader(http.StatusBadRequest)
		}
	})
	if err := store.retire(t.Context(), "../wrong"); !errors.Is(err, errBlobInvalid) {
		t.Fatalf("invalid key = %v", err)
	}
	ctx, cancel := context.WithTimeout(t.Context(), 50*time.Millisecond)
	defer cancel()
	if err := store.retire(ctx, s3TestKey); !errors.Is(err, context.DeadlineExceeded) || puts.Load() == 0 {
		t.Fatalf("retirement deadline = %v after %d PUTs", err, puts.Load())
	}
}

func TestOlderCiphertextVersionsRejectsMalformedState(t *testing.T) {
	key := "prefix/key"
	for _, page := range []s3.ListObjectVersionsOutput{
		{DeleteMarkers: []types.DeleteMarkerEntry{{Key: aws.String(key), IsLatest: aws.Bool(true)}}},
		{Versions: []types.ObjectVersion{{Key: aws.String(key)}}},
		{Versions: []types.ObjectVersion{{Key: aws.String(key), VersionId: aws.String("marker"), IsLatest: aws.Bool(false)}}},
		{Versions: []types.ObjectVersion{{Key: aws.String(key), VersionId: aws.String("alien"), IsLatest: aws.Bool(true)}}},
		{Versions: []types.ObjectVersion{{Key: aws.String(key), VersionId: aws.String("marker"), IsLatest: aws.Bool(true), Size: aws.Int64(64)}}},
	} {
		if versions, marker, err := olderCiphertextVersions(&page, key, "marker"); versions != nil || marker || !errors.Is(err, errBlobUnavailable) {
			t.Fatalf("versions = %v, marker %v, err %v", versions, marker, err)
		}
	}
}

func checkS3MarkerPut(t *testing.T, r *http.Request, etag string) {
	t.Helper()
	if r.ContentLength != 0 || r.Header.Get("x-amz-meta-"+retiredS3Metadata) != "1" || r.Header.Get("x-amz-checksum-sha256") != s3TestChecksum(nil) {
		t.Errorf("incorrect private retirement marker request: %s", r.URL.Path)
	}
	if got := r.Header.Get("If-Match"); got != etag || (r.Header.Get("If-None-Match") == "*") != (etag == "") {
		t.Errorf("retirement marker conditions If-Match %q, If-None-Match %q for ETag %q", got, r.Header.Get("If-None-Match"), etag)
	}
}

func writeS3RetiredHead(w http.ResponseWriter, version string) {
	w.Header().Set("Content-Length", "0")
	w.Header().Set("ETag", `"retired-empty"`)
	w.Header().Set("x-amz-meta-"+retiredS3Metadata, "1")
	if version != "" {
		w.Header().Set("x-amz-version-id", version)
	}
}

func writeS3TestVersion(w http.ResponseWriter, key, version string, latest bool, size int) {
	_, _ = fmt.Fprintf(w, "<Version><Key>%s</Key><VersionId>%s</VersionId><IsLatest>%s</IsLatest><Size>%d</Size></Version>", key, version, strconv.FormatBool(latest), size)
}
