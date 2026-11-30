package documentsstore

import (
	"context"
	"errors"
	"time"

	"github.com/aws/aws-sdk-go-v2/aws"
	"github.com/aws/aws-sdk-go-v2/service/s3"
	"github.com/greenpau/go-authcrunch-aws-dyndb/dynamo"
)

const retiredS3Metadata = "authcrunch-retired"

// retire permanently fences a unique attempt key and removes its ciphertext.
// The private zero-byte marker must remain current, including under S3 lifecycle
// policies, so a delayed conditional upload still fails after retirement.
func (s *s3BlobStore) retire(ctx context.Context, key string) error {
	if !s.validKey(key) {
		return errBlobInvalid
	}
	ctx, cancel := context.WithTimeout(ctx, s.config.Timeout)
	defer cancel()
	markerVersion, err := s.placeRetirementMarker(ctx, key)
	if err != nil {
		return err
	}
	if s.versioning == "" {
		return nil
	}
	return s.reapObjectVersions(ctx, key, markerVersion)
}

func (s *s3BlobStore) placeRetirementMarker(ctx context.Context, key string) (string, error) {
	const maxBackoff = 250 * time.Millisecond
	backoff := 10 * time.Millisecond
	var unresolvedWrite error
	for {
		result, err := s.headObject(ctx, key)
		if err != nil && !errors.Is(err, errBlobNotFound) {
			return "", errors.Join(unresolvedWrite, err)
		}
		var etag *string
		if result != nil {
			if marker, ok := result.Metadata[retiredS3Metadata]; ok {
				version, valid := s.observedVersion(result.VersionId)
				if marker != "1" || !valid || result.ContentLength == nil || *result.ContentLength != 0 || aws.ToBool(result.DeleteMarker) {
					return "", errors.Join(unresolvedWrite, errBlobUnavailable)
				}
				return version, nil
			}
			if !dynamo.ValidText(aws.ToString(result.ETag), 1024) || aws.ToBool(result.DeleteMarker) {
				return "", errors.Join(unresolvedWrite, errBlobUnavailable)
			}
			etag = result.ETag
		}
		if ctx.Err() != nil {
			return "", errors.Join(unresolvedWrite, blobUnavailable(ctx))
		}
		_, writeErr := s.writeObject(ctx, key, nil, etag, map[string]string{retiredS3Metadata: "1"})
		// Confirm the marker on the next HEAD. A competing upload can win
		// before the fence, and a lost response can hide a successful fence.
		if writeErr != nil {
			switch {
			case errors.Is(writeErr, errBlobUncertain):
				unresolvedWrite = writeErr
			case errors.Is(writeErr, errBlobConflict):
			default:
				return "", errors.Join(unresolvedWrite, writeErr)
			}
			select {
			case <-ctx.Done():
				return "", errors.Join(unresolvedWrite, ctx.Err())
			case <-time.After(backoff):
				backoff = min(backoff*2, maxBackoff)
			}
		}
	}
}

func (s *s3BlobStore) reapObjectVersions(ctx context.Context, key, markerVersion string) error {
	fullKey := s.config.Prefix + "/" + key
	input := &s3.ListObjectVersionsInput{
		Bucket:              aws.String(s.config.Bucket),
		ExpectedBucketOwner: optionalS3String(s.config.ExpectedBucketOwner),
		Prefix:              aws.String(fullKey),
	}
	var seenMarker bool
	for {
		page, err := s.api.ListObjectVersions(ctx, input)
		if err != nil {
			return blobUnavailable(ctx)
		}
		older, marker, err := olderCiphertextVersions(page, fullKey, markerVersion)
		if err != nil {
			return err
		}
		seenMarker = seenMarker || marker
		if len(older) != 0 {
			if !seenMarker {
				return errBlobUnavailable
			}
			for _, version := range older {
				if err := s.delete(ctx, key, version); err != nil {
					return err
				}
			}
			// An S3 pagination cursor may identify a deleted version. Start
			// a fresh scan to verify no ciphertext versions were left behind.
			input.KeyMarker, input.VersionIdMarker = nil, nil
			seenMarker = false
			continue
		}
		if !aws.ToBool(page.IsTruncated) {
			if !seenMarker {
				return errBlobUnavailable
			}
			return nil
		}
		if aws.ToString(page.NextKeyMarker) == "" || (aws.ToString(page.NextKeyMarker) == aws.ToString(input.KeyMarker) &&
			aws.ToString(page.NextVersionIdMarker) == aws.ToString(input.VersionIdMarker)) {
			return errBlobUnavailable
		}
		input.KeyMarker, input.VersionIdMarker = page.NextKeyMarker, page.NextVersionIdMarker
	}
}

func olderCiphertextVersions(page *s3.ListObjectVersionsOutput, key, markerVersion string) ([]string, bool, error) {
	for _, marker := range page.DeleteMarkers {
		if aws.ToString(marker.Key) == key && aws.ToBool(marker.IsLatest) {
			return nil, false, errBlobUnavailable
		}
	}
	var older []string
	var seenMarker bool
	for _, object := range page.Versions {
		if aws.ToString(object.Key) != key {
			continue
		}
		version := aws.ToString(object.VersionId)
		if version == "" || !validS3Version(version) || aws.ToBool(object.IsLatest) != (version == markerVersion) {
			return nil, false, errBlobUnavailable
		}
		if version == markerVersion {
			if object.Size == nil || *object.Size != 0 {
				return nil, false, errBlobUnavailable
			}
			seenMarker = true
		} else {
			older = append(older, version)
		}
	}
	return older, seenMarker, nil
}
