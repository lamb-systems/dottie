package atproto

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"

	"github.com/ipfs/go-cid"
	"github.com/multiformats/go-multihash"

	"github.com/lamb-systems/dottie/internal/publication"
)

var (
	ErrReadRecordMissing    = errors.New("required vault record is missing")
	ErrReadBlobMissing      = errors.New("published blob is missing")
	ErrReadBlobTransport    = errors.New("published blob transport failed")
	ErrReadBlobTooLarge     = errors.New("published blob exceeds the read limit")
	ErrReadBlobTruncated    = errors.New("published blob is truncated")
	ErrReadBlobSizeMismatch = errors.New("published blob size differs from its record")
	ErrReadBlobCIDMismatch  = errors.New("published blob CID mismatch")
)

type BlobReader struct {
	Transport    Transport
	Budgets      Budgets
	MaxBlobBytes int64
}

func (r BlobReader) FetchBlob(ctx context.Context, did string, blobCID []byte, declaredSize int64) ([]byte, error) {
	if r.Transport == nil {
		return nil, fmt.Errorf("%w: transport is required", ErrReadBlobTransport)
	}
	parsed, err := cid.Cast(blobCID)
	if err != nil {
		return nil, ErrReadBlobCIDMismatch
	}
	blob, err := r.fetchBlob(ctx, did, parsed, declaredSize)
	if err != nil {
		return nil, err
	}
	actual, err := rawBlobCID(blob)
	if err != nil || !bytes.Equal(actual, blobCID) {
		return nil, ErrReadBlobCIDMismatch
	}
	return bytes.Clone(blob), nil
}

func (r BlobReader) fetchBlob(ctx context.Context, did string, blobCID cid.Cid, declaredSize int64) ([]byte, error) {
	maximum := r.MaxBlobBytes
	if maximum <= 0 || maximum > int64(publication.MaxBlobBytes) {
		maximum = int64(publication.MaxBlobBytes)
	}
	if declaredSize <= 0 || declaredSize > maximum {
		return nil, ErrReadBlobTooLarge
	}
	status, stream, err := r.Transport.OpenStream(
		ctx,
		"com.atproto.sync.getBlob",
		url.Values{"did": {did}, "cid": {blobCID.String()}},
	)
	if stream != nil {
		defer stream.Close()
	}
	if err != nil {
		return nil, fmt.Errorf("%w: %w", ErrReadBlobTransport, err)
	}
	if status == http.StatusNotFound {
		return nil, ErrReadBlobMissing
	}
	if status < 200 || status >= 300 || stream == nil {
		return nil, ErrReadBlobTransport
	}
	blob, err := io.ReadAll(io.LimitReader(stream, declaredSize+1))
	if err != nil {
		return nil, fmt.Errorf("%w: %w", ErrReadBlobTransport, err)
	}
	if int64(len(blob)) < declaredSize {
		return nil, ErrReadBlobTruncated
	}
	if int64(len(blob)) > maximum {
		return nil, ErrReadBlobTooLarge
	}
	if int64(len(blob)) > declaredSize {
		return nil, ErrReadBlobSizeMismatch
	}
	return blob, nil
}

func rawBlobCID(data []byte) ([]byte, error) {
	digest, err := multihash.Sum(data, multihash.SHA2_256, -1)
	if err != nil {
		return nil, fmt.Errorf("%w: CID digest", ErrReadBlobCIDMismatch)
	}
	return cid.NewCidV1(cid.Raw, digest).Bytes(), nil
}
