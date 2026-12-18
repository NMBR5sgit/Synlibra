// Package transfers implements the content-transfer API (API §13): chunked,
// verified uploads of large content and chunked downloads of Core-produced
// content. A transfer belongs to the principal, agent instance and
// connection that began it; partial content never becomes active.
package transfers

import (
	"bytes"
	"context"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"regexp"
	"sync"
	"time"

	"github.com/NMBR5sgit/Synlibra/internal/authorization"
	"github.com/NMBR5sgit/Synlibra/internal/clock"
	"github.com/NMBR5sgit/Synlibra/internal/errs"
	"github.com/NMBR5sgit/Synlibra/internal/ids"
	"github.com/NMBR5sgit/Synlibra/internal/storage"
	"github.com/NMBR5sgit/Synlibra/internal/storage/blobs"
)

// Limits and defaults (API §13, RPS §3.3).
const (
	MaxChunkSize      = 256 << 10
	DefaultLifetime   = 15 * time.Minute
	MaxPackageSize    = 512 << 20
	MaxAttachmentSize = 256 << 20
)

// Upload purposes (R-16). Download transfers are created only by Core
// operations (package export) and carry PurposePackageExport.
const (
	PurposeAttachment    = "attachment"
	PurposePackage       = "package"
	PurposePackageExport = "package_export"
)

var purposes = map[string]struct {
	perm    string
	maxSize int64
	media   map[string]bool
}{
	PurposeAttachment: {perm: "resource.create", maxSize: MaxAttachmentSize},
	PurposePackage: {perm: "resource.import", maxSize: MaxPackageSize,
		media: map[string]bool{"application/zip": true, "application/vnd.synlibra.package+zip": true}},
}

// PackageMediaType is the media type of exported packages.
const PackageMediaType = "application/vnd.synlibra.package+zip"

var mediaRe = regexp.MustCompile(`^[a-z0-9][a-z0-9!#$&^_.+-]{0,63}/[a-z0-9][a-z0-9!#$&^_.+-]{0,126}$`)
var shaRe = regexp.MustCompile(`^[0-9a-f]{64}$`)

// Owner identifies who may use a transfer.
type Owner struct {
	Subject      authorization.Subject
	ConnectionID string
}

func (o Owner) agent() *string {
	if o.Subject.AgentInstanceID == "" {
		return nil
	}
	return &o.Subject.AgentInstanceID
}

// Service runs transfers.
type Service struct {
	db       *storage.DB
	blobs    *blobs.Store
	authz    *authorization.Engine
	clock    clock.Clock
	Lifetime time.Duration
	mu       sync.Mutex
	locks    map[string]*sync.Mutex
}

// New returns a transfer service.
func New(db *storage.DB, store *blobs.Store, authz *authorization.Engine) *Service {
	return &Service{db: db, blobs: store, authz: authz, clock: db.Clock(), Lifetime: DefaultLifetime, locks: map[string]*sync.Mutex{}}
}

func (s *Service) lock(id string) func() {
	s.mu.Lock()
	m, ok := s.locks[id]
	if !ok {
		m = &sync.Mutex{}
		s.locks[id] = m
	}
	s.mu.Unlock()
	m.Lock()
	return m.Unlock
}

func (s *Service) forget(id string) {
	s.mu.Lock()
	delete(s.locks, id)
	s.mu.Unlock()
}

func (s *Service) partPath(id string) string {
	return filepath.Join(s.blobs.Root(), "tmp", "transfer-"+id+".part")
}

func invalid(field string) error {
	return errs.New(errs.APIInvalidRequest, "The request parameters are invalid.").WithDetails(map[string]any{"field": field})
}

// BeginInput are content.begin_transfer parameters.
type BeginInput struct {
	Direction   string
	ContentSize int64
	SHA256      string
	MediaType   string
	Purpose     string
}

// BeginResult is the content.begin_transfer result.
type BeginResult struct {
	TransferID       string `json:"transfer_id"`
	MaximumChunkSize int    `json:"maximum_chunk_size"`
	ExpiresAt        string `json:"expires_at"`
}

// Begin authorizes and opens an upload. Clients cannot begin downloads:
// those are created by the Core operation that produces the content.
func (s *Service) Begin(ctx context.Context, o Owner, in BeginInput) (*BeginResult, error) {
	if in.Direction != "upload" {
		return nil, invalid("direction")
	}
	p, ok := purposes[in.Purpose]
	if !ok {
		return nil, invalid("purpose")
	}
	if !shaRe.MatchString(in.SHA256) {
		return nil, invalid("sha256")
	}
	if !mediaRe.MatchString(in.MediaType) || (p.media != nil && !p.media[in.MediaType]) {
		return nil, invalid("media_type")
	}
	if in.ContentSize < 0 {
		return nil, invalid("content_size")
	}
	if in.ContentSize > p.maxSize {
		return nil, errs.New(errs.TransferTooLarge, "content exceeds the maximum size for this purpose").
			WithDetails(map[string]any{"maximum_size": p.maxSize})
	}
	s.PurgeExpired(ctx)
	var out *BeginResult
	err := s.db.WithTx(ctx, func(tx *storage.Tx) error {
		human := o.Subject.PrincipalID
		if o.Subject.AgentInstanceID != "" {
			a, err := tx.GetAgentInstance(ctx, o.Subject.AgentInstanceID)
			if err != nil {
				return err
			}
			if a == nil {
				return errs.New(errs.APIAgentNotRegistered, "")
			}
			human = a.UserPrincipalID
		}
		if _, err := s.authz.Require(ctx, tx.Q, o.Subject, authorization.Request{Permission: p.perm,
			Scope: authorization.Scope{Type: authorization.ScopeUser, ID: human}}); err != nil {
			return err
		}
		now := tx.Now()
		x := &storage.Transfer{ID: ids.NewAt(now), PrincipalID: o.Subject.PrincipalID, AgentInstanceID: o.agent(),
			ConnectionID: o.ConnectionID, Direction: "upload", Purpose: in.Purpose, ContentSize: in.ContentSize, SHA256: in.SHA256,
			MediaType: in.MediaType, Status: "open", CreatedAt: clock.Format(now), ExpiresAt: clock.Format(now.Add(s.Lifetime))}
		f, err := os.OpenFile(s.partPath(x.ID), os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0o600)
		if err != nil {
			return errs.Wrap(errs.DBIOFailure, "transfer storage cannot be created", err)
		}
		f.Close()
		if err := tx.InsertTransfer(ctx, x); err != nil {
			os.Remove(s.partPath(x.ID))
			return err
		}
		out = &BeginResult{TransferID: x.ID, MaximumChunkSize: MaxChunkSize, ExpiresAt: x.ExpiresAt}
		return nil
	})
	return out, err
}

// owned loads a transfer and checks that it belongs to o. Transfers of
// other principals, agent instances or connections are reported as not
// found, so their existence is not revealed.
func (s *Service) owned(ctx context.Context, o Owner, id string, sameConnection bool) (*storage.Transfer, error) {
	if !ids.IsV7(id) {
		return nil, invalid("transfer_id")
	}
	x, err := s.db.Read().GetTransfer(ctx, id)
	if err != nil {
		return nil, err
	}
	agent := ""
	if x != nil && x.AgentInstanceID != nil {
		agent = *x.AgentInstanceID
	}
	if x == nil || x.PrincipalID != o.Subject.PrincipalID || agent != o.Subject.AgentInstanceID ||
		(sameConnection && x.ConnectionID != o.ConnectionID) {
		return nil, errs.New(errs.TransferNotFound, "")
	}
	return x, nil
}

func (s *Service) expired(x *storage.Transfer) bool {
	t, err := time.Parse(time.RFC3339Nano, x.ExpiresAt)
	return err != nil || !s.clock.Now().Before(t)
}

// close finalizes a transfer and removes its partial file.
func (s *Service) close(ctx context.Context, id, status string, blob *string) error {
	err := s.db.WithTx(ctx, func(tx *storage.Tx) error { return tx.CloseTransfer(ctx, id, status, blob) })
	os.Remove(s.partPath(id))
	s.forget(id)
	return err
}

// ChunkResult is the content.transfer_chunk result.
type ChunkResult struct {
	TransferID     string  `json:"transfer_id"`
	ReceivedBytes  int64   `json:"received_bytes"`
	NextChunkIndex int64   `json:"next_chunk_index"`
	DataBase64     *string `json:"data_base64"`
	Final          bool    `json:"final"`
}

func checkGeometry(x *storage.Transfer, index, offset, length int64) error {
	if index < 0 || offset < 0 || offset != index*MaxChunkSize {
		return errs.New(errs.TransferInvalidChunk, "chunk index and offset do not match").WithDetails(map[string]any{"field": "offset"})
	}
	if offset >= x.ContentSize && !(x.ContentSize == 0 && offset == 0) {
		return errs.New(errs.TransferInvalidChunk, "offset is out of range").WithDetails(map[string]any{"field": "offset"})
	}
	if length < 0 {
		return nil
	}
	want := x.ContentSize - offset
	if want > MaxChunkSize {
		want = MaxChunkSize
	}
	if length != want {
		return errs.New(errs.TransferInvalidChunk, "every chunk except the last must be exactly maximum_chunk_size bytes").
			WithDetails(map[string]any{"expected_size": want})
	}
	return nil
}

// Upload accepts one upload chunk. Chunks arrive in order; a repeated chunk
// with identical bytes is acknowledged without change, a repeated chunk
// with different bytes is rejected.
func (s *Service) Upload(ctx context.Context, o Owner, id string, index, offset int64, data []byte) (*ChunkResult, error) {
	x, err := s.owned(ctx, o, id, true)
	if err != nil {
		return nil, err
	}
	unlock := s.lock(id)
	defer unlock()
	if x, err = s.db.Read().GetTransfer(ctx, id); err != nil {
		return nil, err
	}
	if x.Direction != "upload" {
		return nil, invalid("transfer_id")
	}
	if err := s.usable(ctx, x); err != nil {
		return nil, err
	}
	if err := checkGeometry(x, index, offset, int64(len(data))); err != nil {
		return nil, err
	}
	res := &ChunkResult{TransferID: id}
	f, err := os.OpenFile(s.partPath(id), os.O_RDWR, 0)
	if err != nil {
		s.close(ctx, id, "failed", nil)
		return nil, errs.New(errs.TransferIncomplete, "transfer storage was lost; begin a new transfer")
	}
	defer f.Close()
	switch {
	case index < x.NextChunkIndex:
		prev := make([]byte, len(data))
		if _, err := f.ReadAt(prev, offset); err != nil || !bytes.Equal(prev, data) {
			return nil, errs.New(errs.TransferInvalidChunk, "a different chunk was already received at this index")
		}
	case index > x.NextChunkIndex:
		return nil, errs.New(errs.TransferInvalidChunk, "chunks must be sent in order").
			WithDetails(map[string]any{"next_chunk_index": x.NextChunkIndex})
	default:
		if _, err := f.WriteAt(data, offset); err != nil {
			return nil, errs.Wrap(errs.DBIOFailure, "chunk cannot be stored", err)
		}
		received := offset + int64(len(data))
		if err := s.db.WithTx(ctx, func(tx *storage.Tx) error { return tx.AdvanceTransfer(ctx, id, index, received) }); err != nil {
			return nil, err
		}
		x.NextChunkIndex, x.ReceivedBytes = index+1, received
	}
	res.ReceivedBytes, res.NextChunkIndex = x.ReceivedBytes, x.NextChunkIndex
	res.Final = x.ReceivedBytes == x.ContentSize
	return res, nil
}

// usable rejects closed and expired transfers (expiring them on the way).
func (s *Service) usable(ctx context.Context, x *storage.Transfer) error {
	if x.Status != "open" {
		if x.Status == "expired" {
			return errs.New(errs.TransferExpired, "")
		}
		return errs.New(errs.TransferNotFound, "the transfer is not open")
	}
	if s.expired(x) {
		s.close(ctx, x.ID, "expired", nil)
		return errs.New(errs.TransferExpired, "")
	}
	return nil
}

// Download returns one chunk of a download transfer. Any chunk may be read
// repeatedly until the transfer is finished, cancelled or expired.
func (s *Service) Download(ctx context.Context, o Owner, id string, index, offset int64) ([]byte, *ChunkResult, error) {
	x, err := s.owned(ctx, o, id, false)
	if err != nil {
		return nil, nil, err
	}
	if x.Direction != "download" || x.SourceBlob == nil {
		return nil, nil, invalid("transfer_id")
	}
	if err := s.usable(ctx, x); err != nil {
		return nil, nil, err
	}
	if err := checkGeometry(x, index, offset, -1); err != nil {
		return nil, nil, err
	}
	f, err := s.blobs.OpenBlob(*x.SourceBlob)
	if err != nil {
		return nil, nil, err
	}
	defer f.Close()
	n := x.ContentSize - offset
	if n > MaxChunkSize {
		n = MaxChunkSize
	}
	buf := make([]byte, n)
	if _, err := f.ReadAt(buf, offset); err != nil && err != io.EOF {
		return nil, nil, errs.Wrap(errs.DBIOFailure, "content cannot be read", err)
	}
	return buf, &ChunkResult{TransferID: id, ReceivedBytes: offset + n, NextChunkIndex: index + 1, Final: offset+n == x.ContentSize}, nil
}

// FinishResult is the content.finish_transfer result.
type FinishResult struct {
	TransferID  string `json:"transfer_id"`
	Status      string `json:"status"`
	SHA256      string `json:"sha256"`
	ContentSize int64  `json:"content_size"`
}

// Finish completes a transfer. For uploads Core verifies total size,
// complete coverage, the final SHA-256 and the purpose's content-type
// constraint before the content is stored as an available blob.
func (s *Service) Finish(ctx context.Context, o Owner, id string) (*FinishResult, error) {
	x, err := s.owned(ctx, o, id, true)
	if err != nil {
		return nil, err
	}
	unlock := s.lock(id)
	defer unlock()
	if x, err = s.db.Read().GetTransfer(ctx, id); err != nil {
		return nil, err
	}
	if err := s.usable(ctx, x); err != nil {
		return nil, err
	}
	out := &FinishResult{TransferID: id, Status: "finished", SHA256: x.SHA256, ContentSize: x.ContentSize}
	if x.Direction == "download" {
		return out, s.close(ctx, id, "finished", nil)
	}
	if x.ReceivedBytes != x.ContentSize {
		return nil, errs.New(errs.TransferIncomplete, "not every chunk was received").
			WithDetails(map[string]any{"received_bytes": x.ReceivedBytes, "content_size": x.ContentSize})
	}
	f, err := os.Open(s.partPath(id))
	if err != nil {
		s.close(ctx, id, "failed", nil)
		return nil, errs.New(errs.TransferIncomplete, "transfer storage was lost; begin a new transfer")
	}
	if x.Purpose == PurposePackage {
		magic := make([]byte, 4)
		if _, err := f.ReadAt(magic, 0); err != nil || !(bytes.Equal(magic, []byte("PK\x03\x04")) || bytes.Equal(magic, []byte("PK\x05\x06"))) {
			f.Close()
			s.close(ctx, id, "failed", nil)
			return nil, errs.New(errs.PackageInvalid, "content is not a ZIP archive")
		}
	}
	sha, _, err := s.blobs.Put(f, x.SHA256, x.ContentSize, purposes[x.Purpose].maxSize)
	f.Close()
	if err != nil {
		s.close(ctx, id, "failed", nil)
		if errs.CodeOf(err) == errs.BlobCorrupt {
			return nil, errs.New(errs.TransferDigest, "content does not match the declared SHA-256")
		}
		return nil, err
	}
	err = s.db.WithTx(ctx, func(tx *storage.Tx) error {
		if err := tx.UpsertBlob(ctx, sha, x.ContentSize, x.MediaType); err != nil {
			return err
		}
		return tx.CloseTransfer(ctx, id, "finished", &sha)
	})
	os.Remove(s.partPath(id))
	s.forget(id)
	if err != nil {
		return nil, err
	}
	return out, nil
}

// Cancel cancels an open transfer and reclaims its temporary storage.
func (s *Service) Cancel(ctx context.Context, o Owner, id string) (*FinishResult, error) {
	x, err := s.owned(ctx, o, id, false)
	if err != nil {
		return nil, err
	}
	unlock := s.lock(id)
	defer unlock()
	// Re-read under the lock: a concurrent Finish may have closed it.
	if x, err = s.db.Read().GetTransfer(ctx, id); err != nil {
		return nil, err
	}
	if x.Status != "open" {
		return nil, errs.New(errs.TransferNotFound, "the transfer is not open")
	}
	if err := s.close(ctx, id, "cancelled", nil); err != nil {
		return nil, err
	}
	return &FinishResult{TransferID: id, Status: "cancelled", SHA256: x.SHA256, ContentSize: x.ContentSize}, nil
}

// PurgeExpired expires overdue open transfers and removes their partial
// content (bounded batch; best effort).
func (s *Service) PurgeExpired(ctx context.Context) {
	idsList, err := s.db.Read().ExpiredTransfers(ctx, clock.Format(s.clock.Now()), 100)
	if err != nil {
		return
	}
	for _, id := range idsList {
		s.close(ctx, id, "expired", nil)
	}
}

// Finished returns a finished upload of the given purpose that belongs to
// the subject (principal and agent instance) and has not expired. This is
// how other operations consume uploaded content.
func (s *Service) Finished(ctx context.Context, q storage.Q, sub authorization.Subject, id, purpose string) (*storage.Transfer, error) {
	if !ids.IsV7(id) {
		return nil, invalid("transfer_id")
	}
	x, err := q.GetTransfer(ctx, id)
	if err != nil {
		return nil, err
	}
	agent := ""
	if x != nil && x.AgentInstanceID != nil {
		agent = *x.AgentInstanceID
	}
	if x == nil || x.PrincipalID != sub.PrincipalID || agent != sub.AgentInstanceID || x.Direction != "upload" {
		return nil, errs.New(errs.TransferNotFound, "")
	}
	if x.Purpose != purpose {
		return nil, invalid("transfer_id")
	}
	if x.Status == "open" {
		return nil, errs.New(errs.TransferIncomplete, "the transfer is not finished")
	}
	if x.Status != "finished" || x.SourceBlob == nil {
		return nil, errs.New(errs.TransferNotFound, "")
	}
	if s.expired(x) {
		return nil, errs.New(errs.TransferExpired, "")
	}
	return x, nil
}

// CreateDownload opens a download transfer for Core-produced content that is
// already stored as an available blob.
func (s *Service) CreateDownload(ctx context.Context, tx *storage.Tx, o Owner, sha string, size int64, media, purpose string) (*BeginResult, error) {
	now := tx.Now()
	x := &storage.Transfer{ID: ids.NewAt(now), PrincipalID: o.Subject.PrincipalID, AgentInstanceID: o.agent(),
		ConnectionID: o.ConnectionID, Direction: "download", Purpose: purpose, ContentSize: size, SHA256: sha, MediaType: media,
		ReceivedBytes: size, Status: "open", SourceBlob: &sha, CreatedAt: clock.Format(now), ExpiresAt: clock.Format(now.Add(s.Lifetime))}
	if err := tx.InsertTransfer(ctx, x); err != nil {
		return nil, fmt.Errorf("download transfer: %w", err)
	}
	return &BeginResult{TransferID: x.ID, MaximumChunkSize: MaxChunkSize, ExpiresAt: x.ExpiresAt}, nil
}
