package api

import (
	"context"
	"encoding/base64"

	"github.com/NMBR5sgit/Synlibra/internal/api/protocol"
	"github.com/NMBR5sgit/Synlibra/internal/errs"
	"github.com/NMBR5sgit/Synlibra/internal/packages"
	"github.com/NMBR5sgit/Synlibra/internal/storage"
	"github.com/NMBR5sgit/Synlibra/internal/transfers"
)

// Content transfer and package feature identifiers (API §13, §16).
const (
	FeatureContentTransfer = "content.transfer"
	FeaturePackageImport   = "package.import"
	FeaturePackageExport   = "package.export"
)

func (s *Server) registerPackage() {
	for _, m := range []*Method{
		{Name: "content.begin_transfer", Feature: FeatureContentTransfer, Timeout: TimeoutMutation, Fn: s.contentBegin},
		{Name: "content.transfer_chunk", Feature: FeatureContentTransfer, Timeout: TimeoutMutation, Fn: s.contentChunk},
		{Name: "content.finish_transfer", Feature: FeatureContentTransfer, Timeout: TimeoutPackage, Fn: s.contentFinish},
		{Name: "content.cancel_transfer", Feature: FeatureContentTransfer, Timeout: TimeoutMutation, Fn: s.contentCancel},
		{Name: "package.validate", Feature: FeaturePackageImport, Timeout: TimeoutPackage, Fn: s.packageValidate},
		{Name: "package.import", Feature: FeaturePackageImport, Timeout: TimeoutPackage, Fn: s.packageImport},
		{Name: "package.export", Feature: FeaturePackageExport, Timeout: TimeoutPackage, Fn: s.packageExport},
	} {
		m.SelfAuthorized = true
		s.Register(m)
	}
}

// xfer and pkgs return the transfer and package services, bound lazily
// like svc (Deps are complete by the time requests are served).
func (s *Server) xfer() *transfers.Service {
	s.xferOnce.Do(func() { s.transfers = transfers.New(s.deps.DB, s.deps.Blobs, s.deps.Authz) })
	return s.transfers
}

func (s *Server) pkgs() *packages.Service {
	s.pkgOnce.Do(func() {
		s.packages = packages.New(s.deps.DB, s.deps.Blobs, s.svc(), s.xfer())
		s.packages.Signer = s.deps.Signer
	})
	return s.packages
}

func (s *Server) owner(sess *Session) transfers.Owner {
	return transfers.Owner{Subject: sess.Subject(s.deps.MachineID), ConnectionID: sess.ID}
}

type beginTransferParams struct {
	Direction   string `json:"direction"`
	ContentSize int64  `json:"content_size"`
	SHA256      string `json:"sha256"`
	MediaType   string `json:"media_type"`
	Purpose     string `json:"purpose"`
}

func (s *Server) contentBegin(ctx context.Context, sess *Session, req *protocol.Request) (any, error) {
	var p beginTransferParams
	if err := protocol.DecodeParams(req.Params, &p); err != nil {
		return nil, err
	}
	return s.xfer().Begin(ctx, s.owner(sess), transfers.BeginInput{Direction: p.Direction, ContentSize: p.ContentSize,
		SHA256: p.SHA256, MediaType: p.MediaType, Purpose: p.Purpose})
}

type chunkParams struct {
	TransferID string  `json:"transfer_id"`
	ChunkIndex int64   `json:"chunk_index"`
	Offset     int64   `json:"offset"`
	DataBase64 *string `json:"data_base64"`
}

func (s *Server) contentChunk(ctx context.Context, sess *Session, req *protocol.Request) (any, error) {
	var p chunkParams
	if err := protocol.DecodeParams(req.Params, &p); err != nil {
		return nil, err
	}
	if p.DataBase64 == nil {
		// No data: a download read.
		b, r, err := s.xfer().Download(ctx, s.owner(sess), p.TransferID, p.ChunkIndex, p.Offset)
		if err != nil {
			return nil, err
		}
		enc := base64.StdEncoding.EncodeToString(b)
		r.DataBase64 = &enc
		return r, nil
	}
	if base64.StdEncoding.DecodedLen(len(*p.DataBase64)) > transfers.MaxChunkSize+3 {
		return nil, errs.New(errs.APIInvalidRequest, "The request parameters are invalid.").WithDetails(map[string]any{"field": "data_base64"})
	}
	data, err := base64.StdEncoding.Strict().DecodeString(*p.DataBase64)
	if err != nil {
		return nil, errs.New(errs.APIInvalidRequest, "The request parameters are invalid.").WithDetails(map[string]any{"field": "data_base64", "reason": "invalid base64"})
	}
	return s.xfer().Upload(ctx, s.owner(sess), p.TransferID, p.ChunkIndex, p.Offset, data)
}

type transferIDParams struct {
	TransferID string `json:"transfer_id"`
}

func (s *Server) contentFinish(ctx context.Context, sess *Session, req *protocol.Request) (any, error) {
	var p transferIDParams
	if err := protocol.DecodeParams(req.Params, &p); err != nil {
		return nil, err
	}
	return s.xfer().Finish(ctx, s.owner(sess), p.TransferID)
}

func (s *Server) contentCancel(ctx context.Context, sess *Session, req *protocol.Request) (any, error) {
	var p transferIDParams
	if err := protocol.DecodeParams(req.Params, &p); err != nil {
		return nil, err
	}
	return s.xfer().Cancel(ctx, s.owner(sess), p.TransferID)
}

type packageValidateParams struct {
	TransferID     string `json:"transfer_id"`
	Operation      string `json:"operation"`
	Scope          string `json:"scope"`
	Activate       bool   `json:"activate"`
	RequireTrusted bool   `json:"require_trusted"`
}

func (s *Server) packageValidate(ctx context.Context, sess *Session, req *protocol.Request) (any, error) {
	var p packageValidateParams
	if err := protocol.DecodeParams(req.Params, &p); err != nil {
		return nil, err
	}
	return s.pkgs().Validate(ctx, s.caller(sess, req), packages.ValidateInput{TransferID: p.TransferID, Operation: p.Operation,
		Scope: p.Scope, Activate: p.Activate, RequireTrusted: p.RequireTrusted})
}

type packageImportParams struct {
	ValidatedImportID string            `json:"validated_import_id"`
	Operation         string            `json:"operation"`
	ExpectedChanges   []packages.Change `json:"expected_changes"`
}

func (s *Server) packageImport(ctx context.Context, sess *Session, req *protocol.Request) (any, error) {
	var p packageImportParams
	if err := protocol.DecodeParams(req.Params, &p); err != nil {
		return nil, err
	}
	if p.ExpectedChanges == nil {
		return nil, errs.New(errs.APIInvalidRequest, "The request parameters are invalid.").WithDetails(map[string]any{"field": "expected_changes"})
	}
	c := s.caller(sess, req)
	in := packages.ImportInput{ValidatedImportID: p.ValidatedImportID, Operation: p.Operation, ExpectedChanges: p.ExpectedChanges}
	// Re-validation and blob staging happen outside the transaction; the
	// commit (and idempotent replay) happen inside it.
	prep, err := s.pkgs().Prepare(ctx, c, in)
	if err != nil {
		return nil, err
	}
	return s.mutate(ctx, sess, req, func(tx *storage.Tx) (any, error) {
		return s.pkgs().Commit(ctx, tx, c, prep)
	})
}

type packageExportParams struct {
	ResourceIDs                 []string `json:"resource_ids"`
	IncludeRequiredDependencies bool     `json:"include_required_dependencies"`
	Sign                        bool     `json:"sign"`
	Package                     *struct {
		Name      string              `json:"name"`
		Version   string              `json:"version"`
		Publisher *packages.Publisher `json:"publisher"`
	} `json:"package"`
}

func (s *Server) packageExport(ctx context.Context, sess *Session, req *protocol.Request) (any, error) {
	var p packageExportParams
	if err := protocol.DecodeParams(req.Params, &p); err != nil {
		return nil, err
	}
	in := packages.ExportInput{ResourceIDs: p.ResourceIDs, IncludeRequiredDependencies: p.IncludeRequiredDependencies, Sign: p.Sign}
	if p.Package != nil {
		in.Name, in.Version, in.Publisher = p.Package.Name, p.Package.Version, p.Package.Publisher
	}
	return s.pkgs().Export(ctx, s.caller(sess, req), s.owner(sess), in)
}
