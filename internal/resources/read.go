package resources

import (
	"context"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"

	"github.com/NMBR5sgit/Synlibra/internal/authorization"
	"github.com/NMBR5sgit/Synlibra/internal/canonjson"
	"github.com/NMBR5sgit/Synlibra/internal/errs"
	"github.com/NMBR5sgit/Synlibra/internal/storage"
)

// Summary is resource metadata without content (API §8.1 "resource").
type Summary struct {
	ID               string   `json:"id"`
	Type             string   `json:"type"`
	Name             string   `json:"name"`
	Version          string   `json:"version"`
	RevisionID       string   `json:"revision_id"`
	RevisionSequence int64    `json:"revision_sequence"`
	Scope            string   `json:"scope"`
	TrustLevel       string   `json:"trust_level"`
	LifecycleState   string   `json:"lifecycle_state"`
	OwnerPrincipalID string   `json:"owner_principal_id"`
	Tags             []string `json:"tags"`
	Tier             int      `json:"tier"`
	Priority         int      `json:"priority"`
	UpdatedAt        string   `json:"updated_at"`
}

// Content is inline content delivery. Documents are bounded to
// MaxInlineContent, so delivery is always inline; large data travels as
// attachments (R-15).
type Content struct {
	Delivery string         `json:"delivery"`
	Value    map[string]any `json:"value"`
}

// GetResult is the resource.get data object.
type GetResult struct {
	Resource Summary  `json:"resource"`
	Content  *Content `json:"content"`
}

// RevisionInfo is immutable revision metadata.
type RevisionInfo struct {
	ID               string    `json:"id"`
	Sequence         int64     `json:"revision_sequence"`
	ParentRevisionID *string   `json:"parent_revision_id"`
	IsCurrent        bool      `json:"is_current"`
	CreatedAt        string    `json:"created_at"`
	CreatedBy        string    `json:"created_by"`
	ChangeReason     string    `json:"change_reason"`
	ContentHash      string    `json:"content_hash"`
	ContentSize      int64     `json:"content_size"`
	ValidationStatus string    `json:"validation_status"`
	Warnings         []Warning `json:"warnings"`
}

// RevisionResult is the resource.get_revision data object.
type RevisionResult struct {
	Resource Summary      `json:"resource"`
	Revision RevisionInfo `json:"revision"`
	Content  *Content     `json:"content"`
}

// summarize builds the summary of res as of rev (name, tags and profile come
// from that revision, so historical revisions describe themselves).
func summarize(res *storage.Resource, rev *storage.Revision) (Summary, map[string]any, error) {
	if rev.ContentJSON == nil {
		return Summary{}, nil, errs.New(errs.DBIntegrityFailure, "revision content is missing")
	}
	t, err := canonjson.Decode([]byte(*rev.ContentJSON), 0)
	if err != nil {
		return Summary{}, nil, errs.Wrap(errs.DBIntegrityFailure, "revision content is corrupt", err)
	}
	sum := sha256.Sum256([]byte(*rev.ContentJSON))
	if hex.EncodeToString(sum[:]) != rev.ContentHash {
		return Summary{}, nil, errs.New(errs.DBIntegrityFailure, "revision content does not match its hash")
	}
	tree, _ := t.(map[string]any)
	meta, _ := tree["resource"].(map[string]any)
	var prof Profile
	_ = json.Unmarshal([]byte(rev.RetrievalJSON), &prof)
	s := Summary{ID: res.ID, Type: res.Type, RevisionID: rev.ID, RevisionSequence: rev.Sequence, Version: rev.ResourceVersion,
		Scope: res.Scope, TrustLevel: res.TrustLevel, LifecycleState: res.LifecycleState, OwnerPrincipalID: res.OwnerPrincipalID,
		Tags: []string{}, Tier: EffectiveTierFor(prof.Tier, res.TrustLevel), Priority: prof.Priority, UpdatedAt: res.UpdatedAt}
	s.Name, _ = meta["name"].(string)
	if tags, ok := meta["tags"].([]any); ok {
		for _, x := range tags {
			if v, ok := x.(string); ok {
				s.Tags = append(s.Tags, v)
			}
		}
	}
	return s, tree, nil
}

func render(res *storage.Resource, rev *storage.Revision, tree map[string]any) *Content {
	return &Content{Delivery: "inline", Value: Render(tree, Managed{ID: res.ID, RevisionID: rev.ID, RevisionSequence: rev.Sequence,
		CreatedAt: res.CreatedAt, UpdatedAt: rev.CreatedAt})}
}

// Get returns a resource's current (or a specified) revision (API §8.1).
// Quarantined and deleted resources are not returned: resource.read is not
// granted in those states.
func (s *Service) Get(ctx context.Context, q storage.Q, c Caller, resourceID string, revisionID *string, includeContent bool) (*GetResult, error) {
	res, rev, err := s.target(ctx, q, c, resourceID, revisionID)
	if err != nil {
		return nil, err
	}
	sum, tree, err := summarize(res, rev)
	if err != nil {
		return nil, err
	}
	out := &GetResult{Resource: sum}
	if includeContent {
		out.Content = render(res, rev, tree)
	}
	return out, nil
}

// GetRevision returns an immutable historical revision; it never changes the
// current revision (API §9.4).
func (s *Service) GetRevision(ctx context.Context, q storage.Q, c Caller, resourceID, revisionID string, includeContent bool) (*RevisionResult, error) {
	res, rev, err := s.target(ctx, q, c, resourceID, &revisionID)
	if err != nil {
		return nil, err
	}
	sum, tree, err := summarize(res, rev)
	if err != nil {
		return nil, err
	}
	info := RevisionInfo{ID: rev.ID, Sequence: rev.Sequence, ParentRevisionID: rev.ParentRevisionID,
		IsCurrent: res.CurrentRevisionID != nil && *res.CurrentRevisionID == rev.ID, CreatedAt: rev.CreatedAt, CreatedBy: rev.CreatedBy,
		ChangeReason: rev.ChangeReason, ContentHash: rev.ContentHash, ContentSize: rev.ContentSize, ValidationStatus: rev.ValidationStatus,
		Warnings: []Warning{}}
	if rev.ValidationReportJSON != nil {
		var r struct {
			Warnings []Warning `json:"warnings"`
		}
		if json.Unmarshal([]byte(*rev.ValidationReportJSON), &r) == nil && r.Warnings != nil {
			info.Warnings = r.Warnings
		}
	}
	out := &RevisionResult{Resource: sum, Revision: info}
	if includeContent {
		out.Content = render(res, rev, tree)
	}
	return out, nil
}

// List limits (API §8.2).
const (
	DefaultPageSize = 100
	MaxPageSize     = 500
	// maxScan bounds the rows examined per call; authorization filtering may
	// leave a page short, with a continuation token to resume.
	maxScan = 5000
)

// ListFilters are the resource.list filters.
type ListFilters struct {
	ResourceTypes   []string `json:"resource_types"`
	LifecycleStates []string `json:"lifecycle_states"`
	TagsAll         []string `json:"tags_all"`
	Scopes          []string `json:"scopes"`
}

// ListResult is the resource.list data object.
type ListResult struct {
	Resources         []Summary `json:"resources"`
	ContinuationToken *string   `json:"continuation_token"`
	ChangeSequence    int64     `json:"change_sequence"`
}

type cursor struct {
	V      int    `json:"v"`
	Name   string `json:"n"`
	ID     string `json:"i"`
	Filter string `json:"f"`
}

func filterHash(f ListFilters, sort string) string {
	b, _ := canonjson.Marshal(map[string]any{"filters": f, "sort": sort})
	h := sha256.Sum256(b)
	return hex.EncodeToString(h[:8])
}

func checkList(vals []string, field string, allowed map[string]bool, max int) error {
	if len(vals) > max {
		return invalidParam(field)
	}
	seen := map[string]bool{}
	for _, v := range vals {
		if seen[v] || (allowed != nil && !allowed[v]) || checkText(v, field, textOpt{min: 1, max: 128}) != nil {
			return invalidParam(field)
		}
		seen[v] = true
	}
	return nil
}

func set(vals ...string) map[string]bool {
	m := map[string]bool{}
	for _, v := range vals {
		m[v] = true
	}
	return m
}

// List returns authorization-filtered resource metadata ordered by folded
// name then ID (API §8.2). Content is never included.
func (s *Service) List(ctx context.Context, q storage.Q, c Caller, f ListFilters, pageSize int, token *string, sortOrder string) (*ListResult, error) {
	if sortOrder == "" {
		sortOrder = "name_ascending"
	}
	if sortOrder != "name_ascending" {
		return nil, invalidParam("sort")
	}
	if pageSize == 0 {
		pageSize = DefaultPageSize
	}
	if pageSize < 1 || pageSize > MaxPageSize {
		return nil, invalidParam("page_size")
	}
	if err := checkList(f.ResourceTypes, "filters.resource_types", set(sortedTypes()...), 32); err != nil {
		return nil, err
	}
	if err := checkList(f.LifecycleStates, "filters.lifecycle_states", set(LifecycleStates...), 8); err != nil {
		return nil, err
	}
	if err := checkList(f.TagsAll, "filters.tags_all", nil, 32); err != nil {
		return nil, err
	}
	if err := checkList(f.Scopes, "filters.scopes", set("personal", "local_shared", "organization"), 3); err != nil {
		return nil, err
	}
	fh := filterHash(f, sortOrder)
	var cur cursor
	if token != nil {
		raw, err := s.open(*token)
		if err != nil || canonjson.Unmarshal(raw, &cur) != nil || cur.V != 1 || !IsUUIDv7(cur.ID) || cur.Filter != fh {
			return nil, invalidParam("continuation_token")
		}
	}
	h, err := human(ctx, q, c.Subject)
	if err != nil {
		return nil, err
	}
	if err := s.require(ctx, q, c, authorization.Request{Permission: "resource.list",
		Scope: authorization.Scope{Type: authorization.ScopeUser, ID: h}}); err != nil {
		return nil, err
	}
	states := f.LifecycleStates
	if len(states) == 0 {
		states = []string{"draft", "pending_validation", "active", "inactive", "archived", "deprecated"}
	}
	out := &ListResult{Resources: []Summary{}}
	if out.ChangeSequence, err = q.LatestChangeSequence(ctx); err != nil {
		return nil, err
	}
	after := cur
	scanned := 0
	for len(out.Resources) < pageSize && scanned < maxScan {
		batch, err := q.ListCandidates(ctx, storage.ListFilter{Types: f.ResourceTypes, LifecycleStates: states, Scopes: f.Scopes,
			TagsAll: f.TagsAll, AfterName: after.Name, AfterID: after.ID, Limit: min(maxScan-scanned, 2*pageSize)})
		if err != nil {
			return nil, err
		}
		if len(batch) == 0 {
			return out, nil
		}
		for _, cand := range batch {
			scanned++
			after = cursor{Name: cand.Index.NameFold, ID: cand.Resource.ID}
			if !s.readable(ctx, q, c, cand.Resource.ID).Allowed() {
				continue
			}
			r, e := cand.Resource, cand.Index
			out.Resources = append(out.Resources, Summary{ID: r.ID, Type: r.Type, Name: e.Name, Version: e.ResourceVersion,
				RevisionID: e.RevisionID, RevisionSequence: e.RevisionSequence, Scope: r.Scope, TrustLevel: r.TrustLevel,
				LifecycleState: r.LifecycleState, OwnerPrincipalID: r.OwnerPrincipalID, Tags: nonNilTags(e.Tags), Tier: e.Tier,
				Priority: e.Priority, UpdatedAt: r.UpdatedAt})
			if len(out.Resources) == pageSize {
				break
			}
		}
	}
	// More rows may follow: hand out a token positioned after the last
	// examined row. A final empty page is possible and harmless.
	b, _ := json.Marshal(cursor{V: 1, Name: after.Name, ID: after.ID, Filter: fh})
	t := s.seal(b)
	out.ContinuationToken = &t
	return out, nil
}

// seal encrypts and authenticates a cursor. The cursor names the last row
// examined, which may be one the caller cannot read, so it must stay
// confidential as well as tamper-evident. The key lives only in this process:
// tokens do not survive a Core restart (the client restarts the listing).
func (s *Service) seal(plain []byte) string {
	nonce := make([]byte, s.aead.NonceSize())
	if _, err := rand.Read(nonce); err != nil {
		panic(err)
	}
	return base64.RawURLEncoding.EncodeToString(s.aead.Seal(nonce, nonce, plain, []byte("synlibra.resource.list.v1")))
}

func (s *Service) open(token string) ([]byte, error) {
	if len(token) > 1024 {
		return nil, errs.New(errs.APIInvalidRequest, "")
	}
	raw, err := base64.RawURLEncoding.DecodeString(token)
	n := s.aead.NonceSize()
	if err != nil || len(raw) < n {
		return nil, errs.New(errs.APIInvalidRequest, "")
	}
	return s.aead.Open(nil, raw[:n], raw[n:], []byte("synlibra.resource.list.v1"))
}

func nonNilTags(t []string) []string {
	if t == nil {
		return []string{}
	}
	return t
}
