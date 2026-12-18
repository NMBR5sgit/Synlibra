package protocol

import (
	"context"
	"encoding/json"
	"errors"
	"net"
	"sync"
	"time"

	"github.com/NMBR5sgit/Synlibra/internal/errs"
	"github.com/NMBR5sgit/Synlibra/internal/ipc"
)

// Client is a minimal synchronous SCP 1.0 client over one connection. Calls
// are serialized: the protocol is strictly request/response per connection.
type Client struct {
	mu        sync.Mutex
	conn      net.Conn
	maxResp   uint32
	Hello     *HelloData
	AgentID   *string
	ClientID  string
	ClientVer string
}

// HelloData is the subset of the hello result a client needs.
type HelloData struct {
	CoreVersion             string   `json:"core_version"`
	SelectedProtocolVersion string   `json:"selected_protocol_version"`
	SupportedFeatures       []string `json:"supported_features"`
	MaximumRequestBytes     uint32   `json:"maximum_request_bytes"`
	MaximumResponseBytes    uint32   `json:"maximum_response_bytes"`
	MaximumTransferBytes    int64    `json:"maximum_transfer_bytes"`
	SessionID               string   `json:"session_id"`
}

// Connect dials the endpoint (verifying the server's OS identity) and
// performs system.hello.
func Connect(ctx context.Context, endpoint, clientName, clientVersion string) (*Client, error) {
	conn, err := ipc.Dial(ctx, endpoint)
	if err != nil {
		return nil, err
	}
	c := NewClient(conn)
	if err := c.Negotiate(ctx, clientName, clientVersion, nil); err != nil {
		conn.Close()
		return nil, err
	}
	return c, nil
}

// NewClient wraps an established connection without negotiating.
func NewClient(conn net.Conn) *Client {
	return &Client{conn: conn, maxResp: ipc.MaxResponseBytes}
}

// Negotiate calls system.hello.
func (c *Client) Negotiate(ctx context.Context, name, version string, features []string) error {
	if features == nil {
		features = []string{}
	}
	var h HelloData
	err := c.Call(ctx, "system.hello", nil, map[string]any{
		"supported_protocol_versions": SupportedVersions, "client_name": name,
		"client_version": version, "supported_features": features}, &h)
	if err != nil {
		return err
	}
	c.Hello = &h
	return nil
}

// Close closes the connection.
func (c *Client) Close() error { return c.conn.Close() }

// Call sends one request and decodes the success data into out (may be nil).
// Error responses are returned as *errs.E.
func (c *Client) Call(ctx context.Context, method string, idempotencyKey *string, params, out any) error {
	resp, err := c.Do(ctx, method, idempotencyKey, params)
	if err != nil {
		return err
	}
	if err := resp.AsError(); err != nil {
		return err
	}
	if out != nil {
		return json.Unmarshal(resp.Data, out)
	}
	return nil
}

// Do sends one request and returns the raw response envelope.
func (c *Client) Do(ctx context.Context, method string, idempotencyKey *string, params any) (*Response, error) {
	req, err := NewRequest(method, c.AgentID, idempotencyKey, params)
	if err != nil {
		return nil, err
	}
	b, err := json.Marshal(req)
	if err != nil {
		return nil, err
	}
	return c.RoundTrip(ctx, req.RequestID, b)
}

// RoundTrip sends raw request bytes (tests use it for malformed input) and
// reads one response. wantID, when non-empty, must match the response.
func (c *Client) RoundTrip(ctx context.Context, wantID string, raw []byte) (*Response, error) {
	c.mu.Lock()
	defer c.mu.Unlock()
	dl, ok := ctx.Deadline()
	if !ok {
		dl = time.Now().Add(30 * time.Second)
	}
	_ = c.conn.SetDeadline(dl)
	defer c.conn.SetDeadline(time.Time{})
	if err := ipc.WriteFrame(c.conn, raw, ipc.MaxRequestBytes); err != nil {
		if errors.Is(err, ipc.ErrFrameTooLarge) {
			return nil, errs.New(errs.APIMessageTooLarge, "")
		}
		return nil, errs.Wrap(errs.APICancelled, "connection write failed", err)
	}
	fb, err := ipc.ReadFrame(c.conn, c.maxResp)
	if err != nil {
		var ne net.Error
		if errors.As(err, &ne) && ne.Timeout() {
			return nil, errs.Wrap(errs.APITimeout, "", err)
		}
		return nil, errs.Wrap(errs.APICancelled, "connection closed", err)
	}
	r, err := DecodeResponse(fb)
	if err != nil {
		return nil, err
	}
	if wantID != "" && (r.RequestID == nil || *r.RequestID != wantID) {
		return nil, errs.New(errs.APIInvalidRequest, "response request_id mismatch")
	}
	return r, nil
}
