// Copyright 2026 Pipelock contributors
// SPDX-License-Identifier: Apache-2.0

package mcp

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"reflect"
	"strings"

	"github.com/luckyPipewrench/pipelock/internal/extract"
	"github.com/luckyPipewrench/pipelock/internal/mcp/tools"
	"github.com/luckyPipewrench/pipelock/internal/mcp/transport"
	"github.com/luckyPipewrench/pipelock/internal/receipt"
	"github.com/luckyPipewrench/pipelock/internal/responseencoding"
)

// discoveryRefusalError is a discovery failure stated in Pipelock's own words. The
// listener relays only these to its client: other causes, such as a transport
// or parser error, can quote upstream bytes and stay in the operator log.
type discoveryRefusalError string

func (e discoveryRefusalError) Error() string { return string(e) }

const errDiscoveryToolAbsent = discoveryRefusalError("tool absent from complete discovery inventory")

var errDiscoveryInventoryMismatch = errors.New("discovery inventory mismatch")

// discoveryClientReason returns the part of a discovery failure that is safe to
// show the listener's client, or "" when no part of it is Pipelock's own text.
func discoveryClientReason(err error) string {
	var refusal discoveryRefusalError
	switch {
	case errors.As(err, &refusal):
		return string(refusal)
	case errors.Is(err, tools.ErrBaselineCapacity):
		return tools.ErrBaselineCapacity.Error()
	}
	return ""
}

// mcpReceiptLayerHeaderContract names the x-mcp-header contract check in a
// blocked outcome receipt.
const mcpReceiptLayerHeaderContract = "mcp_header_contract"

type mcpContractDiscoveryFlight struct {
	done chan struct{}
	tool string
	err  error
	// leaderEnded marks a failure caused by the initiating request ending. It
	// says nothing about the upstream contract, so followers retry it.
	leaderEnded bool
}

// acquireToolContract returns a read hold covering contract comparison. Private
// discovery and client-visible lists use the SAME exclusive lock across fetch,
// inspection and commit. A newer list therefore cannot be overwritten by an
// older discovery, including one that had to wait for that list. A follower
// shares a failure only for the tool it asked about, and never the leader's own
// cancellation; otherwise it retries. A shared failure can still come from the
// leader's upstream credentials when callers of one principal send different
// ones; that refusal lasts only for the overlap and a retry discovers again.
func (state *mcpListenerClientState) acquireToolContract(ctx context.Context, name string, discover func() error) (func(), error) {
	return state.acquireToolContractWithDiscovery(ctx, name, func() error {
		if err := state.contractMu.Lock(ctx); err != nil {
			return err
		}
		defer state.contractMu.Unlock()
		// A client list or another discovery may have won the lock.
		if state.baseline.HeaderContract(name).State != tools.HeaderContractUnknown {
			return nil
		}
		return discover()
	})
}

func (state *mcpListenerClientState) acquireToolContractWithDiscovery(ctx context.Context, name string, discover func() error) (func(), error) {
	for {
		state.discoveryMu.Lock()
		flight := state.discovery
		if flight == nil && state.baseline.HeaderContract(name).State != tools.HeaderContractUnknown {
			state.discoveryMu.Unlock()
			if err := state.contractMu.RLock(ctx); err != nil {
				return nil, err
			}
			if state.baseline.HeaderContract(name).State != tools.HeaderContractUnknown {
				return state.contractMu.RUnlock, nil
			}
			state.contractMu.RUnlock()
			continue
		}
		leader := flight == nil

		if leader {
			flight = &mcpContractDiscoveryFlight{done: make(chan struct{}), tool: name}
			state.discovery = flight
		}
		state.discoveryMu.Unlock()
		var discoveryErr error
		if leader {
			flight.err = discover()
			flight.leaderEnded = ctx.Err() != nil
			state.discoveryMu.Lock()
			state.discovery = nil
			close(flight.done)
			state.discoveryMu.Unlock()
			discoveryErr = flight.err
		} else {
			select {
			case <-ctx.Done():
				return nil, ctx.Err()
			case <-flight.done:
			}
			if flight.tool == name && !flight.leaderEnded {
				discoveryErr = flight.err
			}
		}
		if discoveryErr != nil {
			if !errors.Is(discoveryErr, errDiscoveryToolAbsent) {
				return nil, discoveryErr
			}
			if err := state.contractMu.RLock(ctx); err != nil {
				return nil, err
			}
			if state.baseline.HeaderContract(name).State != tools.HeaderContractUnknown {
				return state.contractMu.RUnlock, nil
			}
			state.contractMu.RUnlock()
			return nil, discoveryErr
		}
		// Reacquire through writer preference: a queued client list must get
		// to publish its newer contract before this call compares mirrors.
	}
}

type mcpContractDiscoveryRequest struct {
	request         *http.Request
	client          *http.Client
	upstream        string
	opts            MCPProxyOpts
	state           *mcpListenerClientState
	log             io.Writer
	tool            string
	bridge          *transport.HTTPClient
	requireOriginal bool
	onFollowerWait  func()
}

func discoverMCPToolContract(d mcpContractDiscoveryRequest) error {
	// Discovery is finite work, unlike an upstream subscription. Reuse the
	// listener's existing idle-read allowance as the total acquisition budget.
	ctx, cancel := context.WithTimeout(d.request.Context(), upstreamIdleReadTimeout)
	defer cancel()
	var cursor *string
	cursors := make(map[string]bool)
	var definitions []tools.ToolDef
	// Each page is its own response, as for a client following the cursor. A
	// later page may repeat an unchanged definition when the inventory moves
	// during pagination; that is one contract. A conflicting repeat, or any
	// repeat within one page, stays a duplicate (MCP tools#tool-names).
	//
	// Page size belongs to the server, and a page may carry no new tools
	// (MCP utilities/pagination), so no page count or per-page progress is
	// required. The response byte budget and the deadline above bound the whole
	// walk, and a repeated cursor ends it.
	earlier := make(map[string]json.RawMessage)
	remaining := transport.MaxLineSize
	for {
		line, err := d.page(ctx, cursor, &remaining)
		if err != nil {
			return err
		}
		var response struct {
			Result struct {
				Tools      []tools.ToolDef `json:"tools"`
				NextCursor *string         `json:"nextCursor"`
			} `json:"result"`
		}
		if err := json.Unmarshal(line, &response); err != nil {
			return fmt.Errorf("invalid discovery inventory: %w", err)
		}
		onPage := make(map[string]json.RawMessage)
		for _, def := range response.Result.Tools {
			if schema, repeated := earlier[def.Name]; repeated {
				if _, again := onPage[def.Name]; !again && sameToolSchema(schema, def.InputSchema) {
					onPage[def.Name] = schema
					continue
				}
			}
			if _, again := onPage[def.Name]; !again {
				onPage[def.Name] = def.InputSchema
			}
			definitions = append(definitions, def)
		}
		for name, schema := range onPage {
			if _, repeated := earlier[name]; !repeated {
				earlier[name] = schema
			}
		}
		if !d.state.baseline.CanAdmitHeaderBindings(definitions) {
			return tools.ErrBaselineCapacity
		}
		found := false
		for _, def := range response.Result.Tools {
			found = found || def.Name == d.tool
		}
		if found {
			if d.opts.receiptEffects.enabled {
				// Discovery owns the flight, but client lists can publish
				// while a discovery page waits for its receipt or upstream.
				if err := d.state.contractMu.Lock(ctx); err != nil {
					return err
				}
				defer d.state.contractMu.Unlock()
			}
			// Do not replace an already-observed sibling's stronger state.
			unknown := definitions[:0]
			for _, def := range definitions {
				if d.state.baseline.HeaderContract(def.Name).State == tools.HeaderContractUnknown {
					unknown = append(unknown, def)
				}
			}
			var commitErr error
			if err := ctx.Err(); err != nil {
				return err
			}
			if !d.state.commitIfActive(func() {
				// Another response may have held the commit lock past the
				// acquisition deadline or the caller's cancellation.
				commitErr = ctx.Err()
				if commitErr == nil {
					commitErr = d.state.baseline.SetToolHeaderBindings(unknown)
				}
			}) {
				return discoveryRefusalError("discovery principal was revoked")
			}
			return commitErr
		}
		cursor = response.Result.NextCursor
		if cursor == nil {
			return errDiscoveryToolAbsent
		}
		if cursors[*cursor] {
			return discoveryRefusalError("discovery inventory repeated a pagination cursor")
		}
		cursors[*cursor] = true
	}
}

// sameToolSchema compares decoded schemas, so key order and spacing do not
// make one repeated definition read as two conflicting ones.
func sameToolSchema(a, b json.RawMessage) bool {
	var left, right any
	if extract.DecodeJSON(a, &left) != nil || extract.DecodeJSON(b, &right) != nil {
		return bytes.Equal(bytes.TrimSpace(a), bytes.TrimSpace(b))
	}
	return reflect.DeepEqual(left, right)
}

func (d mcpContractDiscoveryRequest) page(ctx context.Context, cursor *string, remaining *int) ([]byte, error) {
	params := map[string]any{
		"_meta": map[string]any{
			"io.modelcontextprotocol/protocolVersion":    d.request.Header.Get(listenerProtocolVersion),
			"io.modelcontextprotocol/clientCapabilities": map[string]any{},
		},
	}
	if cursor != nil {
		params["cursor"] = *cursor
	}
	body, _ := json.Marshal(map[string]any{"jsonrpc": "2.0", "id": 1, "method": "tools/list", "params": params})
	var reader transport.MessageReader
	var budget *io.LimitedReader
	var authRefusal string
	if d.bridge != nil {
		effect := mcpV3NetworkExchange{ctx: ctx, opts: d.opts, log: d.log}
		if err := effect.admit(ParseMCPFrame(body), receipt.EmitOpts{}); err != nil {
			return nil, fmt.Errorf("admit discovery request: %w", err)
		}
		defer effect.finish()
		if err := ctx.Err(); err != nil {
			return nil, err
		}
		headers := http.Header{}
		headers.Set(listenerMCPMethod, "tools/list")
		headers.Set(listenerProtocolVersion, d.request.Header.Get(listenerProtocolVersion))
		var err error
		effect.sent = true
		reader, err = d.bridge.SendMessageWithOptions(ctx, body, transport.HTTPMessageOptions{
			Headers: headers, ResponseByteBudget: remaining, PreserveSession: true,
			OnAuthRefusal: func(explanation string) { authRefusal = explanation },
			ObserveRoundTrip: func(err error) {
				if err == nil {
					effect.observe()
				}
			},
		})
		if err != nil {
			return nil, fmt.Errorf("upstream discovery request: %w", err)
		}
		if closer, ok := reader.(io.Closer); ok {
			defer func() { _ = closer.Close() }()
		}
	} else {
		req, err := http.NewRequestWithContext(ctx, http.MethodPost, d.upstream, bytes.NewReader(body))
		if err != nil {
			return nil, fmt.Errorf("build discovery request: %w", err)
		}
		for name, values := range d.opts.UpstreamHeaders {
			req.Header[name] = append([]string(nil), values...)
		}
		forwardListenerUpstreamHeaders(req, d.request, false)
		// Authentication is identical to the call; routing belongs to this list.
		for name := range req.Header {
			if strings.HasPrefix(strings.ToLower(name), mcpParamHeaderPrefix) {
				req.Header.Del(name)
			}
		}
		req.Header.Del(listenerMCPName)
		req.Header.Set(listenerMCPMethod, "tools/list")
		req.Header.Set(listenerProtocolVersion, d.request.Header.Get(listenerProtocolVersion))
		req.Header.Set("Content-Type", "application/json")
		req.Header.Set("Accept", "application/json, text/event-stream")
		responseencoding.RequestIdentity(req.Header)
		effect := mcpV3NetworkExchange{ctx: ctx, opts: d.opts, log: d.log}
		if err := effect.admit(ParseMCPFrame(body), receipt.EmitOpts{}); err != nil {
			return nil, fmt.Errorf("admit discovery request: %w", err)
		}
		// Settling the receipt intent must not outlast the acquisition deadline
		// either: the flight stays open, with every follower behind it, until
		// this returns. The settlement continues on its own budget.
		defer effect.finishWithin(ctx.Done())
		if effect.send != nil && ctx.Err() != nil {
			return nil, ctx.Err()
		}
		discEvidence := d.opts.beginEgress()
		// A refused discovery settles its intents without outlasting the
		// acquisition deadline either.
		defer discEvidence.closeWithin(ctx.Done())
		discScanner := d.opts.Scanner
		if d.opts.ScannerFn != nil {
			discScanner = d.opts.ScannerFn()
		}
		if !discEvidence.outgoingHeaders(req, discScanner) {
			if discEvidence.cancelled {
				// The acquisition ended before dispatch. A late intent settles
				// as unsent. Report the acquisition error.
				if err := ctx.Err(); err != nil {
					return nil, err
				}
			}
			return nil, discoveryRefusalError("required egress evidence unavailable")
		}
		effect.sent = true
		// The outcome record must not outlast the acquisition deadline: the
		// flight stays open, with every follower behind it, until this returns.
		resp, err := discEvidence.doWithin(ctx.Done(), d.client, req)
		if err != nil {
			// The refusal is all the client sees; the cause stays for the log.
			return nil, fmt.Errorf("%w: %w", discoveryRefusalError("upstream discovery request failed"), err)
		}
		defer func() { _ = resp.Body.Close() }()
		// Record the observation only. Confirming it here would block this flight
		// on the receipt store; the deferred finishWithin confirms it within the
		// acquisition deadline instead.
		effect.observed = true
		if resp.StatusCode != http.StatusOK {
			return nil, discoveryRefusalError(fmt.Sprintf("upstream discovery returned HTTP %d", resp.StatusCode))
		}
		resp.Body = newIdleTimeoutReader(resp.Body, upstreamIdleReadTimeout)
		isSSE := transport.HasSingleSSEContentType(resp.Header)
		if responseencoding.HasNonIdentityContentEncoding(resp.Header) {
			if isSSE {
				return nil, discoveryRefusalError("compressed discovery stream cannot be inspected")
			}
			if err := responseencoding.DecodeResponse(resp); err != nil {
				return nil, fmt.Errorf("%w: %w", discoveryRefusalError("discovery response encoding cannot be inspected"), err)
			}
		}
		// Charge decoded response bytes before framing removes SSE comments,
		// metadata and separators. One extra byte distinguishes exhaustion from
		// a response that ends exactly at the remaining acquisition budget.
		budget = &io.LimitedReader{R: resp.Body, N: int64(*remaining) + 1}
		reader = &transport.SingleMessageReader{Body: io.NopCloser(budget)}
		if isSSE {
			reader = transport.NewSSEReader(budget)
		}
	}
	tracker := NewStrictRequestTracker()
	tracker.TrackRequest(json.RawMessage("1"), "tools/list")
	opts := d.opts
	opts.WarnContext = ctx
	opts.v3Session = nil
	opts.toolContractDiscovery = true
	if cfg := opts.toolCfg(); cfg != nil {
		copyCfg := *cfg
		copyCfg.Baseline = d.state.baseline
		opts.ToolCfg = &copyCfg
		opts.ToolCfgFn = nil
	}
	for {
		var before int64
		if budget != nil {
			before = budget.N
		}
		line, err := reader.ReadMessage()
		if budget != nil {
			*remaining -= int(before - budget.N)
		}
		if *remaining < 0 {
			return nil, discoveryRefusalError("discovery inventory exceeds response byte budget")
		}
		if err != nil {
			return nil, fmt.Errorf("read discovery response: %w", err)
		}
		var buf bytes.Buffer
		responseBlocked := false
		msgOpts := opts
		msgOpts.responseDenial = func(*mcpTerminalDecision) { responseBlocked = true }
		_, err = ForwardScanned(&transport.SingleMessageReader{Body: io.NopCloser(bytes.NewReader(line))}, transport.NewStdioWriter(&buf), d.log, tracker, msgOpts)
		if err != nil {
			return nil, fmt.Errorf("inspect discovery response: %w", err)
		}
		frame := ParseMCPFrame(line)
		if frame.Method != "" {
			// Server notifications are inspected but never delivered as client
			// inventory, nor used to resolve held inventory approval.
			continue
		}
		var response struct {
			Result json.RawMessage `json:"result"`
			Error  json.RawMessage `json:"error"`
		}
		raw := bytes.TrimSpace(line)
		inspected := bytes.TrimSpace(buf.Bytes())
		unmarshalErr := json.Unmarshal(inspected, &response)
		if unmarshalErr != nil || len(response.Error) != 0 || tools.ClassifyToolsListResult(response.Result) != tools.ToolsListValid {
			// An ended acquisition budget starves the inspection of the
			// response and would otherwise read as a refused inventory.
			if err := ctx.Err(); err != nil {
				return nil, err
			}
			if authRefusal != "" {
				return nil, fmt.Errorf("upstream discovery request: %w", transport.AuthRefusalError(authRefusal))
			}
			if unmarshalErr == nil && !responseBlocked && frame.KeyValidationErr == nil && bytes.Equal(raw, inspected) && isJSONRPCErrorObject(response.Result, response.Error) {
				return nil, discoveryRefusalError("upstream discovery returned a JSON-RPC error")
			}
			return nil, fmt.Errorf("%w: %w", errDiscoveryInventoryMismatch, discoveryRefusalError("discovery response was refused or is not a complete inspectable tools/list result"))
		}
		if d.requireOriginal && !bytes.Equal(raw, inspected) {
			return nil, fmt.Errorf("%w: %w", errDiscoveryInventoryMismatch, discoveryRefusalError("definition discovery response was rewritten"))
		}
		return inspected, nil
	}
}

func isJSONRPCErrorObject(result, rpcErr json.RawMessage) bool {
	trimmed := bytes.TrimSpace(rpcErr)
	if len(result) != 0 || len(trimmed) == 0 || trimmed[0] != '{' {
		return false
	}
	var obj struct {
		Code    *int    `json:"code"`
		Message *string `json:"message"`
	}
	return json.Unmarshal(trimmed, &obj) == nil && obj.Code != nil && obj.Message != nil
}
