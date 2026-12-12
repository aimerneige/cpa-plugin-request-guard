package guard

import (
	"encoding/json"
	"errors"
	"fmt"
	"hash/maphash"
	"net/http"
	"runtime/debug"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/router-for-me/CLIProxyAPI/v8/sdk/pluginabi"
	"github.com/router-for-me/CLIProxyAPI/v8/sdk/pluginapi"
)

// Plugin metadata. CLIProxyAPI refuses to register a plugin whose name,
// version, author or repository is empty. Set the repository at build time:
//
//	go build -ldflags "-X cpa-plugin-request-guard/internal/guard.PluginRepo=https://github.com/<owner>/cpa-plugin-request-guard" ...
var (
	PluginName    = "request-guard"
	PluginVersion = "0.1.0"
	PluginAuthor  = "cpa-plugin-request-guard contributors"
	PluginRepo    = "local"
)

const (
	// minHostSchema is the first RPC schema with active request termination.
	minHostSchema uint32 = 2
	// maxPluginSchema is the newest RPC schema this plugin was built and tested against.
	maxPluginSchema = pluginabi.SchemaVersion
)

// Logger receives structured log events. Implementations must be safe for concurrent use.
type Logger func(level, message string, fields map[string]any)

// Service implements the plugin RPC methods. It is safe for concurrent use.
type Service struct {
	state atomic.Pointer[runtimeState]
	log   Logger
	cache *analysisCache
	now   func() time.Time
}

type runtimeState struct {
	cfg *Config
	err error
	raw string
}

// NewService returns a Service with an empty (allow-all) configuration.
func NewService(log Logger) *Service {
	if log == nil {
		log = func(string, string, map[string]any) {}
	}
	s := &Service{log: log, cache: newAnalysisCache(8192, 10*time.Minute), now: time.Now}
	cfg, _, _ := ParseConfig(nil)
	s.state.Store(&runtimeState{cfg: cfg})
	return s
}

// Config returns the active configuration, or nil when the plugin is misconfigured.
func (s *Service) Config() *Config { return s.state.Load().cfg }

type envelope struct {
	OK     bool            `json:"ok"`
	Result json.RawMessage `json:"result,omitempty"`
	Error  *envelopeError  `json:"error,omitempty"`
}

type envelopeError struct {
	Code       string `json:"code"`
	Message    string `json:"message"`
	HTTPStatus int    `json:"http_status,omitempty"`
}

func okEnvelope(v any) []byte {
	result, err := json.Marshal(v)
	if err != nil {
		return errEnvelope("marshal_error", err.Error())
	}
	out, err := json.Marshal(envelope{OK: true, Result: result})
	if err != nil {
		return errEnvelope("marshal_error", err.Error())
	}
	return out
}

func errEnvelope(code, message string) []byte {
	out, err := json.Marshal(envelope{OK: false, Error: &envelopeError{Code: code, Message: message}})
	if err != nil {
		return []byte(`{"ok":false,"error":{"code":"marshal_error","message":"failed to encode plugin error"}}`)
	}
	return out
}

// Handle dispatches one plugin RPC call and returns the JSON envelope.
// The boolean result is false when the call failed (non-zero ABI status).
func (s *Service) Handle(method string, request []byte) ([]byte, bool) {
	switch method {
	case pluginabi.MethodPluginRegister:
		return s.lifecycle(request, true)
	case pluginabi.MethodPluginReconfigure:
		return s.lifecycle(request, false)
	case pluginabi.MethodPluginQuiesce, pluginabi.MethodPluginShutdown:
		return okEnvelope(struct{}{}), true
	case pluginabi.MethodRequestInterceptBefore:
		return s.intercept(PhaseBefore, request), true
	case pluginabi.MethodRequestInterceptAfter:
		return s.intercept(PhaseAfter, request), true
	case pluginabi.MethodRequestComplete:
		var c struct {
			RequestID string
		}
		if err := json.Unmarshal(request, &c); err == nil && c.RequestID != "" {
			s.cache.delete(c.RequestID)
		}
		return okEnvelope(struct{}{}), true
	default:
		return errEnvelope("unknown_method", fmt.Sprintf("request-guard does not implement %q", method)), false
	}
}

type lifecycleRequest struct {
	ConfigYAML    []byte `json:"config_yaml"`
	SchemaVersion uint32 `json:"schema_version"`
}

type registration struct {
	SchemaVersion uint32             `json:"schema_version"`
	Metadata      pluginapi.Metadata `json:"metadata"`
	Capabilities  struct {
		RequestInterceptor     bool `json:"request_interceptor"`
		RequestLifecyclePlugin bool `json:"request_lifecycle_plugin"`
	} `json:"capabilities"`
}

func (s *Service) lifecycle(raw []byte, register bool) ([]byte, bool) {
	var req lifecycleRequest
	if len(raw) > 0 {
		if err := json.Unmarshal(raw, &req); err != nil {
			return errEnvelope("invalid_request", "decode lifecycle request: "+err.Error()), false
		}
	}
	if req.SchemaVersion != 0 && req.SchemaVersion < minHostSchema {
		return errEnvelope("unsupported_host", fmt.Sprintf("request-guard needs plugin RPC schema >= %d (request termination); host offers %d", minHostSchema, req.SchemaVersion)), false
	}
	cfg, warnings, err := ParseConfig(req.ConfigYAML)
	for _, w := range warnings {
		s.log("warn", "request-guard: "+w, nil)
	}
	if err != nil {
		if !register {
			// Keep the previous configuration; the host also restores it on a failed reconfigure.
			s.log("error", "request-guard: rejected invalid configuration, keeping the previous one", map[string]any{"error": err.Error()})
			return errEnvelope("invalid_config", err.Error()), false
		}
		// Register anyway and fail closed: an unregistered guard would let all traffic through silently.
		s.state.Store(&runtimeState{err: err})
		s.log("error", "request-guard: invalid configuration, every request will be rejected until it is fixed", map[string]any{"error": err.Error()})
	} else {
		prev := s.state.Load()
		s.state.Store(&runtimeState{cfg: cfg, raw: string(req.ConfigYAML)})
		if prev == nil || prev.cfg == nil || prev.raw != string(req.ConfigYAML) {
			s.log("info", fmt.Sprintf("request-guard: configuration loaded mode=%s rules=%d log=%s", cfg.Mode, len(cfg.rules), cfg.Log), map[string]any{
				"mode": string(cfg.Mode), "rules": len(cfg.rules), "log": string(cfg.Log),
			})
		}
	}
	schema := maxPluginSchema
	if req.SchemaVersion != 0 && req.SchemaVersion < schema {
		schema = req.SchemaVersion
	}
	var reg registration
	reg.SchemaVersion = schema
	reg.Metadata = pluginapi.Metadata{
		Name:             PluginName,
		Version:          PluginVersion,
		Author:           PluginAuthor,
		GitHubRepository: PluginRepo,
		ConfigFields:     configFields(),
	}
	reg.Capabilities.RequestInterceptor = true
	reg.Capabilities.RequestLifecyclePlugin = true
	return okEnvelope(reg), true
}

func configFields() []pluginapi.ConfigField {
	return []pluginapi.ConfigField{
		{Name: "mode", Type: pluginapi.ConfigFieldTypeEnum, EnumValues: []string{string(ModeReject), string(ModeObserve)}, Default: string(ModeReject),
			Description: "reject terminates violating requests locally; observe only logs what would have been rejected."},
		{Name: "log", Type: pluginapi.ConfigFieldTypeEnum, EnumValues: []string{string(LogNone), string(LogViolations), string(LogAll)}, Default: string(LogViolations),
			Description: "Which evaluations are logged through the host log. 'all' logs request metrics for every request (useful with observe)."},
		{Name: "reject_invalid_json", Type: pluginapi.ConfigFieldTypeBoolean, Default: true,
			Description: "Reject bodies of JSON protocols that are not a valid JSON object (HTTP 400)."},
		{Name: "on_internal_error", Type: pluginapi.ConfigFieldTypeEnum, EnumValues: []string{"reject", "allow"},
			Description: "Behaviour when the guard itself fails. Defaults to reject in reject mode and allow in observe mode."},
		{Name: "after_auth_terminate_scope", Type: pluginapi.ConfigFieldTypeEnum, EnumValues: []string{"request", "credential"}, Default: "request",
			Description: "request: a rejection after credential selection ends the request. credential: try the next credential first."},
		{Name: "expose_details", Type: pluginapi.ConfigFieldTypeBoolean, Default: true,
			Description: "Include rule, profile and offending tool names in error responses."},
		{Name: "limits", Type: pluginapi.ConfigFieldTypeObject, Description: "Global request budget inherited by every profile. 0 disables a limit."},
		{Name: "capabilities", Type: pluginapi.ConfigFieldTypeObject, Description: "Global capability switches inherited by every profile."},
		{Name: "tools", Type: pluginapi.ConfigFieldTypeObject, Description: "Global tool allow/deny glob lists."},
		{Name: "callers", Type: pluginapi.ConfigFieldTypeObject, Description: "Named groups of host caller scopes (sha256 of client API keys) for rule matching."},
		{Name: "profiles", Type: pluginapi.ConfigFieldTypeObject, Description: "Named policies (limits, capabilities, tools, mode)."},
		{Name: "rules", Type: pluginapi.ConfigFieldTypeArray, Description: "Ordered rules mapping requests to profiles; first match wins, otherwise profile 'default'."},
	}
}

func metaString(meta map[string]any, key string) string {
	if v, ok := meta[key].(string); ok {
		return strings.TrimSpace(v)
	}
	return ""
}

var jsonSourceFormats = map[string]bool{
	FormatOpenAI: true, FormatOpenAIResponse: true, FormatClaude: true, FormatGemini: true,
	FormatGeminiCLI: true, FormatAntigravity: true, FormatCodex: true, "interactions": true,
}

func (s *Service) intercept(phase Phase, raw []byte) (out []byte) {
	st := s.state.Load()
	req, err := decodeInterceptRequest(raw)
	if err != nil {
		s.log("error", "request-guard: cannot decode interceptor request", map[string]any{"phase": string(phase), "error": err.Error()})
		if st.cfg != nil && !st.cfg.FailClosed {
			return errEnvelope("invalid_request", err.Error())
		}
		return s.terminate(st.cfg, phase, "", Decision{Mode: ModeReject, Violations: []Violation{{
			Code: CodeInternalError, Status: http.StatusInternalServerError, Message: "Request guard could not read the request.",
		}}})
	}
	if st.cfg == nil {
		return s.terminate(nil, phase, req.SourceFormat, Decision{Mode: ModeReject, Violations: []Violation{{
			Code: CodeMisconfigured, Status: http.StatusInternalServerError,
			Message: "Request guard configuration is invalid; the gateway administrator must fix it.",
		}}})
	}
	cfg := st.cfg
	defer func() {
		if r := recover(); r != nil {
			s.log("error", "request-guard: internal error", map[string]any{
				"phase": string(phase), "request_id": req.RequestID, "panic": fmt.Sprint(r), "stack": string(debug.Stack()),
			})
			if !cfg.FailClosed {
				out = okEnvelope(pluginapi.RequestInterceptResponse{})
				return
			}
			out = s.terminate(cfg, phase, req.SourceFormat, Decision{Mode: ModeReject, Violations: []Violation{{
				Code: CodeInternalError, Status: http.StatusInternalServerError, Message: "Request guard internal error.",
			}}})
		}
	}()

	ctx := RequestContext{
		Phase:          phase,
		RequestID:      req.RequestID,
		SourceFormat:   req.SourceFormat,
		ToFormat:       req.ToFormat,
		Model:          req.Model,
		RequestedModel: req.RequestedModel,
		Stream:         req.Stream,
		Path:           strings.TrimSpace(req.RequestPath),
		CallerScope:    strings.TrimSpace(req.CallerScope),
		AuthID:         strings.TrimSpace(req.AuthID),
	}
	if ctx.CallerScope == "" {
		ctx.CallerScope = strings.TrimSpace(req.MetaCaller)
	}
	if ctx.RequestedModel == "" {
		ctx.RequestedModel = strings.TrimSpace(req.MetaRequested)
	}
	if len(req.Body) == 0 {
		return okEnvelope(pluginapi.RequestInterceptResponse{})
	}

	a, err := s.analyze(ctx.RequestID, req.Body, ctx.SourceFormat, cfg)
	var d Decision
	if err != nil {
		if !errors.Is(err, ErrInvalidJSON) || !cfg.RejectInvalidJSON || !jsonSourceFormats[NormalizeFormat(ctx.SourceFormat)] {
			return okEnvelope(pluginapi.RequestInterceptResponse{})
		}
		d = Decision{Mode: cfg.Mode, Violations: []Violation{{
			Code: CodeInvalidJSON, Status: http.StatusBadRequest, Message: "Request body is not a valid JSON object.",
		}}}
	} else {
		d = cfg.Evaluate(ctx, a)
	}
	s.report(cfg, ctx, d, a)
	if d.Rejected() {
		return s.terminate(cfg, phase, ctx.SourceFormat, d)
	}
	return okEnvelope(pluginapi.RequestInterceptResponse{})
}

func (s *Service) terminate(cfg *Config, phase Phase, sourceFormat string, d Decision) []byte {
	status, headers, body := errorResponse(cfg, sourceFormat, d)
	resp := pluginapi.RequestInterceptResponse{
		Terminate:       true,
		StatusCode:      status,
		ResponseHeaders: headers,
		ResponseBody:    body,
	}
	if phase == PhaseAfter && cfg != nil && cfg.CredentialScopeAfterAuth {
		resp.TerminateScope = "credential"
	}
	return okEnvelope(resp)
}

func (s *Service) analyze(requestID string, body []byte, sourceFormat string, cfg *Config) (*Analysis, error) {
	sum := maphash.Bytes(s.cache.seed, body)
	if requestID != "" {
		if a := s.cache.get(requestID, sum, len(body), s.now()); a != nil {
			return a, nil
		}
	}
	a, err := Analyze(body, sourceFormat, TokenEstimator{ASCIIBytesPerToken: cfg.ASCIIBytesPerToken, NonASCIIRunesPerToken: cfg.NonASCIIRunesPerToken})
	if err != nil {
		return nil, err
	}
	if requestID != "" {
		s.cache.put(requestID, sum, len(body), a, s.now())
	}
	return a, nil
}

// report logs the evaluation, once per distinct outcome per request (the
// after-auth hook runs once per credential attempt).
func (s *Service) report(cfg *Config, ctx RequestContext, d Decision, a *Analysis) {
	if cfg.Log == LogNone || d.Deferred {
		return
	}
	if len(d.Violations) == 0 && cfg.Log != LogAll {
		return
	}
	codes := make([]string, 0, len(d.Violations))
	for _, v := range d.Violations {
		codes = append(codes, v.Code)
	}
	key := d.Rule + "|" + d.Profile + "|" + string(d.Mode) + "|" + strings.Join(codes, ",")
	if ctx.RequestID != "" && !s.cache.markLogged(ctx.RequestID, key, s.now()) {
		return
	}
	fields := map[string]any{
		"request_id":      ctx.RequestID,
		"phase":           string(ctx.Phase),
		"mode":            string(d.Mode),
		"rule":            d.Rule,
		"profile":         d.Profile,
		"source_format":   ctx.SourceFormat,
		"to_format":       ctx.ToFormat,
		"model":           ctx.Model,
		"requested_model": ctx.RequestedModel,
		"stream":          ctx.Stream,
	}
	if ctx.AuthID != "" {
		fields["auth_id"] = ctx.AuthID
	}
	if a != nil {
		fields["metrics"] = a
		if len(a.Tools) > 0 {
			fields["largest_tools"] = largestTools(a.Tools, 5)
		}
	}
	level, msg := "info", "request-guard: request admitted"
	if len(d.Violations) > 0 {
		fields["violations"] = d.Violations
		fields["codes"] = codes
		if d.Mode == ModeReject {
			level, msg = "warn", "request-guard: request rejected"
		} else {
			level, msg = "warn", "request-guard: request would be rejected (observe mode)"
		}
	}
	// CLIProxyAPI's text log formatter prints only a few well-known fields, so
	// the essentials are also rendered into the message.
	s.log(level, msg+" "+summaryLine(ctx, d, codes, a), fields)
}

func summaryLine(ctx RequestContext, d Decision, codes []string, a *Analysis) string {
	var b strings.Builder
	kv := func(k, v string) {
		if v == "" {
			return
		}
		if b.Len() > 0 {
			b.WriteByte(' ')
		}
		b.WriteString(k)
		b.WriteByte('=')
		b.WriteString(v)
	}
	itoa := func(n int64) string { return fmt.Sprintf("%d", n) }
	kv("phase", string(ctx.Phase))
	kv("rule", d.Rule)
	kv("profile", d.Profile)
	kv("codes", strings.Join(codes, ","))
	kv("from", ctx.SourceFormat)
	kv("to", ctx.ToFormat)
	kv("requested_model", ctx.RequestedModel)
	kv("stream", fmt.Sprintf("%v", ctx.Stream))
	if a != nil {
		kv("protocol", a.Protocol)
		kv("request_bytes", itoa(a.RequestBytes))
		kv("system_bytes", itoa(a.SystemBytes))
		kv("messages", itoa(a.MessageCount))
		kv("message_bytes", itoa(a.MessageBytes))
		kv("tools", itoa(a.ToolCount))
		kv("tool_schema_bytes", itoa(a.ToolSchemaBytes))
		if a.MaxSingleToolName != "" {
			kv("largest_tool", fmt.Sprintf("%s(%d)", a.MaxSingleToolName, a.MaxSingleToolBytes))
		}
		kv("tool_result_bytes", itoa(a.ToolResultBytes))
		kv("est_input_tokens~", itoa(a.EstimatedInputTokens))
	}
	for _, v := range d.Violations {
		if len(v.Tools) > 0 {
			kv("blocked_tools", summarizeNames(v.Tools, 5))
			break
		}
	}
	return b.String()
}

func largestTools(tools []ToolInfo, n int) []ToolInfo {
	top := make([]ToolInfo, 0, n)
	for _, t := range tools {
		if len(top) < n {
			top = append(top, t)
		} else if t.Bytes > top[len(top)-1].Bytes {
			top[len(top)-1] = t
		} else {
			continue
		}
		for i := len(top) - 1; i > 0 && top[i].Bytes > top[i-1].Bytes; i-- {
			top[i], top[i-1] = top[i-1], top[i]
		}
	}
	return top
}

// analysisCache shares one analysis between the before-auth and after-auth
// hooks (and retries) of a request. Entries are validated against the body
// hash, dropped on request.complete, and expire after a TTL.
type analysisCache struct {
	mu      sync.Mutex
	seed    maphash.Seed
	entries map[string]*cacheEntry
	max     int
	ttl     time.Duration
}

type cacheEntry struct {
	sum       uint64
	n         int
	a         *Analysis
	at        time.Time
	loggedKey string
}

func newAnalysisCache(max int, ttl time.Duration) *analysisCache {
	return &analysisCache{seed: maphash.MakeSeed(), entries: make(map[string]*cacheEntry), max: max, ttl: ttl}
}

func (c *analysisCache) get(id string, sum uint64, n int, now time.Time) *Analysis {
	c.mu.Lock()
	defer c.mu.Unlock()
	e, ok := c.entries[id]
	if !ok || e.a == nil || e.sum != sum || e.n != n || now.Sub(e.at) > c.ttl {
		return nil
	}
	return e.a
}

func (c *analysisCache) put(id string, sum uint64, n int, a *Analysis, now time.Time) {
	c.mu.Lock()
	defer c.mu.Unlock()
	if e, ok := c.entries[id]; ok {
		e.sum, e.n, e.a, e.at = sum, n, a, now
		return
	}
	c.evictLocked(now)
	c.entries[id] = &cacheEntry{sum: sum, n: n, a: a, at: now}
}

// markLogged records key for the request and reports whether it differs from the last logged key.
func (c *analysisCache) markLogged(id, key string, now time.Time) bool {
	c.mu.Lock()
	defer c.mu.Unlock()
	e, ok := c.entries[id]
	if !ok {
		c.evictLocked(now)
		e = &cacheEntry{at: now}
		c.entries[id] = e
	}
	if e.loggedKey == key {
		return false
	}
	e.loggedKey = key
	return true
}

func (c *analysisCache) delete(id string) {
	c.mu.Lock()
	delete(c.entries, id)
	c.mu.Unlock()
}

func (c *analysisCache) evictLocked(now time.Time) {
	if len(c.entries) < c.max {
		return
	}
	for id, e := range c.entries {
		if now.Sub(e.at) > c.ttl {
			delete(c.entries, id)
		}
	}
	// Still full (no request.complete delivered, burst of traffic): drop arbitrary entries.
	for id := range c.entries {
		if len(c.entries) < c.max*3/4 {
			break
		}
		delete(c.entries, id)
	}
}

func (c *analysisCache) size() int {
	c.mu.Lock()
	defer c.mu.Unlock()
	return len(c.entries)
}
