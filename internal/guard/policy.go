package guard

import (
	"fmt"
	"net/http"
	"sort"
	"strings"
)

// Phase identifies the interception point.
type Phase string

const (
	PhaseBefore Phase = "before_auth"
	PhaseAfter  Phase = "after_auth"
)

// RequestContext carries the host-provided, trusted request attributes.
// Client-supplied headers are never used for policy decisions.
type RequestContext struct {
	Phase          Phase
	RequestID      string
	SourceFormat   string
	ToFormat       string
	Model          string
	RequestedModel string
	Stream         bool
	Path           string
	CallerScope    string
	AuthID         string
}

// Violation codes.
const (
	CodeInvalidJSON           = "invalid_json"
	CodePolicyDenied          = "policy_denied"
	CodeToolNotAllowed        = "tool_not_allowed"
	CodeRequestTooLarge       = "request_too_large"
	CodeUnsupportedCapability = "unsupported_capability"
	CodeSystemLimit           = "system_prompt_limit_exceeded"
	CodeMessageCountLimit     = "message_count_limit_exceeded"
	CodeMessageBytesLimit     = "message_bytes_limit_exceeded"
	CodeToolCountLimit        = "tool_count_limit_exceeded"
	CodeToolSchemaLimit       = "tool_schema_limit_exceeded"
	CodeSingleToolLimit       = "single_tool_limit_exceeded"
	CodeToolResultLimit       = "tool_result_limit_exceeded"
	CodeTokenLimit            = "estimated_token_limit_exceeded"
	CodeInternalError         = "request_guard_internal_error"
	CodeMisconfigured         = "request_guard_misconfigured"
)

// Violation is one failed check.
type Violation struct {
	Code          string   `json:"code"`
	Status        int      `json:"status"`
	Param         string   `json:"param,omitempty"`
	Message       string   `json:"message"`
	PublicMessage string   `json:"-"`
	Measured      int64    `json:"measured,omitempty"`
	Limit         int64    `json:"limit,omitempty"`
	Tools         []string `json:"tools,omitempty"`
	Pattern       string   `json:"pattern,omitempty"`
}

// Decision is the result of evaluating one request in one phase.
type Decision struct {
	Rule       string
	Profile    string
	Mode       Mode
	Deferred   bool
	Violations []Violation
}

// Rejected reports whether the request must be terminated.
func (d Decision) Rejected() bool {
	return len(d.Violations) > 0 && d.Mode == ModeReject
}

// Primary returns the violation that determines the HTTP status and code.
func (d Decision) Primary() Violation {
	best := d.Violations[0]
	for _, v := range d.Violations[1:] {
		if severity(v.Code) < severity(best.Code) {
			best = v
		}
	}
	return best
}

var severityOrder = []string{
	CodeMisconfigured, CodeInternalError, CodeInvalidJSON, CodePolicyDenied, CodeToolNotAllowed,
	CodeRequestTooLarge, CodeUnsupportedCapability, CodeTokenLimit, CodeToolCountLimit,
	CodeToolSchemaLimit, CodeSingleToolLimit, CodeSystemLimit, CodeMessageCountLimit,
	CodeMessageBytesLimit, CodeToolResultLimit,
}

func severity(code string) int {
	for i, c := range severityOrder {
		if c == code {
			return i
		}
	}
	return len(severityOrder)
}

// resolve finds the first matching rule. In the before-auth phase a rule
// that depends on after-auth attributes (to_formats, upstream_models,
// auth_ids) and whose other conditions match makes the outcome unknown, so
// evaluation is deferred to the after-auth phase.
func (c *Config) resolve(ctx RequestContext) (rule *compiledRule, profile *compiledProfile, deferred bool) {
	for i := range c.rules {
		r := &c.rules[i]
		if !r.matchKnown(ctx) {
			continue
		}
		if r.needsAfterAuth {
			if ctx.Phase == PhaseBefore {
				return nil, nil, true
			}
			if !r.matchAfterAuth(ctx) {
				continue
			}
		}
		return r, r.profile, false
	}
	return nil, c.defaultProfile, false
}

func (r *compiledRule) matchKnown(ctx RequestContext) bool {
	if !r.models.empty() {
		model := ctx.RequestedModel
		if model == "" {
			model = ctx.Model
		}
		if _, ok := r.models.match(model); !ok {
			return false
		}
	}
	if r.fromFormats != nil && !r.fromFormats[NormalizeFormat(ctx.SourceFormat)] {
		return false
	}
	if r.stream != nil && *r.stream != ctx.Stream {
		return false
	}
	if !r.paths.empty() {
		if _, ok := r.paths.match(ctx.Path); !ok {
			return false
		}
	}
	if r.callerScopes != nil && !r.callerScopes[strings.ToLower(ctx.CallerScope)] {
		return false
	}
	return true
}

func (r *compiledRule) matchAfterAuth(ctx RequestContext) bool {
	if r.toFormats != nil && !r.toFormats[NormalizeFormat(ctx.ToFormat)] {
		return false
	}
	if !r.upstreamModels.empty() {
		if _, ok := r.upstreamModels.match(ctx.Model); !ok {
			return false
		}
	}
	if !r.authIDs.empty() {
		if _, ok := r.authIDs.match(ctx.AuthID); !ok {
			return false
		}
	}
	return true
}

// Evaluate applies the configuration to an analysed request.
func (c *Config) Evaluate(ctx RequestContext, a *Analysis) Decision {
	rule, profile, deferred := c.resolve(ctx)
	d := Decision{Mode: c.Mode, Deferred: deferred}
	if deferred {
		return d
	}
	if rule != nil {
		d.Rule = rule.name
		if rule.deny {
			msg := rule.message
			if msg == "" {
				msg = "Request denied by gateway policy."
			}
			d.Violations = append(d.Violations, Violation{Code: CodePolicyDenied, Status: http.StatusForbidden, Message: msg})
			return d
		}
	}
	d.Profile = profile.name
	if profile.mode != "" {
		d.Mode = profile.mode
	}
	d.Violations = profile.check(ctx, a)
	return d
}

func (p *compiledProfile) check(ctx RequestContext, a *Analysis) []Violation {
	var out []Violation
	capability := func(allowed, used bool, param, what string) {
		if used && !allowed {
			out = append(out, Violation{
				Code: CodeUnsupportedCapability, Status: http.StatusBadRequest, Param: param,
				Message:       fmt.Sprintf("%s is not supported by the selected upstream policy (profile %q).", what, p.name),
				PublicMessage: fmt.Sprintf("%s is not supported by the selected upstream policy.", what),
			})
		}
	}
	capability(p.caps.systemPrompt, a.HasSystem, "system", "System prompt")
	capability(p.caps.developerPrompt, a.HasDeveloper, "developer", "Developer prompt")
	capability(p.caps.tools, a.ToolCount > 0 || a.ToolCallCount > 0 || a.ToolResultCount > 0, "tools", "Tool use")
	capability(p.caps.streaming, ctx.Stream, "stream", "Streaming")
	capability(p.caps.images, a.HasImages, "images", "Image input")
	capability(p.caps.audio, a.HasAudio, "audio", "Audio")
	capability(p.caps.files, a.HasFiles, "files", "File/document input")
	capability(p.caps.reasoning, a.HasReasoning || modelHasThinkingSuffix(ctx), "reasoning", "Reasoning/thinking")

	l := p.limits
	limit := func(max, measured int64, code, param, what, unit string, status int) {
		if max > 0 && measured > max {
			out = append(out, Violation{
				Code: code, Status: status, Param: param, Measured: measured, Limit: max,
				Message: fmt.Sprintf("%s exceeded: %d %s, limit %d %s.", what, measured, unit, max, unit),
			})
		}
	}
	limit(l.maxRequestBytes, a.RequestBytes, CodeRequestTooLarge, "", "Request size", "bytes", http.StatusRequestEntityTooLarge)
	limit(l.maxSystemBytes, a.SystemBytes, CodeSystemLimit, "system", "System prompt budget", "bytes", http.StatusBadRequest)
	limit(l.maxMessageCount, a.MessageCount, CodeMessageCountLimit, "messages", "Message count", "messages", http.StatusBadRequest)
	limit(l.maxMessageBytes, a.MessageBytes, CodeMessageBytesLimit, "messages", "Message budget", "bytes", http.StatusBadRequest)
	limit(l.maxTools, a.ToolCount, CodeToolCountLimit, "tools", "Tool count", "tools", http.StatusBadRequest)
	limit(l.maxToolSchemaBytes, a.ToolSchemaBytes, CodeToolSchemaLimit, "tools", "Tool schema budget", "bytes", http.StatusBadRequest)
	if l.maxSingleToolBytes > 0 {
		var big []string
		for _, t := range a.Tools {
			if t.Bytes > l.maxSingleToolBytes {
				big = append(big, fmt.Sprintf("%s (%d bytes)", t.Name, t.Bytes))
			}
		}
		if len(big) > 0 {
			out = append(out, Violation{
				Code: CodeSingleToolLimit, Status: http.StatusBadRequest, Param: "tools",
				Measured: a.MaxSingleToolBytes, Limit: l.maxSingleToolBytes, Tools: big,
				Message:       fmt.Sprintf("Single tool budget exceeded: %d tool(s) larger than %d bytes, largest %s at %d bytes.", len(big), l.maxSingleToolBytes, a.MaxSingleToolName, a.MaxSingleToolBytes),
				PublicMessage: fmt.Sprintf("Single tool budget exceeded: %d tool(s) larger than %d bytes, largest at %d bytes.", len(big), l.maxSingleToolBytes, a.MaxSingleToolBytes),
			})
		}
	}
	limit(l.maxToolResultBytes, a.ToolResultBytes, CodeToolResultLimit, "messages", "Tool result budget", "bytes", http.StatusBadRequest)
	if l.maxEstimatedInputTokens > 0 && a.EstimatedInputTokens > l.maxEstimatedInputTokens {
		out = append(out, Violation{
			Code: CodeTokenLimit, Status: http.StatusBadRequest, Measured: a.EstimatedInputTokens, Limit: l.maxEstimatedInputTokens,
			Message: fmt.Sprintf("Estimated input tokens exceeded: ~%d (heuristic estimate, not a tokenizer count), limit %d.", a.EstimatedInputTokens, l.maxEstimatedInputTokens),
		})
	}

	if !p.toolDeny.empty() || !p.toolAllow.empty() {
		names := make([]string, 0, len(a.Tools))
		for _, t := range a.Tools {
			names = append(names, t.Name)
		}
		if v, ok := p.checkToolNames(names, "tools", "Tool definition"); ok {
			out = append(out, v)
		}
		if p.checkHistory {
			if v, ok := p.checkToolNames(a.HistoryToolCalls, "messages", "Historical tool call"); ok {
				out = append(out, v)
			}
		}
	}
	return out
}

func (p *compiledProfile) checkToolNames(names []string, param, what string) (Violation, bool) {
	seen := make(map[string]bool, len(names))
	var blocked []string
	firstPattern := ""
	for _, name := range names {
		if seen[name] {
			continue
		}
		seen[name] = true
		if pat, denied := p.toolDeny.match(name); denied {
			blocked = append(blocked, name)
			if firstPattern == "" {
				firstPattern = "deny:" + pat
			}
			continue
		}
		if !p.toolAllow.empty() {
			if _, ok := p.toolAllow.match(name); !ok {
				blocked = append(blocked, name)
				if firstPattern == "" {
					firstPattern = "not in allow list"
				}
			}
		}
	}
	if len(blocked) == 0 {
		return Violation{}, false
	}
	sort.Strings(blocked)
	return Violation{
		Code: CodeToolNotAllowed, Status: http.StatusForbidden, Param: param, Tools: blocked, Pattern: firstPattern,
		Measured:      int64(len(blocked)),
		Message:       fmt.Sprintf("%s not allowed by profile %q (%s): %s.", what, p.name, firstPattern, summarizeNames(blocked, 10)),
		PublicMessage: fmt.Sprintf("%s not allowed by gateway policy.", what),
	}, true
}

func summarizeNames(names []string, max int) string {
	if len(names) <= max {
		return strings.Join(names, ", ")
	}
	return fmt.Sprintf("%s, ... and %d more", strings.Join(names[:max], ", "), len(names)-max)
}

// modelHasThinkingSuffix detects CLIProxyAPI's "model(level)" / "model(budget)" thinking suffix.
func modelHasThinkingSuffix(ctx RequestContext) bool {
	for _, m := range []string{ctx.RequestedModel, ctx.Model} {
		m = strings.TrimSpace(m)
		if !strings.HasSuffix(m, ")") {
			continue
		}
		open := strings.LastIndexByte(m, '(')
		if open <= 0 {
			continue
		}
		inner := strings.ToLower(strings.TrimSpace(m[open+1 : len(m)-1]))
		if inner != "" && inner != "none" && inner != "0" && inner != "off" {
			return true
		}
	}
	return false
}
