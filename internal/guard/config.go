package guard

import (
	"bytes"
	"errors"
	"fmt"
	"math"
	"regexp"
	"sort"
	"strings"

	"gopkg.in/yaml.v3"
)

// Mode controls whether policy violations terminate requests.
type Mode string

const (
	// ModeReject terminates violating requests locally (default).
	ModeReject Mode = "reject"
	// ModeObserve only records violations; requests are forwarded unchanged.
	ModeObserve Mode = "observe"
)

// LogLevel selects which evaluations are written to the host log.
type LogLevel string

const (
	LogNone       LogLevel = "none"
	LogViolations LogLevel = "violations"
	LogAll        LogLevel = "all"
)

// Limits holds the request budget. A nil field is "not set here" and is
// inherited; 0 explicitly disables the limit; negative values are invalid.
// A value equal to the limit is allowed: only measured > limit is a violation.
type Limits struct {
	MaxRequestBytes         *int64 `yaml:"max_request_bytes"`
	MaxSystemBytes          *int64 `yaml:"max_system_bytes"`
	MaxMessageCount         *int64 `yaml:"max_message_count"`
	MaxMessageBytes         *int64 `yaml:"max_message_bytes"`
	MaxTools                *int64 `yaml:"max_tools"`
	MaxToolSchemaBytes      *int64 `yaml:"max_tool_schema_bytes"`
	MaxSingleToolBytes      *int64 `yaml:"max_single_tool_bytes"`
	MaxToolResultBytes      *int64 `yaml:"max_tool_result_bytes"`
	MaxEstimatedInputTokens *int64 `yaml:"max_estimated_input_tokens"`
}

// Capabilities declares what the matched upstream accepts. A nil field is
// inherited; when unset everywhere the capability is allowed.
type Capabilities struct {
	AllowSystemPrompt    *bool `yaml:"allow_system_prompt"`
	AllowDeveloperPrompt *bool `yaml:"allow_developer_prompt"`
	AllowTools           *bool `yaml:"allow_tools"`
	AllowStreaming       *bool `yaml:"allow_streaming"`
	AllowImages          *bool `yaml:"allow_images"`
	AllowAudio           *bool `yaml:"allow_audio"`
	AllowFiles           *bool `yaml:"allow_files"`
	AllowReasoning       *bool `yaml:"allow_reasoning"`
}

// ToolPolicy allows or denies tools by name (glob, case-sensitive).
type ToolPolicy struct {
	// Allow, when set to a non-empty list, requires every tool to match at least one pattern.
	// A profile's allow list replaces the global one.
	Allow []string `yaml:"allow"`
	// Deny rejects any tool matching a pattern. Deny wins over allow, and
	// global and profile deny lists are combined (a profile cannot lift a global deny).
	Deny []string `yaml:"deny"`
	// CheckHistory also applies allow/deny to tool calls already present in
	// the conversation history (assistant tool calls). Default false.
	CheckHistory *bool `yaml:"check_history"`
}

// Profile is a named policy.
type Profile struct {
	Mode         Mode         `yaml:"mode"`
	Limits       Limits       `yaml:"limits"`
	Capabilities Capabilities `yaml:"capabilities"`
	Tools        ToolPolicy   `yaml:"tools"`
}

// Match selects requests for a rule. Every non-empty field must match
// (logical AND); within a field any listed value may match (logical OR).
type Match struct {
	// Models matches the client-requested model (before alias rewriting), falling back to the execution model.
	Models []string `yaml:"models"`
	// UpstreamModels matches the selected upstream model. Known only after credential selection.
	UpstreamModels []string `yaml:"upstream_models"`
	// FromFormats (alias: protocols) matches the client protocol.
	FromFormats []string `yaml:"from_formats"`
	Protocols   []string `yaml:"protocols"`
	// ToFormats matches the upstream protocol. Known only after credential selection.
	ToFormats []string `yaml:"to_formats"`
	// AuthIDs matches the selected credential ID. Known only after credential selection, best-effort.
	AuthIDs []string `yaml:"auth_ids"`
	// Stream matches streaming (true) or non-streaming (false) requests.
	Stream *bool `yaml:"stream"`
	// Paths matches the inbound request path (e.g. /v1/responses).
	Paths []string `yaml:"paths"`
	// Callers matches named caller groups declared in the top-level callers map.
	Callers []string `yaml:"callers"`
	// CallerScopes matches raw host caller scopes (sha256 hex, see README).
	CallerScopes []string `yaml:"caller_scopes"`
}

// Rule maps matching requests to a profile, or denies them outright.
type Rule struct {
	Name    string `yaml:"name"`
	Match   Match  `yaml:"match"`
	Profile string `yaml:"profile"`
	// Deny rejects every matching request with 403 policy_denied.
	Deny bool `yaml:"deny"`
	// Message is an optional client-facing message for deny rules.
	Message string `yaml:"message"`
}

// RawConfig is the YAML document under plugins.configs.<plugin-id>.
type RawConfig struct {
	Mode                    Mode                `yaml:"mode"`
	RejectInvalidJSON       *bool               `yaml:"reject_invalid_json"`
	OnInternalError         string              `yaml:"on_internal_error"`
	AfterAuthTerminateScope string              `yaml:"after_auth_terminate_scope"`
	Log                     LogLevel            `yaml:"log"`
	ExposeDetails           *bool               `yaml:"expose_details"`
	TokenEstimate           TokenEstimateConfig `yaml:"token_estimate"`
	Limits                  Limits              `yaml:"limits"`
	Capabilities            Capabilities        `yaml:"capabilities"`
	Tools                   ToolPolicy          `yaml:"tools"`
	Callers                 map[string][]string `yaml:"callers"`
	Profiles                map[string]Profile  `yaml:"profiles"`
	Rules                   []Rule              `yaml:"rules"`
}

// TokenEstimateConfig tunes the heuristic token estimator.
type TokenEstimateConfig struct {
	// ASCIIBytesPerToken divides ASCII byte counts (default 4).
	ASCIIBytesPerToken *float64 `yaml:"ascii_bytes_per_token"`
	// NonASCIIRunesPerToken divides non-ASCII rune counts (default 1, i.e. one token per CJK character).
	NonASCIIRunesPerToken *float64 `yaml:"non_ascii_runes_per_token"`
}

// hostReservedKeys are injected or owned by CLIProxyAPI and ignored by the plugin.
var hostReservedKeys = map[string]bool{"enabled": true, "priority": true, "store": true}

var knownTopLevelKeys = map[string]bool{
	"mode": true, "reject_invalid_json": true, "on_internal_error": true,
	"after_auth_terminate_scope": true, "log": true, "expose_details": true,
	"token_estimate": true, "limits": true, "capabilities": true, "tools": true,
	"callers": true, "profiles": true, "rules": true,
}

var scopePattern = regexp.MustCompile(`^[0-9a-f]{64}$`)

// ParseConfig decodes and validates a plugin configuration. Unknown keys in
// nested sections are errors (to catch typos); unknown top-level keys are
// reported as warnings so that future host-injected keys do not break loading.
func ParseConfig(raw []byte) (*Config, []string, error) {
	var warnings []string
	var top map[string]yaml.Node
	if len(bytes.TrimSpace(raw)) > 0 {
		if err := yaml.Unmarshal(raw, &top); err != nil {
			return nil, nil, fmt.Errorf("parse config: %w", err)
		}
	}
	filtered := make(map[string]yaml.Node, len(top))
	unknown := make([]string, 0)
	for key, node := range top {
		switch {
		case hostReservedKeys[key]:
		case knownTopLevelKeys[key]:
			filtered[key] = node
		default:
			unknown = append(unknown, key)
		}
	}
	sort.Strings(unknown)
	for _, key := range unknown {
		warnings = append(warnings, fmt.Sprintf("ignoring unknown top-level config key %q", key))
	}

	var rc RawConfig
	if len(filtered) > 0 {
		encoded, err := yaml.Marshal(filtered)
		if err != nil {
			return nil, warnings, fmt.Errorf("re-encode config: %w", err)
		}
		dec := yaml.NewDecoder(bytes.NewReader(encoded))
		dec.KnownFields(true)
		if err := dec.Decode(&rc); err != nil {
			return nil, warnings, fmt.Errorf("parse config: %w", err)
		}
	}
	cfg, err := compileConfig(rc)
	if err != nil {
		return nil, warnings, err
	}
	return cfg, warnings, nil
}

// Config is the validated, compiled runtime configuration. It is immutable
// after construction and shared between concurrent requests.
type Config struct {
	Mode                     Mode
	RejectInvalidJSON        bool
	FailClosed               bool
	CredentialScopeAfterAuth bool
	Log                      LogLevel
	ExposeDetails            bool
	ASCIIBytesPerToken       float64
	NonASCIIRunesPerToken    float64

	rules          []compiledRule
	defaultProfile *compiledProfile
}

type compiledProfile struct {
	name         string
	mode         Mode
	limits       effectiveLimits
	caps         effectiveCaps
	toolAllow    patternSet
	toolDeny     patternSet
	checkHistory bool
}

type effectiveLimits struct {
	maxRequestBytes, maxSystemBytes, maxMessageCount, maxMessageBytes    int64
	maxTools, maxToolSchemaBytes, maxSingleToolBytes, maxToolResultBytes int64
	maxEstimatedInputTokens                                              int64
}

type effectiveCaps struct {
	systemPrompt, developerPrompt, tools, streaming, images, audio, files, reasoning bool
}

type compiledRule struct {
	name           string
	profile        *compiledProfile
	deny           bool
	message        string
	models         patternSet
	upstreamModels patternSet
	fromFormats    map[string]bool
	toFormats      map[string]bool
	authIDs        patternSet
	stream         *bool
	paths          patternSet
	callerScopes   map[string]bool
	needsAfterAuth bool
}

const defaultProfileName = "default"

func compileConfig(rc RawConfig) (*Config, error) {
	var errs []error
	cfg := &Config{
		Mode:                  ModeReject,
		RejectInvalidJSON:     true,
		Log:                   LogViolations,
		ExposeDetails:         true,
		ASCIIBytesPerToken:    4,
		NonASCIIRunesPerToken: 1,
	}
	switch Mode(strings.ToLower(string(rc.Mode))) {
	case "", ModeReject:
	case ModeObserve:
		cfg.Mode = ModeObserve
	default:
		errs = append(errs, fmt.Errorf("mode: unsupported value %q (want reject or observe)", rc.Mode))
	}
	if rc.RejectInvalidJSON != nil {
		cfg.RejectInvalidJSON = *rc.RejectInvalidJSON
	}
	switch strings.ToLower(strings.TrimSpace(rc.OnInternalError)) {
	case "":
		cfg.FailClosed = cfg.Mode == ModeReject
	case "reject":
		cfg.FailClosed = true
	case "allow":
		cfg.FailClosed = false
	default:
		errs = append(errs, fmt.Errorf("on_internal_error: unsupported value %q (want reject or allow)", rc.OnInternalError))
	}
	switch strings.ToLower(strings.TrimSpace(rc.AfterAuthTerminateScope)) {
	case "", "request":
	case "credential":
		cfg.CredentialScopeAfterAuth = true
	default:
		errs = append(errs, fmt.Errorf("after_auth_terminate_scope: unsupported value %q (want request or credential)", rc.AfterAuthTerminateScope))
	}
	switch LogLevel(strings.ToLower(string(rc.Log))) {
	case "", LogViolations:
	case LogNone:
		cfg.Log = LogNone
	case LogAll:
		cfg.Log = LogAll
	default:
		errs = append(errs, fmt.Errorf("log: unsupported value %q (want none, violations or all)", rc.Log))
	}
	if rc.ExposeDetails != nil {
		cfg.ExposeDetails = *rc.ExposeDetails
	}
	if v := rc.TokenEstimate.ASCIIBytesPerToken; v != nil {
		if math.IsNaN(*v) || math.IsInf(*v, 0) || *v <= 0 {
			errs = append(errs, errors.New("token_estimate.ascii_bytes_per_token must be finite and > 0"))
		} else {
			cfg.ASCIIBytesPerToken = *v
		}
	}
	if v := rc.TokenEstimate.NonASCIIRunesPerToken; v != nil {
		if math.IsNaN(*v) || math.IsInf(*v, 0) || *v <= 0 {
			errs = append(errs, errors.New("token_estimate.non_ascii_runes_per_token must be finite and > 0"))
		} else {
			cfg.NonASCIIRunesPerToken = *v
		}
	}

	errs = append(errs, validateLimits("limits", rc.Limits)...)
	errs = append(errs, validatePatterns("tools", rc.Tools)...)

	callers := make(map[string]map[string]bool, len(rc.Callers))
	for name, scopes := range rc.Callers {
		set := make(map[string]bool, len(scopes))
		for _, s := range scopes {
			s = strings.ToLower(strings.TrimSpace(s))
			if !scopePattern.MatchString(s) {
				errs = append(errs, fmt.Errorf("callers.%s: %q is not a 64-character hex caller scope", name, s))
				continue
			}
			set[s] = true
		}
		callers[name] = set
	}

	profiles := make(map[string]*compiledProfile, len(rc.Profiles)+1)
	names := make([]string, 0, len(rc.Profiles))
	for name := range rc.Profiles {
		names = append(names, name)
	}
	sort.Strings(names)
	for _, name := range names {
		p := rc.Profiles[name]
		if strings.TrimSpace(name) == "" {
			errs = append(errs, errors.New("profiles: profile name must not be empty"))
			continue
		}
		errs = append(errs, validateLimits("profiles."+name+".limits", p.Limits)...)
		errs = append(errs, validatePatterns("profiles."+name+".tools", p.Tools)...)
		var mode Mode
		switch Mode(strings.ToLower(string(p.Mode))) {
		case "":
		case ModeReject:
			mode = ModeReject
		case ModeObserve:
			mode = ModeObserve
		default:
			errs = append(errs, fmt.Errorf("profiles.%s.mode: unsupported value %q", name, p.Mode))
		}
		profiles[name] = buildProfile(name, mode, rc, p)
	}
	if _, ok := profiles[defaultProfileName]; !ok {
		profiles[defaultProfileName] = buildProfile(defaultProfileName, "", rc, Profile{})
	}
	cfg.defaultProfile = profiles[defaultProfileName]

	seenNames := make(map[string]bool, len(rc.Rules))
	for i, r := range rc.Rules {
		label := fmt.Sprintf("rules[%d]", i)
		if r.Name != "" {
			label = fmt.Sprintf("rules[%d] (%s)", i, r.Name)
			if seenNames[r.Name] {
				errs = append(errs, fmt.Errorf("%s: duplicate rule name", label))
			}
			seenNames[r.Name] = true
		}
		errs = append(errs, validateNonEmptyStrings(label+".match.models", r.Match.Models)...)
		errs = append(errs, validateNonEmptyStrings(label+".match.upstream_models", r.Match.UpstreamModels)...)
		errs = append(errs, validateNonEmptyStrings(label+".match.auth_ids", r.Match.AuthIDs)...)
		errs = append(errs, validateNonEmptyStrings(label+".match.paths", r.Match.Paths)...)
		errs = append(errs, validateNonEmptyStrings(label+".match.from_formats", r.Match.FromFormats)...)
		errs = append(errs, validateNonEmptyStrings(label+".match.protocols", r.Match.Protocols)...)
		errs = append(errs, validateNonEmptyStrings(label+".match.to_formats", r.Match.ToFormats)...)
		cr := compiledRule{
			name:           r.Name,
			deny:           r.Deny,
			message:        strings.TrimSpace(r.Message),
			models:         newPatternSet(r.Match.Models, true),
			upstreamModels: newPatternSet(r.Match.UpstreamModels, true),
			authIDs:        newPatternSet(r.Match.AuthIDs, false),
			stream:         r.Match.Stream,
			paths:          newPatternSet(r.Match.Paths, false),
		}
		if cr.name == "" {
			cr.name = fmt.Sprintf("rule-%d", i)
		}
		switch {
		case r.Deny && r.Profile != "":
			errs = append(errs, fmt.Errorf("%s: a rule may set either deny or profile, not both", label))
		case r.Deny:
		case r.Profile == "":
			errs = append(errs, fmt.Errorf("%s: profile is required (or set deny: true)", label))
		default:
			p, ok := profiles[r.Profile]
			if !ok {
				errs = append(errs, fmt.Errorf("%s: unknown profile %q", label, r.Profile))
			}
			cr.profile = p
		}
		formats := append(append([]string(nil), r.Match.FromFormats...), r.Match.Protocols...)
		if len(formats) > 0 {
			cr.fromFormats = make(map[string]bool, len(formats))
			for _, f := range formats {
				cr.fromFormats[NormalizeFormat(f)] = true
			}
		}
		if len(r.Match.ToFormats) > 0 {
			cr.toFormats = make(map[string]bool, len(r.Match.ToFormats))
			for _, f := range r.Match.ToFormats {
				cr.toFormats[NormalizeFormat(f)] = true
			}
		}
		if len(r.Match.Callers) > 0 || len(r.Match.CallerScopes) > 0 {
			cr.callerScopes = make(map[string]bool)
			for _, name := range r.Match.Callers {
				set, ok := callers[name]
				if !ok {
					errs = append(errs, fmt.Errorf("%s: unknown caller group %q", label, name))
					continue
				}
				for s := range set {
					cr.callerScopes[s] = true
				}
			}
			for _, s := range r.Match.CallerScopes {
				s = strings.ToLower(strings.TrimSpace(s))
				if !scopePattern.MatchString(s) {
					errs = append(errs, fmt.Errorf("%s: %q is not a 64-character hex caller scope", label, s))
					continue
				}
				cr.callerScopes[s] = true
			}
		}
		cr.needsAfterAuth = cr.toFormats != nil || !cr.upstreamModels.empty() || !cr.authIDs.empty()
		cfg.rules = append(cfg.rules, cr)
	}
	if len(errs) > 0 {
		return nil, errors.Join(errs...)
	}
	return cfg, nil
}

func validateLimits(prefix string, l Limits) []error {
	var errs []error
	check := func(name string, v *int64) {
		if v != nil && *v < 0 {
			errs = append(errs, fmt.Errorf("%s.%s: must be >= 0 (0 disables the limit), got %d", prefix, name, *v))
		}
	}
	check("max_request_bytes", l.MaxRequestBytes)
	check("max_system_bytes", l.MaxSystemBytes)
	check("max_message_count", l.MaxMessageCount)
	check("max_message_bytes", l.MaxMessageBytes)
	check("max_tools", l.MaxTools)
	check("max_tool_schema_bytes", l.MaxToolSchemaBytes)
	check("max_single_tool_bytes", l.MaxSingleToolBytes)
	check("max_tool_result_bytes", l.MaxToolResultBytes)
	check("max_estimated_input_tokens", l.MaxEstimatedInputTokens)
	return errs
}

func validatePatterns(prefix string, t ToolPolicy) []error {
	var errs []error
	for _, p := range append(append([]string(nil), t.Allow...), t.Deny...) {
		if strings.TrimSpace(p) == "" {
			errs = append(errs, fmt.Errorf("%s: empty tool pattern", prefix))
		}
	}
	return errs
}

func validateNonEmptyStrings(prefix string, values []string) []error {
	var errs []error
	for _, v := range values {
		if strings.TrimSpace(v) == "" {
			errs = append(errs, fmt.Errorf("%s: empty match value", prefix))
		}
	}
	return errs
}

func pick(profile, global *int64) int64 {
	if profile != nil {
		return *profile
	}
	if global != nil {
		return *global
	}
	return 0
}

func pickBool(profile, global *bool) bool {
	if profile != nil {
		return *profile
	}
	if global != nil {
		return *global
	}
	return true
}

func buildProfile(name string, mode Mode, rc RawConfig, p Profile) *compiledProfile {
	g, l := rc.Limits, p.Limits
	gc, pc := rc.Capabilities, p.Capabilities
	allow := rc.Tools.Allow
	if p.Tools.Allow != nil {
		allow = p.Tools.Allow
	}
	deny := append(append([]string(nil), rc.Tools.Deny...), p.Tools.Deny...)
	checkHistory := false
	if rc.Tools.CheckHistory != nil {
		checkHistory = *rc.Tools.CheckHistory
	}
	if p.Tools.CheckHistory != nil {
		checkHistory = *p.Tools.CheckHistory
	}
	return &compiledProfile{
		name: name,
		mode: mode,
		limits: effectiveLimits{
			maxRequestBytes:         pick(l.MaxRequestBytes, g.MaxRequestBytes),
			maxSystemBytes:          pick(l.MaxSystemBytes, g.MaxSystemBytes),
			maxMessageCount:         pick(l.MaxMessageCount, g.MaxMessageCount),
			maxMessageBytes:         pick(l.MaxMessageBytes, g.MaxMessageBytes),
			maxTools:                pick(l.MaxTools, g.MaxTools),
			maxToolSchemaBytes:      pick(l.MaxToolSchemaBytes, g.MaxToolSchemaBytes),
			maxSingleToolBytes:      pick(l.MaxSingleToolBytes, g.MaxSingleToolBytes),
			maxToolResultBytes:      pick(l.MaxToolResultBytes, g.MaxToolResultBytes),
			maxEstimatedInputTokens: pick(l.MaxEstimatedInputTokens, g.MaxEstimatedInputTokens),
		},
		caps: effectiveCaps{
			systemPrompt:    pickBool(pc.AllowSystemPrompt, gc.AllowSystemPrompt),
			developerPrompt: pickBool(pc.AllowDeveloperPrompt, gc.AllowDeveloperPrompt),
			tools:           pickBool(pc.AllowTools, gc.AllowTools),
			streaming:       pickBool(pc.AllowStreaming, gc.AllowStreaming),
			images:          pickBool(pc.AllowImages, gc.AllowImages),
			audio:           pickBool(pc.AllowAudio, gc.AllowAudio),
			files:           pickBool(pc.AllowFiles, gc.AllowFiles),
			reasoning:       pickBool(pc.AllowReasoning, gc.AllowReasoning),
		},
		toolAllow:    newPatternSet(allow, false),
		toolDeny:     newPatternSet(deny, false),
		checkHistory: checkHistory,
	}
}

// NormalizeFormat maps protocol names and friendly aliases to CLIProxyAPI format identifiers.
func NormalizeFormat(f string) string {
	f = strings.ToLower(strings.TrimSpace(f))
	switch f {
	case "openai", "chat", "chat-completions", "chat_completions", "openai-chat", "chat/completions":
		return FormatOpenAI
	case "openai-response", "openai-responses", "responses", "response":
		return FormatOpenAIResponse
	case "claude", "anthropic", "messages", "anthropic-messages":
		return FormatClaude
	case "gemini", "generatecontent", "generate-content", "google":
		return FormatGemini
	}
	return f
}

// CLIProxyAPI protocol format identifiers (sdk/translator/formats.go and handler types).
const (
	FormatOpenAI         = "openai"
	FormatOpenAIResponse = "openai-response"
	FormatClaude         = "claude"
	FormatGemini         = "gemini"
	FormatGeminiCLI      = "gemini-cli"
	FormatCodex          = "codex"
	FormatAntigravity    = "antigravity"
)
