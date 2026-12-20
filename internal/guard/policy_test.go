package guard

import (
	"net/http"
	"os"
	"strconv"
	"strings"
	"testing"

	"gopkg.in/yaml.v3"
)

func mustConfig(t *testing.T, y string) *Config {
	t.Helper()
	cfg, _, err := ParseConfig([]byte(y))
	if err != nil {
		t.Fatalf("ParseConfig: %v", err)
	}
	return cfg
}

func codes(d Decision) string {
	var out []string
	for _, v := range d.Violations {
		out = append(out, v.Code)
	}
	return strings.Join(out, ",")
}

func TestDefaultConfigAllowsEverything(t *testing.T) {
	cfg := mustConfig(t, "enabled: true\npriority: 5\n")
	if cfg.Mode != ModeReject || !cfg.RejectInvalidJSON || !cfg.FailClosed {
		t.Errorf("defaults: %+v", cfg)
	}
	a, _ := Analyze(codexLikeRequest(418, 1400), "openai-response", est)
	d := cfg.Evaluate(RequestContext{Phase: PhaseBefore, SourceFormat: "openai-response", Stream: true}, a)
	if len(d.Violations) != 0 || d.Profile != "default" {
		t.Errorf("unexpected: %+v", d)
	}
}

func TestConfigValidation(t *testing.T) {
	bad := map[string]string{
		"negative limit":     "limits:\n  max_tools: -1\n",
		"unknown nested key": "limits:\n  max_toolz: 3\n",
		"bad mode":           "mode: rewrite\n",
		"unknown profile":    "rules:\n  - name: r\n    profile: nope\n",
		"profile and deny":   "profiles:\n  p: {}\nrules:\n  - name: r\n    profile: p\n    deny: true\n",
		"missing profile":    "rules:\n  - name: r\n    match: {models: [x]}\n",
		"bad caller scope":   "callers:\n  team: [abc]\n",
		"unknown caller":     "profiles:\n  p: {}\nrules:\n  - profile: p\n    match: {callers: [ghost]}\n",
		"duplicate rule":     "profiles:\n  p: {}\nrules:\n  - {name: a, profile: p}\n  - {name: a, profile: p}\n",
		"bad scope":          "after_auth_terminate_scope: everything\n",
		"empty tool pattern": "tools:\n  deny: ['']\n",
		"empty match model":  "profiles:\n  p: {}\nrules:\n  - profile: p\n    match: {models: ['']}\n",
		"empty match path":   "profiles:\n  p: {}\nrules:\n  - profile: p\n    match: {paths: ['  ']}\n",
		"empty match proto":  "profiles:\n  p: {}\nrules:\n  - profile: p\n    match: {protocols: ['']}\n",
		"nan token estimate": "token_estimate:\n  ascii_bytes_per_token: .nan\n",
		"inf token estimate": "token_estimate:\n  non_ascii_runes_per_token: .inf\n",
	}
	for name, y := range bad {
		if _, _, err := ParseConfig([]byte(y)); err == nil {
			t.Errorf("%s: expected error", name)
		}
	}
	_, warnings, err := ParseConfig([]byte("enabled: true\npriority: 1\nstore: {version: 1.0.0}\nfuture_host_key: 1\n"))
	if err != nil || len(warnings) != 1 || !strings.Contains(warnings[0], "future_host_key") {
		t.Errorf("warnings=%v err=%v", warnings, err)
	}
}

func TestLimitBoundariesAndZero(t *testing.T) {
	body := `{"model":"m","messages":[{"role":"user","content":"hi"}]}`
	a, _ := Analyze([]byte(body), "openai", est)
	n := a.RequestBytes

	at := mustConfig(t, "limits:\n  max_request_bytes: "+itoa(n)+"\n")
	if d := at.Evaluate(RequestContext{}, a); len(d.Violations) != 0 {
		t.Errorf("equal to limit must be allowed: %v", codes(d))
	}
	below := mustConfig(t, "limits:\n  max_request_bytes: "+itoa(n-1)+"\n")
	d := below.Evaluate(RequestContext{}, a)
	if codes(d) != CodeRequestTooLarge || d.Primary().Status != http.StatusRequestEntityTooLarge {
		t.Errorf("one byte over: %v", codes(d))
	}
	// A profile can disable an inherited global limit with 0.
	zero := mustConfig(t, "limits:\n  max_request_bytes: 1\nprofiles:\n  default:\n    limits:\n      max_request_bytes: 0\n")
	if d := zero.Evaluate(RequestContext{}, a); len(d.Violations) != 0 {
		t.Errorf("0 must disable: %v", codes(d))
	}
}

func itoa(n int64) string { return strconv.FormatInt(n, 10) }

func formatInt(n int64) string { return itoa(n) }

const specConfig = `
mode: reject
limits:
  max_request_bytes: 4194304
tools:
  deny:
    - "mcp__codex_apps__finances___*"
    - "mcp__codex_apps__health___*"
profiles:
  default:
    limits:
      max_request_bytes: 4194304
  chat:
    capabilities:
      allow_system_prompt: true
      allow_tools: false
    limits:
      max_request_bytes: 262144
      max_system_bytes: 16384
  coding:
    capabilities:
      allow_system_prompt: true
      allow_tools: true
    limits:
      max_request_bytes: 2097152
      max_system_bytes: 65536
      max_tools: 64
      max_tool_schema_bytes: 131072
      max_single_tool_bytes: 16384
  full-agent:
    mode: observe
    tools:
      allow: ["*"]
    limits:
      max_request_bytes: 8388608
      max_tools: 512
      max_tool_schema_bytes: 1048576
  upstream-chat-only:
    capabilities:
      allow_tools: false
rules:
  - name: restricted-chat
    match:
      models: ["chat-*"]
    profile: chat
  - name: coding-models
    match:
      models: ["coding-*"]
      protocols: [responses, anthropic]
    profile: coding
  - name: blocked-model
    match:
      models: ["forbidden-*"]
    deny: true
    message: "This model is not available through the gateway."
  - name: codex-upstream
    match:
      to_formats: [codex]
    profile: upstream-chat-only
  - name: agents
    match:
      models: ["agent-*"]
    profile: full-agent
  - name: default
    profile: default
`

func TestSpecExampleCodexRequestRejected(t *testing.T) {
	cfg := mustConfig(t, specConfig)
	a, _ := Analyze(codexLikeRequest(418, 1400), "openai-response", est)
	d := cfg.Evaluate(RequestContext{Phase: PhaseBefore, SourceFormat: "openai-response", RequestedModel: "coding-large", Stream: true}, a)
	if d.Rule != "coding-models" || d.Profile != "coding" || !d.Rejected() {
		t.Fatalf("decision: %+v", d)
	}
	got := codes(d)
	for _, want := range []string{CodeToolNotAllowed, CodeToolCountLimit, CodeToolSchemaLimit} {
		if !strings.Contains(got, want) {
			t.Errorf("missing %s in %s", want, got)
		}
	}
	p := d.Primary()
	if p.Code != CodeToolNotAllowed || p.Status != http.StatusForbidden {
		t.Errorf("primary=%+v", p)
	}
	// Denied tools are named so the client can fix its configuration.
	if !strings.Contains(p.Message, "mcp__codex_apps__finances___tool_0") || !strings.Contains(p.Message, "deny:mcp__codex_apps__finances___*") {
		t.Errorf("message=%s", p.Message)
	}
}

func TestRuleProtocolMismatchFallsThrough(t *testing.T) {
	cfg := mustConfig(t, specConfig)
	a, _ := Analyze([]byte(`{"model":"coding-x","messages":[{"role":"user","content":"x"}]}`), "openai", est)
	// coding-models requires responses/anthropic; an OpenAI Chat request reaches the
	// codex-upstream rule (after-auth only) and is deferred in the before-auth phase.
	d := cfg.Evaluate(RequestContext{Phase: PhaseBefore, SourceFormat: "openai", RequestedModel: "coding-x"}, a)
	if !d.Deferred {
		t.Fatalf("want deferred, got %+v", d)
	}
	d = cfg.Evaluate(RequestContext{Phase: PhaseAfter, SourceFormat: "openai", ToFormat: "claude", RequestedModel: "coding-x"}, a)
	if d.Rule != "default" || len(d.Violations) != 0 {
		t.Errorf("after-auth: %+v", d)
	}
}

func TestChatProfileRejectsTools(t *testing.T) {
	cfg := mustConfig(t, specConfig)
	a, _ := Analyze([]byte(`{"model":"chat-1","messages":[{"role":"user","content":"x"}],"tools":[{"type":"function","function":{"name":"f"}}]}`), "openai", est)
	d := cfg.Evaluate(RequestContext{Phase: PhaseBefore, SourceFormat: "openai", RequestedModel: "chat-1"}, a)
	if d.Profile != "chat" || codes(d) != CodeUnsupportedCapability || d.Primary().Param != "tools" {
		t.Errorf("%+v", d)
	}
}

func TestDenyRule(t *testing.T) {
	cfg := mustConfig(t, specConfig)
	a, _ := Analyze([]byte(`{"model":"forbidden-1","messages":[]}`), "openai", est)
	d := cfg.Evaluate(RequestContext{RequestedModel: "forbidden-1"}, a)
	if codes(d) != CodePolicyDenied || d.Primary().Status != 403 || !strings.Contains(d.Primary().Message, "not available") {
		t.Errorf("%+v", d)
	}
}

func TestAfterAuthToFormatRule(t *testing.T) {
	cfg := mustConfig(t, specConfig)
	a, _ := Analyze([]byte(`{"model":"gpt","input":"x","tools":[{"type":"function","name":"shell"}]}`), "openai-response", est)
	d := cfg.Evaluate(RequestContext{Phase: PhaseAfter, SourceFormat: "openai-response", ToFormat: "codex", RequestedModel: "gpt"}, a)
	if d.Rule != "codex-upstream" || codes(d) != CodeUnsupportedCapability {
		t.Errorf("%+v", d)
	}
}

func TestGlobalDenyCannotBeLiftedByProfileAllow(t *testing.T) {
	cfg := mustConfig(t, specConfig)
	a, _ := Analyze(codexLikeRequest(12, 10), "openai-response", est)
	// The to_formats rule precedes "agents", so the decision is deferred until after auth.
	if d := cfg.Evaluate(RequestContext{Phase: PhaseBefore, SourceFormat: "openai-response", RequestedModel: "agent-1"}, a); !d.Deferred {
		t.Fatalf("want deferred: %+v", d)
	}
	d := cfg.Evaluate(RequestContext{Phase: PhaseAfter, ToFormat: "claude", SourceFormat: "openai-response", RequestedModel: "agent-1"}, a)
	if d.Profile != "full-agent" || d.Mode != ModeObserve || d.Rejected() {
		t.Fatalf("%+v", d)
	}
	if codes(d) != CodeToolNotAllowed {
		t.Errorf("global deny must still apply in profile with allow [*]: %v", codes(d))
	}
}

func TestAllowListAndHistory(t *testing.T) {
	cfg := mustConfig(t, `
tools:
  allow: ["shell", "read_*"]
  check_history: true
`)
	a, _ := Analyze([]byte(`{"model":"m","messages":[
	  {"role":"assistant","tool_calls":[{"type":"function","function":{"name":"old_tool","arguments":"{}"}}]}],
	  "tools":[{"type":"function","function":{"name":"shell"}},{"type":"function","function":{"name":"read_file"}},{"type":"function","function":{"name":"rm_rf"}}]}`), "openai", est)
	d := cfg.Evaluate(RequestContext{}, a)
	if len(d.Violations) != 2 {
		t.Fatalf("%+v", d.Violations)
	}
	if d.Violations[0].Tools[0] != "rm_rf" || d.Violations[1].Tools[0] != "old_tool" || d.Violations[1].Param != "messages" {
		t.Errorf("%+v", d.Violations)
	}
	off := mustConfig(t, "tools:\n  allow: [\"shell\", \"read_*\"]\n")
	if d := off.Evaluate(RequestContext{}, a); len(d.Violations) != 1 {
		t.Errorf("history must be ignored by default: %+v", d.Violations)
	}
}

func TestCallerScopeRules(t *testing.T) {
	scope := strings.Repeat("ab", 32)
	cfg := mustConfig(t, `
callers:
  trusted: ["`+strings.ToUpper(scope)+`"]
profiles:
  open: {}
  strict:
    limits: {max_tools: 1}
rules:
  - name: trusted
    match: {callers: [trusted]}
    profile: open
  - name: everyone
    profile: strict
`)
	a, _ := Analyze([]byte(`{"model":"m","messages":[],"tools":[{"name":"a"},{"name":"b"}]}`), "claude", est)
	if d := cfg.Evaluate(RequestContext{CallerScope: scope}, a); d.Rule != "trusted" || len(d.Violations) != 0 {
		t.Errorf("trusted: %+v", d)
	}
	if d := cfg.Evaluate(RequestContext{CallerScope: strings.Repeat("cd", 32)}, a); d.Rule != "everyone" || codes(d) != CodeToolCountLimit {
		t.Errorf("other: %+v", d)
	}
}

func TestCapabilitiesAndThinkingSuffix(t *testing.T) {
	cfg := mustConfig(t, `
capabilities:
  allow_streaming: false
  allow_reasoning: false
  allow_developer_prompt: false
  allow_audio: false
`)
	a, _ := Analyze([]byte(`{"model":"m","messages":[{"role":"developer","content":"x"}],"modalities":["text","audio"]}`), "openai", est)
	d := cfg.Evaluate(RequestContext{Stream: true, RequestedModel: "gpt-5(high)"}, a)
	got := codes(d)
	if strings.Count(got, CodeUnsupportedCapability) != 4 {
		t.Errorf("got %s %+v", got, d.Violations)
	}
	if a.HasSystem {
		t.Error("developer-only prompt must not count as a system prompt")
	}
}

func TestPathAndStreamMatch(t *testing.T) {
	cfg := mustConfig(t, `
profiles:
  count: {}
  strict:
    limits: {max_tools: 1}
rules:
  - name: count-tokens
    match: {paths: ["*/count_tokens"]}
    profile: count
  - name: nonstream
    match: {stream: false}
    profile: strict
`)
	a, _ := Analyze([]byte(`{"model":"m","messages":[],"tools":[{"name":"a"},{"name":"b"}]}`), "claude", est)
	if d := cfg.Evaluate(RequestContext{Path: "/v1/messages/count_tokens"}, a); d.Rule != "count-tokens" {
		t.Errorf("%+v", d)
	}
	if d := cfg.Evaluate(RequestContext{Path: "/v1/messages", Stream: true}, a); d.Rule != "" || d.Profile != "default" {
		t.Errorf("%+v", d)
	}
	if d := cfg.Evaluate(RequestContext{Path: "/v1/messages"}, a); d.Rule != "nonstream" {
		t.Errorf("%+v", d)
	}
}

func TestExampleConfigParses(t *testing.T) {
	raw, err := os.ReadFile("../../examples/config.yaml")
	if err != nil {
		t.Fatal(err)
	}
	var doc struct {
		Plugins struct {
			Configs map[string]yaml.Node `yaml:"configs"`
		} `yaml:"plugins"`
	}
	if err := yaml.Unmarshal(raw, &doc); err != nil {
		t.Fatal(err)
	}
	node, ok := doc.Plugins.Configs["request-guard"]
	if !ok {
		t.Fatal("request-guard section missing")
	}
	section, _ := yaml.Marshal(&node)
	cfg, warnings, err := ParseConfig(section)
	if err != nil || len(warnings) != 0 {
		t.Fatalf("example config: err=%v warnings=%v", err, warnings)
	}
	if cfg.Mode != ModeObserve || len(cfg.rules) != 4 {
		t.Errorf("unexpected example config: mode=%s rules=%d", cfg.Mode, len(cfg.rules))
	}
}
