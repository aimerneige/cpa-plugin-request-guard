package guard

import (
	"encoding/json"
	"errors"
	"net/http"
	"reflect"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/router-for-me/CLIProxyAPI/v8/sdk/pluginapi"
)

type capturedLog struct {
	mu      sync.Mutex
	entries []string
}

func (c *capturedLog) log(level, msg string, fields map[string]any) {
	c.mu.Lock()
	defer c.mu.Unlock()
	raw, _ := json.Marshal(fields)
	c.entries = append(c.entries, level+" "+msg+" "+string(raw))
}

func (c *capturedLog) count(substr string) int {
	c.mu.Lock()
	defer c.mu.Unlock()
	n := 0
	for _, e := range c.entries {
		if strings.Contains(e, substr) {
			n++
		}
	}
	return n
}

func register(t *testing.T, s *Service, method, yaml string, schema uint32) (envelope, bool) {
	t.Helper()
	req, _ := json.Marshal(lifecycleRequest{ConfigYAML: []byte(yaml), SchemaVersion: schema})
	out, ok := s.Handle(method, req)
	var env envelope
	if err := json.Unmarshal(out, &env); err != nil {
		t.Fatalf("decode envelope: %v (%s)", err, out)
	}
	return env, ok
}

func intercept(t *testing.T, s *Service, method string, req pluginapi.RequestInterceptRequest) pluginapi.RequestInterceptResponse {
	t.Helper()
	raw, _ := json.Marshal(req)
	out, ok := s.Handle(method, raw)
	if !ok {
		t.Fatalf("handle failed: %s", out)
	}
	var env envelope
	if err := json.Unmarshal(out, &env); err != nil || !env.OK {
		t.Fatalf("envelope: %v %s", err, out)
	}
	var resp pluginapi.RequestInterceptResponse
	if err := json.Unmarshal(env.Result, &resp); err != nil {
		t.Fatalf("decode result: %v", err)
	}
	return resp
}

func TestRegisterNegotiatesSchema(t *testing.T) {
	s := NewService(nil)
	env, ok := register(t, s, "plugin.register", "mode: observe\n", 7)
	if !ok || !env.OK {
		t.Fatalf("register failed: %+v", env)
	}
	var reg struct {
		SchemaVersion uint32 `json:"schema_version"`
		Metadata      struct {
			Name         string
			ConfigFields []struct{ Name string }
		} `json:"metadata"`
		Capabilities map[string]bool `json:"capabilities"`
	}
	_ = json.Unmarshal(env.Result, &reg)
	if reg.SchemaVersion != 7 || reg.Metadata.Name != PluginName || !reg.Capabilities["request_interceptor"] || !reg.Capabilities["request_lifecycle_plugin"] {
		t.Errorf("registration: %+v", reg)
	}
	// Mirrors pluginhost.validPlugin: name, version, author and repository must be non-empty.
	var meta struct{ Name, Version, Author, GitHubRepository string }
	var whole struct {
		Metadata json.RawMessage `json:"metadata"`
	}
	_ = json.Unmarshal(env.Result, &whole)
	_ = json.Unmarshal(whole.Metadata, &meta)
	if meta.Name == "" || meta.Version == "" || meta.Author == "" || meta.GitHubRepository == "" {
		t.Errorf("host would refuse registration, metadata=%+v", meta)
	}
	if len(reg.Metadata.ConfigFields) == 0 {
		t.Error("config fields missing")
	}
	if env, ok := register(t, NewService(nil), "plugin.register", "", 1); ok || env.OK {
		t.Error("schema 1 host must be refused (no request termination)")
	}
	env, _ = register(t, NewService(nil), "plugin.register", "", 999)
	_ = json.Unmarshal(env.Result, &reg)
	if reg.SchemaVersion != maxPluginSchema {
		t.Errorf("schema must be capped at %d, got %d", maxPluginSchema, reg.SchemaVersion)
	}
}

func TestInvalidConfigOnRegisterFailsClosed(t *testing.T) {
	logs := &capturedLog{}
	s := NewService(logs.log)
	env, ok := register(t, s, "plugin.register", "limits:\n  max_tools: -5\n", 12)
	if !ok || !env.OK {
		t.Fatal("register must succeed so the guard is not silently skipped")
	}
	resp := intercept(t, s, "request.intercept_before", pluginapi.RequestInterceptRequest{
		RequestID: "r1", SourceFormat: "claude", Body: []byte(`{"model":"m","messages":[]}`),
	})
	if !resp.Terminate || resp.StatusCode != 500 || !strings.Contains(string(resp.ResponseBody), CodeMisconfigured) && !strings.Contains(string(resp.ResponseBody), "configuration is invalid") {
		t.Errorf("want fail-closed 500, got %+v %s", resp, resp.ResponseBody)
	}
	if logs.count("invalid configuration") == 0 {
		t.Error("misconfiguration must be logged")
	}
	// Fixing the config through reconfigure restores service.
	if env, ok := register(t, s, "plugin.reconfigure", "mode: reject\n", 12); !ok || !env.OK {
		t.Fatal("reconfigure failed")
	}
	resp = intercept(t, s, "request.intercept_before", pluginapi.RequestInterceptRequest{RequestID: "r2", SourceFormat: "claude", Body: []byte(`{"model":"m","messages":[]}`)})
	if resp.Terminate {
		t.Error("valid config must admit request")
	}
}

func TestInvalidReconfigureKeepsPreviousConfig(t *testing.T) {
	s := NewService(nil)
	register(t, s, "plugin.register", "limits:\n  max_tools: 1\n", 12)
	if env, ok := register(t, s, "plugin.reconfigure", "limits:\n  max_tools: -1\n", 12); ok || env.OK || env.Error.Code != "invalid_config" {
		t.Fatalf("want invalid_config error, got %+v", env)
	}
	resp := intercept(t, s, "request.intercept_before", pluginapi.RequestInterceptRequest{
		RequestID: "r", SourceFormat: "claude", Body: []byte(`{"model":"m","messages":[],"tools":[{"name":"a"},{"name":"b"}]}`),
	})
	if !resp.Terminate {
		t.Error("previous config (max_tools: 1) must still be enforced")
	}
}

func TestRejectResponsesArePerProtocol(t *testing.T) {
	s := NewService(nil)
	register(t, s, "plugin.register", "limits:\n  max_tool_schema_bytes: 10\n", 12)
	tools := `"tools":[{"type":"function","function":{"name":"aaaaaaaaaaaaaaaaaaaa"}}]`
	cases := []struct {
		format, body string
		check        func(map[string]any) bool
	}{
		{"openai", `{"model":"m","messages":[],` + tools + `}`, func(m map[string]any) bool {
			e := m["error"].(map[string]any)
			return e["type"] == "invalid_request_error" && e["code"] == CodeToolSchemaLimit && e["param"] == "tools"
		}},
		{"openai-response", `{"model":"m","input":"x",` + tools + `}`, func(m map[string]any) bool {
			return m["error"].(map[string]any)["code"] == CodeToolSchemaLimit
		}},
		{"claude", `{"model":"m","messages":[],` + tools + `}`, func(m map[string]any) bool {
			e := m["error"].(map[string]any)
			return m["type"] == "error" && e["type"] == "invalid_request_error" && strings.Contains(e["message"].(string), "Tool schema budget exceeded")
		}},
		{"gemini", `{"contents":[],` + tools + `}`, func(m map[string]any) bool {
			e := m["error"].(map[string]any)
			return e["status"] == "INVALID_ARGUMENT" && e["code"] == float64(400)
		}},
	}
	for _, c := range cases {
		resp := intercept(t, s, "request.intercept_before", pluginapi.RequestInterceptRequest{RequestID: c.format, SourceFormat: c.format, Body: []byte(c.body)})
		if !resp.Terminate || resp.StatusCode != 400 {
			t.Errorf("%s: %+v", c.format, resp)
			continue
		}
		var m map[string]any
		if err := json.Unmarshal(resp.ResponseBody, &m); err != nil || !c.check(m) {
			t.Errorf("%s: body %s", c.format, resp.ResponseBody)
		}
		if resp.ResponseHeaders.Get("X-Should-Retry") != "false" || resp.ResponseHeaders.Get("Content-Type") != "application/json" {
			t.Errorf("%s: headers %v", c.format, resp.ResponseHeaders)
		}
	}
}

func TestObserveModeNeverTerminates(t *testing.T) {
	logs := &capturedLog{}
	s := NewService(logs.log)
	register(t, s, "plugin.register", "mode: observe\nlimits:\n  max_tools: 1\n", 12)
	req := pluginapi.RequestInterceptRequest{
		RequestID: "obs", SourceFormat: "openai-response", Body: codexLikeRequest(418, 1400),
	}
	for _, m := range []string{"request.intercept_before", "request.intercept_after", "request.intercept_after"} {
		if resp := intercept(t, s, m, req); resp.Terminate || len(resp.Body) != 0 || len(resp.Headers) != 0 {
			t.Fatalf("%s: observe must not change the request: %+v", m, resp)
		}
	}
	if n := logs.count("would be rejected"); n != 1 {
		t.Errorf("want exactly one deduplicated observe log, got %d", n)
	}
	if logs.count("You are a coding agent") != 0 {
		t.Error("logs must not contain prompt text")
	}
}

func TestInvalidJSONHandling(t *testing.T) {
	s := NewService(nil)
	register(t, s, "plugin.register", "", 12)
	resp := intercept(t, s, "request.intercept_before", pluginapi.RequestInterceptRequest{RequestID: "j", SourceFormat: "openai", Body: []byte(`{"model":`)})
	if !resp.Terminate || resp.StatusCode != 400 || !strings.Contains(string(resp.ResponseBody), CodeInvalidJSON) {
		t.Errorf("%+v %s", resp, resp.ResponseBody)
	}
	// Non-JSON endpoints (e.g. multipart image edits) are passed through untouched.
	resp = intercept(t, s, "request.intercept_before", pluginapi.RequestInterceptRequest{RequestID: "img", SourceFormat: "openai-image", Body: []byte("--boundary\r\n")})
	if resp.Terminate {
		t.Error("non-JSON source formats must not be rejected")
	}
	register(t, s, "plugin.reconfigure", "reject_invalid_json: false\n", 12)
	resp = intercept(t, s, "request.intercept_before", pluginapi.RequestInterceptRequest{RequestID: "j2", SourceFormat: "openai", Body: []byte(`{"model":`)})
	if resp.Terminate {
		t.Error("reject_invalid_json: false must pass invalid JSON")
	}
}

func TestAfterAuthUsesMetadataAndCredentialScope(t *testing.T) {
	s := NewService(nil)
	register(t, s, "plugin.register", `
after_auth_terminate_scope: credential
profiles:
  no-tools:
    capabilities: {allow_tools: false}
rules:
  - name: claude-oauth
    match: {auth_ids: ["claude-*"], paths: ["/v1/responses"]}
    profile: no-tools
`, 12)
	body := []byte(`{"model":"m","input":"x","tools":[{"type":"function","name":"f"}]}`)
	before := intercept(t, s, "request.intercept_before", pluginapi.RequestInterceptRequest{
		RequestID: "a1", SourceFormat: "openai-response", Body: body, Metadata: map[string]any{"request_path": "/v1/responses"},
	})
	if before.Terminate {
		t.Fatal("rule depends on the selected credential: before-auth must defer")
	}
	after := intercept(t, s, "request.intercept_after", pluginapi.RequestInterceptRequest{
		RequestID: "a1", SourceFormat: "openai-response", ToFormat: "claude", Body: body,
		Metadata: map[string]any{"request_path": "/v1/responses", "selected_auth_id": "claude-user.json"},
	})
	if !after.Terminate || after.TerminateScope != "credential" || after.ResponseHeaders.Get("X-Request-Guard-Rule") != "claude-oauth" {
		t.Errorf("%+v", after)
	}
	other := intercept(t, s, "request.intercept_after", pluginapi.RequestInterceptRequest{
		RequestID: "a1", SourceFormat: "openai-response", ToFormat: "codex", Body: body,
		Metadata: map[string]any{"request_path": "/v1/responses", "selected_auth_id": "codex-user.json"},
	})
	if other.Terminate {
		t.Error("another credential must be admitted")
	}
}

func TestClientHeadersAreNotTrusted(t *testing.T) {
	s := NewService(nil)
	scope := strings.Repeat("ef", 32)
	register(t, s, "plugin.register", `
callers:
  admins: ["`+scope+`"]
profiles:
  open: {}
  strict: {capabilities: {allow_tools: false}}
rules:
  - {name: admins, match: {callers: [admins]}, profile: open}
  - {name: rest, profile: strict}
`, 12)
	body := []byte(`{"model":"m","messages":[],"tools":[{"name":"a"}]}`)
	resp := intercept(t, s, "request.intercept_before", pluginapi.RequestInterceptRequest{
		RequestID: "h", SourceFormat: "claude", Body: body,
		Headers: http.Header{"X-Caller-Scope": {scope}, "X-Request-Guard-Profile": {"open"}},
	})
	if !resp.Terminate {
		t.Error("a client header must not grant a profile")
	}
	resp = intercept(t, s, "request.intercept_before", pluginapi.RequestInterceptRequest{
		RequestID: "h2", SourceFormat: "claude", Body: body, CallerScope: scope,
	})
	if resp.Terminate {
		t.Error("host caller scope must select the admins rule")
	}
}

func TestCacheReuseAndCompletion(t *testing.T) {
	s := NewService(nil)
	register(t, s, "plugin.register", "", 12)
	body := []byte(`{"model":"m","messages":[]}`)
	intercept(t, s, "request.intercept_before", pluginapi.RequestInterceptRequest{RequestID: "c", SourceFormat: "claude", Body: body})
	if s.cache.size() != 1 {
		t.Fatalf("cache size %d", s.cache.size())
	}
	// A modified body (e.g. rewritten by another plugin) must be re-analysed.
	changed := []byte(`{"model":"m","messages":[],"tools":[{"name":"x"}]}`)
	register(t, s, "plugin.reconfigure", "limits: {max_tools: 0}\ncapabilities: {allow_tools: false}\n", 12)
	if resp := intercept(t, s, "request.intercept_after", pluginapi.RequestInterceptRequest{RequestID: "c", SourceFormat: "claude", Body: changed}); !resp.Terminate {
		t.Error("stale cached analysis used for a changed body")
	}
	raw, _ := json.Marshal(pluginapi.RequestCompletion{RequestID: "c"})
	if _, ok := s.Handle("request.complete", raw); !ok || s.cache.size() != 0 {
		t.Errorf("completion must evict, size=%d", s.cache.size())
	}
}

func TestCacheEvictionBounded(t *testing.T) {
	c := newAnalysisCache(100, 0)
	now := testNow()
	for i := 0; i < 1000; i++ {
		c.put(formatInt(int64(i)), 1, 1, &Analysis{}, now)
	}
	if c.size() > 100 {
		t.Errorf("cache grew to %d", c.size())
	}
}

func TestConcurrentInterceptAndReconfigure(t *testing.T) {
	s := NewService(nil)
	register(t, s, "plugin.register", "limits: {max_tools: 100}\n", 12)
	body := codexLikeRequest(50, 20)
	var wg sync.WaitGroup
	for i := 0; i < 8; i++ {
		wg.Add(1)
		go func(i int) {
			defer wg.Done()
			for j := 0; j < 50; j++ {
				raw, _ := json.Marshal(pluginapi.RequestInterceptRequest{RequestID: formatInt(int64(i*1000 + j)), SourceFormat: "openai-response", Body: body})
				if _, ok := s.Handle("request.intercept_before", raw); !ok {
					t.Error("intercept failed")
				}
			}
		}(i)
	}
	for j := 0; j < 20; j++ {
		register(t, s, "plugin.reconfigure", "limits: {max_tools: "+formatInt(int64(10+j))+"}\n", 12)
	}
	wg.Wait()
}

func TestUnknownMethod(t *testing.T) {
	out, ok := NewService(nil).Handle("executor.execute", nil)
	if ok || !strings.Contains(string(out), "unknown_method") {
		t.Errorf("%s", out)
	}
}

func testNow() time.Time { return time.Unix(1_700_000_000, 0) }

func BenchmarkInterceptBeforeCodexLike(b *testing.B) {
	s := NewService(nil)
	req, _ := json.Marshal(lifecycleRequest{ConfigYAML: []byte("limits: {max_tools: 1000}\n"), SchemaVersion: 12})
	s.Handle("plugin.register", req)
	raw, _ := json.Marshal(pluginapi.RequestInterceptRequest{SourceFormat: "openai-response", Body: codexLikeRequest(418, 1400)})
	b.SetBytes(int64(len(raw)))
	b.ReportAllocs()
	for i := 0; i < b.N; i++ {
		if _, ok := s.Handle("request.intercept_before", raw); !ok {
			b.Fatal("failed")
		}
	}
}

func TestFastDecoderMatchesEncodingJSON(t *testing.T) {
	reqs := []pluginapi.RequestInterceptRequest{
		{RequestID: "r1", TraceID: "t", SourceFormat: "openai-response", ToFormat: "codex", Model: "gpt-5", RequestedModel: "alias", Stream: true,
			Headers: http.Header{"X-A": {"1"}}, Body: codexLikeRequest(3, 5), CallerScope: strings.Repeat("a", 64),
			Metadata: map[string]any{"request_path": "/v1/responses", "selected_auth_id": "codex-1.json", "requested_model": "alias", "n": 3.0, "nested": map[string]any{"x": 1}}},
		{RequestID: "r2", SourceFormat: "claude", Body: []byte(`{"model":"m"}`), Metadata: map[string]any{"caller_scope": strings.Repeat("b", 64)}},
		{RequestID: "r3", Body: nil},
	}
	for _, r := range reqs {
		raw, _ := json.Marshal(r)
		fast, err1 := decodeInterceptRequest(raw)
		std, err2 := decodeInterceptRequestStd(raw)
		if err1 != nil || err2 != nil {
			t.Fatalf("%v %v", err1, err2)
		}
		if string(fast.Body) != string(std.Body) {
			t.Errorf("%s: body mismatch", r.RequestID)
		}
		fast.Body, std.Body = nil, nil
		if !reflect.DeepEqual(fast, std) {
			t.Errorf("%s:\nfast=%+v\nstd =%+v", r.RequestID, fast, std)
		}
	}
	if _, err := decodeInterceptRequest([]byte(`{"Body":"!!!"}`)); err == nil {
		t.Error("invalid base64 must fail")
	}
}

func TestDuplicateKeysRejected(t *testing.T) {
	for _, body := range []string{
		`{"model":"m","tools":[],"tools":[{"name":"x"}]}`,
		`{"model":"m","messages":[{"role":"user","role":"system","content":"x"}]}`,
		`{"model":"m","tools":[{"name":"a","name":"b"}]}`,
		`{"model":"m","request":{"contents":[],"contents":[]}}`,
		`{"model":"m","reasoning":{"effort":"none","effort":"high"},"input":"x"}`,
		`{"model":"m","\u0074ools":[],"tools":[]}`,
	} {
		if _, err := Analyze([]byte(body), "openai", est); !errors.Is(err, ErrInvalidJSON) {
			t.Errorf("%s: want invalid JSON (duplicate key), got %v", body, err)
		}
	}
	// Duplicates in parts the guard does not interpret (e.g. inside a JSON schema) are left to the upstream.
	if _, err := Analyze([]byte(`{"model":"m","tools":[{"name":"a","parameters":{"x":1,"x":2}}]}`), "openai", est); err != nil {
		t.Errorf("unexpected: %v", err)
	}
}

func TestExposeDetailsFalseRedactsProfileRuleAndTools(t *testing.T) {
	logs := &capturedLog{}
	s := NewService(logs.log)
	register(t, s, "plugin.register", `
expose_details: false
profiles:
  secret-profile:
    capabilities: {allow_images: false}
    limits: {max_single_tool_bytes: 10}
    tools:
      deny: ["secret_internal_*"]
rules:
  - name: secret-rule
    match: {models: ["m"]}
    profile: secret-profile
`, 12)
	// 1. Denied tool (primary) + single tool + capability
	body := []byte(`{"model":"m","messages":[{"role":"user","content":[{"type":"image_url","image_url":{"url":"x"}}]}],"tools":[{"type":"function","function":{"name":"secret_internal_tool","parameters":{"type":"object"}}}]}`)
	resp := intercept(t, s, "request.intercept_before", pluginapi.RequestInterceptRequest{
		RequestID: "ed1", SourceFormat: "openai", RequestedModel: "m", Body: body,
	})
	if !resp.Terminate || resp.StatusCode != 403 {
		t.Fatalf("want 403, got %+v", resp)
	}
	if resp.ResponseHeaders.Get("X-Request-Guard-Rule") != "" || resp.ResponseHeaders.Get("X-Request-Guard-Profile") != "" {
		t.Errorf("headers leaked rule/profile: %v", resp.ResponseHeaders)
	}
	msg := string(resp.ResponseBody)
	for _, leak := range []string{"secret-rule", "secret-profile", "secret_internal_tool", "secret_internal_*", "Also:"} {
		if strings.Contains(msg, leak) {
			t.Errorf("expose_details=false leaked %q in %s", leak, msg)
		}
	}
	// Logs still retain the full details for operators.
	if logs.count("secret_internal_tool") == 0 || logs.count("secret-profile") == 0 {
		t.Errorf("operator logs must keep details")
	}

	// 2. Unsupported capability alone must not leak profile name.
	imgBody := []byte(`{"model":"m","messages":[{"role":"user","content":[{"type":"image_url","image_url":{"url":"x"}}]}]}`)
	resp2 := intercept(t, s, "request.intercept_before", pluginapi.RequestInterceptRequest{
		RequestID: "ed2", SourceFormat: "openai", RequestedModel: "m", Body: imgBody,
	})
	if !resp2.Terminate || strings.Contains(string(resp2.ResponseBody), "secret-profile") {
		t.Errorf("capability message leaked profile: %s", resp2.ResponseBody)
	}

	// 3. Single tool size limit alone must not leak tool name.
	bigToolBody := []byte(`{"model":"m","messages":[],"tools":[{"type":"function","function":{"name":"private_big_tool","parameters":{"type":"object"}}}]}`)
	resp3 := intercept(t, s, "request.intercept_before", pluginapi.RequestInterceptRequest{
		RequestID: "ed3", SourceFormat: "openai", RequestedModel: "m", Body: bigToolBody,
	})
	if !resp3.Terminate || strings.Contains(string(resp3.ResponseBody), "private_big_tool") {
		t.Errorf("single tool limit leaked tool name: %s", resp3.ResponseBody)
	}
}
