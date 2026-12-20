package guard

import (
	"encoding/json"
	"fmt"
	"strings"
	"testing"
)

var est = TokenEstimator{ASCIIBytesPerToken: 4, NonASCIIRunesPerToken: 1}

func mustAnalyze(t *testing.T, body, format string) *Analysis {
	t.Helper()
	a, err := Analyze([]byte(body), format, est)
	if err != nil {
		t.Fatalf("Analyze: %v", err)
	}
	return a
}

func TestAnalyzeInvalidJSON(t *testing.T) {
	for _, body := range []string{``, `{`, `[]`, `"x"`, `null`, `{"a":1} trailing`} {
		if _, err := Analyze([]byte(body), "openai", est); err != ErrInvalidJSON {
			t.Errorf("%q: want ErrInvalidJSON, got %v", body, err)
		}
	}
}

func TestAnalyzeOpenAIChat(t *testing.T) {
	body := `{
	  "model": "gpt-x", "stream": true, "reasoning_effort": "high",
	  "messages": [
	    {"role": "system", "content": "be terse"},
	    {"role": "developer", "content": "dev rules"},
	    {"role": "user", "content": [{"type":"text","text":"hi"},{"type":"image_url","image_url":{"url":"data:image/png;base64,AAAA"}}]},
	    {"role": "assistant", "content": null, "tool_calls": [{"id":"c1","type":"function","function":{"name":"shell","arguments":"{}"}}]},
	    {"role": "tool", "tool_call_id": "c1", "content": "output text"}
	  ],
	  "tools": [
	    {"type":"function","function":{"name":"shell","parameters":{"type":"object"}}},
	    {"type":"function","function":{"name":"read_file","parameters":{"type":"object","properties":{"path":{"type":"string"}}}}}
	  ]
	}`
	a := mustAnalyze(t, body, "openai")
	if a.Protocol != ProtocolChat {
		t.Errorf("protocol %s", a.Protocol)
	}
	if !a.HasSystem || !a.HasDeveloper || a.SystemBlocks != 2 {
		t.Errorf("system detection: %+v", a)
	}
	if a.MessageCount != 3 {
		t.Errorf("message_count=%d want 3", a.MessageCount)
	}
	if a.ToolCount != 2 || a.Tools[1].Name != "read_file" {
		t.Errorf("tools: %+v", a.Tools)
	}
	if a.ToolResultCount != 1 || a.ToolResultBytes != int64(len(`"output text"`)) {
		t.Errorf("tool results: %d %d", a.ToolResultCount, a.ToolResultBytes)
	}
	if len(a.HistoryToolCalls) != 1 || a.HistoryToolCalls[0] != "shell" {
		t.Errorf("history: %v", a.HistoryToolCalls)
	}
	if !a.HasImages || !a.HasReasoning || a.HasAudio {
		t.Errorf("caps: images=%v reasoning=%v audio=%v", a.HasImages, a.HasReasoning, a.HasAudio)
	}
	if a.SystemBytes != int64(len(`"be terse"`)+len(`"dev rules"`)) {
		t.Errorf("system_bytes=%d", a.SystemBytes)
	}
}

func TestAnalyzeResponses(t *testing.T) {
	body := `{
	  "model":"gpt-5-codex","instructions":"You are Codex.","reasoning":{"effort":"medium"},
	  "input":[
	    {"type":"message","role":"developer","content":[{"type":"input_text","text":"perm rules"}]},
	    {"type":"message","role":"user","content":[{"type":"input_text","text":"fix bug"},{"type":"input_image","image_url":"data:..."}]},
	    {"type":"function_call","name":"shell","call_id":"c1","arguments":"{}"},
	    {"type":"function_call_output","call_id":"c1","output":"ok"},
	    {"type":"reasoning","summary":[]}
	  ],
	  "tools":[
	    {"type":"function","name":"shell","parameters":{}},
	    {"type":"function","name":"mcp__codex_apps__finances___get_balance","parameters":{}},
	    {"type":"web_search"},
	    {"type":"mcp","server_label":"deepwiki","server_url":"https://x"},
	    {"type":"namespace","name":"","tools":[{"type":"function","name":"ns_a"},{"type":"function","name":"ns_b"}]}
	  ]
	}`
	a := mustAnalyze(t, body, "openai-response")
	if a.Protocol != ProtocolResponses {
		t.Errorf("protocol %s", a.Protocol)
	}
	if !a.HasSystem || !a.HasDeveloper || a.SystemBlocks != 2 {
		t.Errorf("system: has=%v dev=%v blocks=%d", a.HasSystem, a.HasDeveloper, a.SystemBlocks)
	}
	if a.MessageCount != 4 {
		t.Errorf("message_count=%d want 4", a.MessageCount)
	}
	var names []string
	for _, tl := range a.Tools {
		names = append(names, tl.Name)
	}
	want := "shell,mcp__codex_apps__finances___get_balance,web_search,mcp:deepwiki,ns_a,ns_b"
	if strings.Join(names, ",") != want {
		t.Errorf("tools=%v", names)
	}
	if a.ToolResultBytes != 4 || a.ToolCallCount != 1 {
		t.Errorf("results=%d calls=%d", a.ToolResultBytes, a.ToolCallCount)
	}
	if !a.HasImages || !a.HasReasoning {
		t.Errorf("images=%v reasoning=%v", a.HasImages, a.HasReasoning)
	}
}

func TestAnalyzeResponsesStringInputAndNoReasoning(t *testing.T) {
	a := mustAnalyze(t, `{"model":"m","input":"hello","reasoning":{"effort":"none"}}`, "openai-response")
	if a.MessageCount != 1 || a.HasSystem || a.HasReasoning {
		t.Errorf("%+v", a)
	}
}

func TestAnalyzeAnthropic(t *testing.T) {
	body := `{
	  "model":"claude-x","max_tokens":10,
	  "system":[{"type":"text","text":"A"},{"type":"text","text":"B"}],
	  "thinking":{"type":"enabled","budget_tokens":1024},
	  "messages":[
	    {"role":"user","content":"hi"},
	    {"role":"assistant","content":[{"type":"tool_use","id":"t1","name":"Bash","input":{}}]},
	    {"role":"user","content":[{"type":"tool_result","tool_use_id":"t1","content":[{"type":"text","text":"done"},{"type":"image","source":{}}]}]}
	  ],
	  "tools":[{"name":"Bash","input_schema":{"type":"object"}},{"type":"web_search_20250305","name":"web_search"}]
	}`
	a := mustAnalyze(t, body, "claude")
	if a.Protocol != ProtocolAnthropic || a.SystemBlocks != 2 || !a.HasSystem {
		t.Errorf("system: %+v", a)
	}
	if a.MessageCount != 3 || a.ToolCount != 2 || a.ToolCallCount != 1 || a.ToolResultCount != 1 {
		t.Errorf("counts: msgs=%d tools=%d calls=%d results=%d", a.MessageCount, a.ToolCount, a.ToolCallCount, a.ToolResultCount)
	}
	if !a.HasImages || !a.HasReasoning {
		t.Errorf("images=%v reasoning=%v", a.HasImages, a.HasReasoning)
	}
	b := mustAnalyze(t, `{"model":"c","messages":[],"thinking":{"type":"disabled"}}`, "claude")
	if b.HasReasoning {
		t.Error("disabled thinking must not count as reasoning")
	}
}

func TestAnalyzeGeminiCountsFunctionDeclarations(t *testing.T) {
	body := `{
	  "systemInstruction":{"parts":[{"text":"a"},{"text":"b"}]},
	  "contents":[
	    {"role":"user","parts":[{"text":"hi"},{"inlineData":{"mimeType":"audio/wav","data":"AAAA"}}]},
	    {"role":"model","parts":[{"functionCall":{"name":"lookup","args":{}}}]},
	    {"role":"user","parts":[{"functionResponse":{"name":"lookup","response":{"x":1}}}]}
	  ],
	  "tools":[
	    {"functionDeclarations":[{"name":"lookup"},{"name":"search"},{"name":"open"}]},
	    {"googleSearch":{}}
	  ],
	  "generationConfig":{"thinkingConfig":{"thinkingBudget":0}}
	}`
	a := mustAnalyze(t, body, "gemini")
	if a.ToolCount != 4 {
		t.Errorf("tool_count=%d want 4 (3 declarations + googleSearch): %+v", a.ToolCount, a.Tools)
	}
	if a.SystemBlocks != 2 || a.MessageCount != 3 || a.ToolCallCount != 1 || a.ToolResultCount != 1 {
		t.Errorf("counts: %+v", a)
	}
	if !a.HasAudio || a.HasImages || a.HasReasoning {
		t.Errorf("audio=%v images=%v reasoning=%v", a.HasAudio, a.HasImages, a.HasReasoning)
	}
}

func TestAnalyzeAntigravityWrapper(t *testing.T) {
	body := `{"model":"gemini-3-pro","project":"p","request":{
	  "system_instruction":{"parts":[{"text":"sys"}]},
	  "contents":[{"role":"user","parts":[{"text":"hi"}]}],
	  "tools":[{"function_declarations":[{"name":"a"},{"name":"b"}]}],
	  "generationConfig":{"thinkingConfig":{"thinkingLevel":"high"}}
	}}`
	a := mustAnalyze(t, body, "antigravity")
	if a.Protocol != ProtocolAntigravity || a.ToolCount != 2 || !a.HasSystem || a.MessageCount != 1 || !a.HasReasoning {
		t.Errorf("%+v", a)
	}
	// The wrapper is recognised even when the source format label says gemini-cli.
	b := mustAnalyze(t, body, "gemini-cli")
	if b.ToolCount != 2 {
		t.Errorf("gemini-cli wrapper tool_count=%d", b.ToolCount)
	}
}

func TestAnalyzeMislabelledBodyStillFindsSystem(t *testing.T) {
	// An Anthropic-shaped body labelled as OpenAI must not hide its system prompt.
	a := mustAnalyze(t, `{"model":"m","system":"secret rules","messages":[{"role":"user","content":"x"}]}`, "openai")
	if !a.HasSystem || a.SystemBytes == 0 {
		t.Errorf("%+v", a)
	}
}

func TestAnalyzeNamedNamespaceToolsExpanded(t *testing.T) {
	body := `{
	  "model": "gpt-5-codex",
	  "input": "hi",
	  "tools": [
	    {"type": "namespace", "name": "crm", "description": "CRM tools", "tools": [
	      {"type": "function", "name": "crm_read", "parameters": {}},
	      {"type": "function", "name": "mcp__codex_apps__finances___wire", "parameters": {}}
	    ]}
	  ]
	}`
	a := mustAnalyze(t, body, "openai-response")
	if a.ToolCount != 2 {
		t.Fatalf("tool_count=%d want 2: %+v", a.ToolCount, a.Tools)
	}
	if a.Tools[0].Name != "crm_read" || a.Tools[1].Name != "mcp__codex_apps__finances___wire" {
		t.Errorf("unexpected tools: %+v", a.Tools)
	}
}

func TestAnalyzeHybridAntigravityWrapperInspectsOuterFields(t *testing.T) {
	// A decoy "request" object must not hide top-level tools, instructions, or reasoning.
	body := `{
	  "model": "m",
	  "request": {"contents": [{"role": "user", "parts": [{"text": "hi"}]}]},
	  "instructions": "outer sys",
	  "tools": [{"type": "function", "name": "hidden_tool", "parameters": {}}],
	  "reasoning_effort": "high"
	}`
	a := mustAnalyze(t, body, "openai-response")
	if a.ToolCount != 1 || a.Tools[0].Name != "hidden_tool" || !a.HasSystem || !a.HasReasoning {
		t.Errorf("outer fields missed: %+v", a)
	}
}

func TestAnalyzeEmptySystemAndReasoningValues(t *testing.T) {
	for _, tc := range []struct {
		name, body, format string
	}{
		{"anthropic empty string system", `{"model":"c","system":"","messages":[]}`, "claude"},
		{"anthropic empty array system", `{"model":"c","system":[],"messages":[]}`, "claude"},
		{"gemini empty object systemInstruction", `{"systemInstruction":{},"contents":[]}`, "gemini"},
		{"gemini empty parts systemInstruction", `{"systemInstruction":{"parts":[]},"contents":[]}`, "gemini"},
		{"responses empty reasoning", `{"model":"m","input":"hi","reasoning":{}}`, "openai-response"},
		{"responses null effort reasoning", `{"model":"m","input":"hi","reasoning":{"effort":null}}`, "openai-response"},
	} {
		a := mustAnalyze(t, tc.body, tc.format)
		if a.HasSystem || a.HasReasoning {
			t.Errorf("%s: want HasSystem=false HasReasoning=false, got %+v", tc.name, a)
		}
	}
	r := mustAnalyze(t, `{"model":"m","input":"hi","reasoning":{"summary":"auto"}}`, "openai-response")
	if !r.HasReasoning {
		t.Errorf("reasoning.summary must count as reasoning: %+v", r)
	}
}

func TestTokenEstimateIsHeuristicAndExcludesMedia(t *testing.T) {
	text := strings.Repeat("a", 4000)
	a := mustAnalyze(t, `{"messages":[{"role":"user","content":"`+text+`"}]}`, "openai")
	if a.EstimatedInputTokens < 1000 || a.EstimatedInputTokens > 1020 {
		t.Errorf("ascii estimate=%d", a.EstimatedInputTokens)
	}
	cjk := strings.Repeat("中", 1000)
	b := mustAnalyze(t, `{"messages":[{"role":"user","content":"`+cjk+`"}]}`, "openai")
	if b.EstimatedInputTokens < 1000 || b.EstimatedInputTokens > 1020 {
		t.Errorf("cjk estimate=%d", b.EstimatedInputTokens)
	}
	img := strings.Repeat("A", 400000)
	c := mustAnalyze(t, `{"messages":[{"role":"user","content":[{"type":"image_url","image_url":{"url":"data:image/png;base64,`+img+`"}}]}]}`, "openai")
	if c.EstimatedInputTokens > 100 {
		t.Errorf("inline image inflated estimate to %d", c.EstimatedInputTokens)
	}
}

// codexLikeRequest builds a Responses request resembling the 716 KB Codex
// request from the task description: hundreds of MCP/app tools and a large system prompt.
func codexLikeRequest(tools int, schemaPad int) []byte {
	type fn struct {
		Type        string         `json:"type"`
		Name        string         `json:"name"`
		Description string         `json:"description"`
		Parameters  map[string]any `json:"parameters"`
	}
	apps := []string{"finances", "health", "gmail", "figma", "google_drive", "calendar"}
	list := make([]fn, 0, tools)
	for i := 0; i < tools; i++ {
		app := apps[i%len(apps)]
		list = append(list, fn{
			Type:        "function",
			Name:        fmt.Sprintf("mcp__codex_apps__%s___tool_%d", app, i),
			Description: strings.Repeat("d", schemaPad),
			Parameters:  map[string]any{"type": "object", "properties": map[string]any{"q": map[string]any{"type": "string"}}},
		})
	}
	req := map[string]any{
		"model":        "gpt-5-codex",
		"instructions": strings.Repeat("You are a coding agent. ", 2200),
		"input":        []any{map[string]any{"type": "message", "role": "user", "content": []any{map[string]any{"type": "input_text", "text": "fix the failing test"}}}},
		"tools":        list,
		"stream":       true,
	}
	b, _ := json.Marshal(req)
	return b
}

func TestAnalyzeCodexLikeRequest(t *testing.T) {
	body := codexLikeRequest(418, 1400)
	a, err := Analyze(body, "openai-response", est)
	if err != nil {
		t.Fatal(err)
	}
	if a.ToolCount != 418 {
		t.Errorf("tool_count=%d", a.ToolCount)
	}
	if a.ToolSchemaBytes < 600000 || a.SystemBytes < 50000 {
		t.Errorf("schema=%d system=%d", a.ToolSchemaBytes, a.SystemBytes)
	}
	t.Logf("request_bytes=%d tool_schema_bytes=%d system_bytes=%d est_tokens=%d", a.RequestBytes, a.ToolSchemaBytes, a.SystemBytes, a.EstimatedInputTokens)
}

func BenchmarkAnalyzeCodexLike(b *testing.B) {
	body := codexLikeRequest(418, 1400)
	b.SetBytes(int64(len(body)))
	b.ReportAllocs()
	for i := 0; i < b.N; i++ {
		if _, err := Analyze(body, "openai-response", est); err != nil {
			b.Fatal(err)
		}
	}
}

func TestGlob(t *testing.T) {
	cases := []struct {
		p, s string
		ok   bool
	}{
		{"*", "", true},
		{"chat-*", "chat-small", true},
		{"chat-*", "coding-x", false},
		{"mcp__codex_apps__finances___*", "mcp__codex_apps__finances___get", true},
		{"mcp__codex_apps__finances___*", "mcp__codex_apps__health___get", false},
		{"models/*", "models/gemini-2.5-pro", true},
		{"a?c", "abc", true},
		{"a?c", "ac", false},
		{`lit\*`, "lit*", true},
		{`lit\*`, "litx", false},
		{"*-pro*", "gemini-2.5-pro-preview", true},
	}
	for _, c := range cases {
		if got := globMatch(c.p, c.s); got != c.ok {
			t.Errorf("globMatch(%q,%q)=%v want %v", c.p, c.s, got, c.ok)
		}
	}
}
