package guard

import (
	"errors"
	"fmt"
	"math"
	"strings"
	"unsafe"

	"github.com/tidwall/gjson"
)

// Body protocols recognised by the analyzer.
const (
	ProtocolChat        = "openai-chat"
	ProtocolResponses   = "openai-responses"
	ProtocolAnthropic   = "anthropic"
	ProtocolGemini      = "gemini"
	ProtocolAntigravity = "antigravity-wrapper"
	ProtocolUnknown     = "unknown"
)

// ToolInfo describes one tool definition (one callable function).
type ToolInfo struct {
	Name  string `json:"name"`
	Bytes int64  `json:"bytes"`
}

// Analysis is the measured shape of a request body. All byte counts are
// serialized JSON bytes as received (including quotes and escapes).
type Analysis struct {
	Protocol string `json:"protocol"`

	RequestBytes       int64  `json:"request_bytes"`
	SystemBytes        int64  `json:"system_bytes"`
	SystemBlocks       int64  `json:"system_blocks"`
	MessageCount       int64  `json:"message_count"`
	MessageBytes       int64  `json:"message_bytes"`
	ToolCount          int64  `json:"tool_count"`
	ToolSchemaBytes    int64  `json:"tool_schema_bytes"`
	MaxSingleToolBytes int64  `json:"max_single_tool_bytes"`
	MaxSingleToolName  string `json:"max_single_tool_name,omitempty"`
	ToolResultBytes    int64  `json:"tool_result_bytes"`
	// EstimatedInputTokens is a heuristic (see TokenEstimator), never a tokenizer count.
	EstimatedInputTokens int64 `json:"estimated_input_tokens"`

	Tools            []ToolInfo `json:"-"`
	HistoryToolCalls []string   `json:"-"`
	ToolCallCount    int64      `json:"tool_call_count"`
	ToolResultCount  int64      `json:"tool_result_count"`

	// HasSystem reports system-role instructions; developer-role messages set HasDeveloper instead.
	HasSystem    bool `json:"has_system"`
	HasDeveloper bool `json:"has_developer"`
	HasImages    bool `json:"has_images"`
	HasAudio     bool `json:"has_audio"`
	HasFiles     bool `json:"has_files"`
	HasReasoning bool `json:"has_reasoning"`

	mediaASCIIBytes int64
	historySeen     map[string]bool
}

// ErrInvalidJSON is returned when the body is not a valid JSON object, or
// repeats a key the guard inspects.
var ErrInvalidJSON = errors.New("request body is not a valid JSON object")

// duplicateKeyError reports a repeated object key. JSON parsers disagree on
// which duplicate wins (gjson: first, Go/Python: last), so a body with a
// duplicated policy-relevant key could be measured differently from what the
// upstream receives. Such bodies are rejected as invalid JSON.
type duplicateKeyError struct{ key string }

func (e *duplicateKeyError) Error() string {
	return fmt.Sprintf("request body repeats the JSON key %q", e.key)
}

func (e *duplicateKeyError) Is(target error) bool { return target == ErrInvalidJSON }

type res = gjson.Result

// fields reads the wanted keys of a JSON object in one pass. out[i] receives
// the value for keys[i]. A wanted key that appears twice is an error.
func fields(obj res, out []res, keys ...string) error {
	var dup error
	obj.ForEach(func(k, v res) bool {
		name := k.Str
		for i, want := range keys {
			if name == want {
				if out[i].Exists() {
					dup = &duplicateKeyError{key: name}
					return false
				}
				out[i] = v
				return true
			}
		}
		return true
	})
	return dup
}

// Analyze measures a request body. sourceFormat selects the expected
// protocol, but every known protocol field is recognised regardless, so a
// mislabelled body cannot hide a system prompt or tool list.
func Analyze(body []byte, sourceFormat string, est TokenEstimator) (*Analysis, error) {
	if len(body) == 0 {
		return nil, ErrInvalidJSON
	}
	// Zero-copy view; body is never modified while the analysis runs.
	s := unsafe.String(&body[0], len(body))
	if !gjson.Valid(s) {
		return nil, ErrInvalidJSON
	}
	root := gjson.Parse(s)
	if !root.IsObject() {
		return nil, ErrInvalidJSON
	}
	a := &Analysis{RequestBytes: int64(len(body)), Protocol: ProtocolUnknown}
	if err := a.analyzeObject(root, sourceFormat, 0); err != nil {
		return nil, err
	}
	a.EstimatedInputTokens = est.estimate(body, a.mediaASCIIBytes)
	a.historySeen = nil
	return a, nil
}

const (
	kMessages = iota
	kSystem
	kInstructions
	kInput
	kPrompt
	kSystemInstruction
	kSystemInstruction2
	kContents
	kTools
	kFunctions
	kRequest
	kReasoningEffort
	kReasoning
	kThinking
	kGenerationConfig
	kGenerationConfig2
	kModalities
	kAudio
	kAnthropicVersion
	kTopCount
)

var topKeys = []string{
	"messages", "system", "instructions", "input", "prompt", "systemInstruction", "system_instruction",
	"contents", "tools", "functions", "request", "reasoning_effort", "reasoning", "thinking",
	"generationConfig", "generation_config", "modalities", "audio", "anthropic_version",
}

func (a *Analysis) analyzeObject(obj res, sourceFormat string, depth int) error {
	var f [kTopCount]res
	if err := fields(obj, f[:], topKeys...); err != nil {
		return err
	}
	// Antigravity / Gemini CLI wrapper: {"model": ..., "project": ..., "request": {...}}.
	// Do not return early so any policy-relevant fields placed alongside "request" are still inspected.
	if depth == 0 && f[kRequest].IsObject() && !f[kContents].Exists() && !f[kMessages].Exists() && !f[kInput].Exists() {
		inner := f[kRequest]
		var probe [4]res
		if err := fields(inner, probe[:], "contents", "systemInstruction", "system_instruction", "tools"); err != nil {
			return err
		}
		if probe[0].Exists() || probe[1].Exists() || probe[2].Exists() || probe[3].Exists() {
			a.Protocol = ProtocolAntigravity
			if err := a.analyzeObject(inner, sourceFormat, depth+1); err != nil {
				return err
			}
		}
	}
	if a.Protocol == ProtocolUnknown {
		a.Protocol = protocolFor(sourceFormat, f[:])
	}

	if v := f[kMessages]; v.IsArray() {
		if err := a.parseMessages(v); err != nil {
			return err
		}
	}
	if v := f[kSystem]; !isEmptyValue(v) {
		blocks := int64(1)
		if v.IsArray() {
			blocks = arrayLen(v)
		}
		a.addSystem(v, blocks, false)
	}
	if v := f[kInstructions]; !isEmptyValue(v) {
		a.addSystem(v, 1, false)
	}
	if v := f[kInput]; v.Exists() {
		if err := a.parseResponsesInput(v); err != nil {
			return err
		}
	}
	if v := f[kPrompt]; !isEmptyValue(v) {
		a.MessageCount++
		a.MessageBytes += int64(len(v.Raw))
	}
	for _, v := range []res{f[kSystemInstruction], f[kSystemInstruction2]} {
		if isEmptyValue(v) {
			continue
		}
		var parts [1]res
		if v.IsObject() {
			if err := fields(v, parts[:], "parts"); err != nil {
				return err
			}
			if parts[0].IsArray() && arrayLen(parts[0]) == 0 {
				continue
			}
			if !parts[0].Exists() && isEmptyObject(v) {
				continue
			}
		}
		blocks := arrayLen(parts[0])
		if blocks == 0 {
			blocks = 1
		}
		a.addSystem(v, blocks, false)
	}
	if v := f[kContents]; v.IsArray() {
		if err := a.parseGeminiContents(v); err != nil {
			return err
		}
	}
	if v := f[kTools]; v.IsArray() {
		if err := a.parseTools(v, 0); err != nil {
			return err
		}
	}
	if v := f[kFunctions]; v.IsArray() {
		if err := a.parseTools(v, 0); err != nil {
			return err
		}
	}
	if err := a.detectReasoning(f[:]); err != nil {
		return err
	}
	a.detectAudioOutput(f[kModalities], f[kAudio])
	return nil
}

func protocolFor(sourceFormat string, f []res) string {
	switch NormalizeFormat(sourceFormat) {
	case FormatOpenAI:
		return ProtocolChat
	case FormatOpenAIResponse, FormatCodex:
		return ProtocolResponses
	case FormatClaude:
		return ProtocolAnthropic
	case FormatGemini, FormatGeminiCLI:
		return ProtocolGemini
	case FormatAntigravity:
		return ProtocolAntigravity
	}
	switch {
	case f[kContents].Exists():
		return ProtocolGemini
	case f[kInput].Exists() || f[kInstructions].Exists():
		return ProtocolResponses
	case f[kAnthropicVersion].Exists() || (f[kMessages].Exists() && f[kSystem].Exists()):
		return ProtocolAnthropic
	case f[kMessages].Exists():
		return ProtocolChat
	}
	return ProtocolUnknown
}

func (a *Analysis) addSystem(v res, blocks int64, developer bool) {
	if developer {
		a.HasDeveloper = true
	} else {
		a.HasSystem = true
	}
	a.SystemBytes += int64(len(v.Raw))
	a.SystemBlocks += blocks
}

func (a *Analysis) addHistoryCall(name string) {
	a.ToolCallCount++
	if name == "" {
		return
	}
	// Names may be zero-copy views into the request body; copy before retaining.
	name = strings.Clone(name)
	if a.historySeen == nil {
		a.historySeen = make(map[string]bool)
	}
	if !a.historySeen[name] {
		a.historySeen[name] = true
		a.HistoryToolCalls = append(a.HistoryToolCalls, name)
	}
}

func (a *Analysis) addToolResult(n int) {
	a.ToolResultCount++
	a.ToolResultBytes += int64(n)
}

// ---- OpenAI Chat Completions / Anthropic Messages ----

func (a *Analysis) parseMessages(v res) error {
	var err error
	v.ForEach(func(_, m res) bool {
		if !m.IsObject() {
			a.MessageCount++
			a.MessageBytes += int64(len(m.Raw))
			return true
		}
		var f [4]res
		if err = fields(m, f[:], "role", "content", "tool_calls", "function_call"); err != nil {
			return false
		}
		role := strings.ToLower(f[0].String())
		switch role {
		case "system", "developer":
			a.addSystem(f[1], 1, role == "developer")
			return true
		case "tool", "function":
			a.addToolResult(len(f[1].Raw))
		}
		a.MessageCount++
		a.MessageBytes += int64(len(m.Raw))
		if fc := f[3]; fc.IsObject() {
			var n [1]res
			if err = fields(fc, n[:], "name"); err != nil {
				return false
			}
			a.addHistoryCall(n[0].String())
		}
		if tc := f[2]; tc.IsArray() {
			tc.ForEach(func(_, call res) bool {
				var cf [2]res
				if err = fields(call, cf[:], "function", "custom"); err != nil {
					return false
				}
				for _, holder := range cf {
					if holder.IsObject() {
						var n [1]res
						if err = fields(holder, n[:], "name"); err != nil {
							return false
						}
						a.addHistoryCall(n[0].String())
						return true
					}
				}
				a.addHistoryCall("")
				return true
			})
			if err != nil {
				return false
			}
		}
		err = a.scanParts(f[1], 0)
		return err == nil
	})
	return err
}

// scanParts inspects OpenAI, Anthropic and Responses content blocks.
func (a *Analysis) scanParts(v res, depth int) error {
	if depth > 4 || !v.IsArray() {
		return nil
	}
	var err error
	v.ForEach(func(_, p res) bool {
		if !p.IsObject() {
			return true
		}
		var f [3]res
		if err = fields(p, f[:], "type", "name", "content"); err != nil {
			return false
		}
		t := strings.ToLower(f[0].String())
		switch {
		case t == "image_url" || t == "input_image" || t == "image":
			a.HasImages = true
			a.mediaASCIIBytes += int64(len(p.Raw))
		case t == "input_audio" || t == "audio":
			a.HasAudio = true
			a.mediaASCIIBytes += int64(len(p.Raw))
		case t == "file" || t == "input_file" || t == "document" || t == "video_url" || t == "input_video":
			a.HasFiles = true
			a.mediaASCIIBytes += int64(len(p.Raw))
		case t == "tool_use" || t == "server_tool_use" || t == "mcp_tool_use":
			a.addHistoryCall(f[1].String())
		case t == "tool_result" || strings.HasSuffix(t, "_tool_result"):
			a.addToolResult(len(p.Raw))
			err = a.scanParts(f[2], depth+1)
		}
		return err == nil
	})
	return err
}

// ---- OpenAI Responses ----

func (a *Analysis) parseResponsesInput(v res) error {
	switch {
	case v.Type == gjson.String:
		if v.Str != "" {
			a.MessageCount++
			a.MessageBytes += int64(len(v.Raw))
		}
		return nil
	case !v.IsArray():
		return nil
	}
	var err error
	v.ForEach(func(_, item res) bool {
		if !item.IsObject() {
			a.MessageCount++
			a.MessageBytes += int64(len(item.Raw))
			return true
		}
		var f [6]res
		if err = fields(item, f[:], "type", "role", "name", "server_label", "content", "output"); err != nil {
			return false
		}
		role := strings.ToLower(f[1].String())
		if role == "system" || role == "developer" {
			a.addSystem(f[4], 1, role == "developer")
			return true
		}
		a.MessageCount++
		a.MessageBytes += int64(len(item.Raw))
		t := strings.ToLower(f[0].String())
		switch {
		case strings.HasSuffix(t, "_call_output") || t == "mcp_approval_response":
			n := len(f[5].Raw)
			if n == 0 {
				n = len(item.Raw)
			}
			a.addToolResult(n)
			err = a.scanParts(f[5], 1)
		case strings.HasSuffix(t, "_call"):
			name := f[2].String()
			if name == "" && t == "mcp_call" && f[3].String() != "" {
				name = "mcp:" + f[3].String()
			}
			if name == "" {
				name = t
			}
			a.addHistoryCall(name)
			if t == "mcp_call" && f[5].Exists() && f[5].Type != gjson.Null {
				a.addToolResult(len(f[5].Raw))
			}
		default:
			err = a.scanParts(f[4], 0)
		}
		return err == nil
	})
	return err
}

// ---- Gemini / Antigravity ----

var geminiPartKeys = []string{
	"inlineData", "inline_data", "fileData", "file_data",
	"functionCall", "function_call", "functionResponse", "function_response",
}

func (a *Analysis) parseGeminiContents(v res) error {
	var err error
	v.ForEach(func(_, item res) bool {
		a.MessageCount++
		a.MessageBytes += int64(len(item.Raw))
		if !item.IsObject() {
			return true
		}
		var c [1]res
		if err = fields(item, c[:], "parts"); err != nil {
			return false
		}
		c[0].ForEach(func(_, p res) bool {
			if !p.IsObject() {
				return true
			}
			var f [8]res
			if err = fields(p, f[:], geminiPartKeys...); err != nil {
				return false
			}
			for _, blob := range f[:4] {
				if !blob.IsObject() {
					continue
				}
				var m [2]res
				if err = fields(blob, m[:], "mimeType", "mime_type"); err != nil {
					return false
				}
				mime := strings.ToLower(m[0].String() + m[1].String())
				a.mediaASCIIBytes += int64(len(p.Raw))
				switch {
				case strings.HasPrefix(mime, "image/"):
					a.HasImages = true
				case strings.HasPrefix(mime, "audio/"):
					a.HasAudio = true
				default:
					a.HasFiles = true
				}
			}
			for _, call := range f[4:6] {
				if call.IsObject() {
					var n [1]res
					if err = fields(call, n[:], "name"); err != nil {
						return false
					}
					a.addHistoryCall(n[0].String())
				}
			}
			for _, resp := range f[6:8] {
				if resp.Exists() {
					a.addToolResult(len(resp.Raw))
				}
			}
			return true
		})
		return err == nil
	})
	return err
}

// ---- Tool definitions ----

func (a *Analysis) addTool(name string, n int) {
	if name == "" {
		name = "<unnamed>"
	}
	// Names may be zero-copy views into the request body; copy before retaining
	// so cached analyses do not pin request bodies in memory.
	name = strings.Clone(name)
	size := int64(n)
	a.Tools = append(a.Tools, ToolInfo{Name: name, Bytes: size})
	a.ToolCount++
	a.ToolSchemaBytes += size
	if size > a.MaxSingleToolBytes {
		a.MaxSingleToolBytes = size
		a.MaxSingleToolName = name
	}
}

// parseTools counts callable tools. A Gemini tools[] element can hold many
// functionDeclarations, each counted separately; nested "tools" arrays
// (tool namespaces/groups) are expanded.
func (a *Analysis) parseTools(v res, depth int) error {
	if depth > 3 {
		return nil
	}
	var err error
	v.ForEach(func(_, item res) bool {
		if !item.IsObject() {
			a.addTool("", len(item.Raw))
			return true
		}
		var (
			typ, name, fn, nested, label res
			decls                        []res
			others                       []ToolInfo
			seen                         [7]bool
		)
		item.ForEach(func(k, val res) bool {
			idx := -1
			switch k.Str {
			case "type":
				idx, typ = 0, val
			case "name":
				idx, name = 1, val
			case "function":
				idx, fn = 2, val
			case "tools":
				idx, nested = 3, val
			case "server_label":
				idx, label = 4, val
			case "functionDeclarations":
				idx = 5
				decls = append(decls, val)
			case "function_declarations":
				idx = 6
				decls = append(decls, val)
			default:
				others = append(others, ToolInfo{Name: k.Str, Bytes: int64(len(val.Raw))})
			}
			if idx >= 0 {
				if seen[idx] {
					err = &duplicateKeyError{key: k.Str}
					return false
				}
				seen[idx] = true
			}
			return true
		})
		if err != nil {
			return false
		}
		if len(decls) > 0 {
			for _, d := range decls {
				d.ForEach(func(_, decl res) bool {
					var n [1]res
					if decl.IsObject() {
						if err = fields(decl, n[:], "name"); err != nil {
							return false
						}
					}
					a.addTool(n[0].String(), len(decl.Raw))
					return true
				})
				if err != nil {
					return false
				}
			}
			// Other keys next to functionDeclarations are Gemini built-in tools.
			for _, o := range others {
				a.addTool(o.Name, int(o.Bytes))
			}
			return true
		}
		toolName := name.String()
		if toolName == "" && fn.IsObject() {
			var n [1]res
			if err = fields(fn, n[:], "name"); err != nil {
				return false
			}
			toolName = n[0].String()
		}
		if !fn.Exists() && nested.IsArray() && depth < 3 {
			err = a.parseTools(nested, depth+1)
			return err == nil
		}
		t := typ.String()
		if toolName == "" && t == "mcp" && label.String() != "" {
			toolName = "mcp:" + label.String()
		}
		if toolName == "" {
			toolName = t
		}
		if toolName == "" && !typ.Exists() && len(others) > 0 {
			// Gemini built-in tool such as {"googleSearch": {}}.
			for _, o := range others {
				a.addTool(o.Name, int(o.Bytes))
			}
			return true
		}
		a.addTool(toolName, len(item.Raw))
		return true
	})
	return err
}

// ---- Capability detection ----

func (a *Analysis) detectReasoning(f []res) error {
	if s := strings.ToLower(f[kReasoningEffort].String()); s != "" && s != "none" {
		a.HasReasoning = true
	}
	if v := f[kReasoning]; v.IsObject() && !isEmptyObject(v) {
		var e [2]res
		if err := fields(v, e[:], "effort", "summary"); err != nil {
			return err
		}
		effort := strings.ToLower(e[0].String())
		summary := strings.ToLower(e[1].String())
		hasEffort := effort != "" && effort != "none"
		hasSummary := summary != "" && summary != "none"
		if hasEffort || hasSummary || (!e[0].Exists() && !e[1].Exists()) {
			a.HasReasoning = true
		}
	}
	if v := f[kThinking]; v.IsObject() {
		var t [1]res
		if err := fields(v, t[:], "type"); err != nil {
			return err
		}
		if tt := strings.ToLower(t[0].String()); tt != "" && tt != "disabled" {
			a.HasReasoning = true
		}
	}
	for _, gc := range []res{f[kGenerationConfig], f[kGenerationConfig2]} {
		if !gc.IsObject() {
			continue
		}
		var tcs [2]res
		if err := fields(gc, tcs[:], "thinkingConfig", "thinking_config"); err != nil {
			return err
		}
		for _, tc := range tcs {
			if !tc.IsObject() {
				continue
			}
			var c [6]res
			if err := fields(tc, c[:], "thinkingBudget", "thinking_budget", "thinkingLevel", "thinking_level", "includeThoughts", "include_thoughts"); err != nil {
				return err
			}
			budget := (c[0].Exists() && c[0].Num != 0) || (c[1].Exists() && c[1].Num != 0)
			level := strings.ToLower(c[2].String() + c[3].String())
			if budget || (level != "" && level != "none") || c[4].Bool() || c[5].Bool() {
				a.HasReasoning = true
			}
		}
	}
	return nil
}

func (a *Analysis) detectAudioOutput(modalities, audio res) {
	modalities.ForEach(func(_, m res) bool {
		if strings.EqualFold(m.String(), "audio") {
			a.HasAudio = true
			return false
		}
		return true
	})
	if audio.IsObject() {
		a.HasAudio = true
	}
}

// ---- helpers ----

func arrayLen(v res) int64 {
	if !v.IsArray() {
		return 0
	}
	var n int64
	v.ForEach(func(_, _ res) bool { n++; return true })
	return n
}

func isEmptyValue(v res) bool {
	switch {
	case !v.Exists() || v.Type == gjson.Null:
		return true
	case v.Type == gjson.String:
		return v.Str == ""
	case v.IsArray():
		return arrayLen(v) == 0
	}
	return false
}

func isEmptyObject(v res) bool {
	if !v.IsObject() {
		return false
	}
	empty := true
	v.ForEach(func(_, _ res) bool {
		empty = false
		return false
	})
	return empty
}

// TokenEstimator implements a deliberately simple, tokenizer-free estimate:
//
//	tokens ≈ ceil(asciiBytes / ASCIIBytesPerToken + nonASCIIRunes / NonASCIIRunesPerToken)
//
// computed over the whole body, excluding bytes of inline media parts
// (base64 images/audio/files), which upstreams bill separately. It is an
// estimate for budgeting only and must not be reported as a real token count.
type TokenEstimator struct {
	ASCIIBytesPerToken    float64
	NonASCIIRunesPerToken float64
}

func (e TokenEstimator) estimate(body []byte, excludedASCII int64) int64 {
	var ascii, nonASCII int64
	for _, b := range body {
		if b < 0x80 {
			ascii++
		} else if b >= 0xC0 {
			nonASCII++
		}
	}
	ascii -= excludedASCII
	if ascii < 0 {
		ascii = 0
	}
	bpt, rpt := e.ASCIIBytesPerToken, e.NonASCIIRunesPerToken
	if bpt <= 0 {
		bpt = 4
	}
	if rpt <= 0 {
		rpt = 1
	}
	return int64(math.Ceil(float64(ascii)/bpt + float64(nonASCII)/rpt))
}
