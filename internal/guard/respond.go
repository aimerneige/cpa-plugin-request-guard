package guard

import (
	"encoding/json"
	"fmt"
	"net/http"
	"strings"
)

// errorResponse renders a rejection in the client's protocol so SDKs surface
// it as a normal, non-retryable request error.
func errorResponse(cfg *Config, sourceFormat string, d Decision) (int, http.Header, []byte) {
	primary := d.Primary()
	status := primary.Status
	if status < 400 || status > 599 {
		status = http.StatusBadRequest
	}
	message := buildMessage(cfg, d, primary)

	headers := http.Header{}
	headers.Set("Content-Type", "application/json")
	headers.Set("X-Request-Guard", "rejected")
	headers.Set("X-Request-Guard-Code", primary.Code)
	// Honoured by the official OpenAI and Anthropic SDKs: do not retry a local policy rejection.
	headers.Set("X-Should-Retry", "false")
	if cfg == nil || cfg.ExposeDetails {
		if d.Rule != "" {
			headers.Set("X-Request-Guard-Rule", headerSafe(d.Rule))
		}
		if d.Profile != "" {
			headers.Set("X-Request-Guard-Profile", headerSafe(d.Profile))
		}
	}

	var body any
	switch NormalizeFormat(sourceFormat) {
	case FormatClaude:
		body = map[string]any{
			"type": "error",
			"error": map[string]any{
				"type":    anthropicErrorType(status),
				"message": message,
			},
		}
	case FormatGemini, FormatGeminiCLI, FormatAntigravity:
		body = map[string]any{
			"error": map[string]any{
				"code":    status,
				"message": message,
				"status":  googleStatus(status),
			},
		}
	default:
		errObj := map[string]any{
			"message": message,
			"type":    openAIErrorType(status),
			"param":   nil,
			"code":    primary.Code,
		}
		if primary.Param != "" {
			errObj["param"] = primary.Param
		}
		body = map[string]any{"error": errObj}
	}
	raw, err := json.Marshal(body)
	if err != nil {
		raw = []byte(`{"error":{"message":"request rejected by request guard","type":"invalid_request_error","code":"` + primary.Code + `"}}`)
	}
	return status, headers, raw
}

func buildMessage(cfg *Config, d Decision, primary Violation) string {
	if cfg != nil && !cfg.ExposeDetails {
		if primary.PublicMessage != "" {
			return primary.PublicMessage
		}
		return primary.Message
	}
	var b strings.Builder
	b.WriteString(primary.Message)
	others := 0
	for _, v := range d.Violations {
		if v.Code == primary.Code && v.Message == primary.Message {
			continue
		}
		if others == 0 {
			b.WriteString(" Also:")
		}
		others++
		if others > 8 {
			fmt.Fprintf(&b, " (+%d more)", len(d.Violations)-1-8)
			break
		}
		b.WriteString(" ")
		b.WriteString(v.Message)
	}
	b.WriteString(" [request-guard")
	if d.Rule != "" {
		fmt.Fprintf(&b, " rule=%s", d.Rule)
	}
	if d.Profile != "" {
		fmt.Fprintf(&b, " profile=%s", d.Profile)
	}
	fmt.Fprintf(&b, " code=%s]", primary.Code)
	return b.String()
}

func headerSafe(s string) string {
	return strings.Map(func(r rune) rune {
		if r < 0x20 || r > 0x7e {
			return '_'
		}
		return r
	}, s)
}

func openAIErrorType(status int) string {
	switch status {
	case http.StatusForbidden:
		return "permission_error"
	case http.StatusInternalServerError:
		return "server_error"
	}
	return "invalid_request_error"
}

func anthropicErrorType(status int) string {
	switch status {
	case http.StatusForbidden:
		return "permission_error"
	case http.StatusRequestEntityTooLarge:
		return "request_too_large"
	case http.StatusInternalServerError:
		return "api_error"
	}
	return "invalid_request_error"
}

func googleStatus(status int) string {
	switch status {
	case http.StatusForbidden:
		return "PERMISSION_DENIED"
	case http.StatusInternalServerError:
		return "INTERNAL"
	}
	return "INVALID_ARGUMENT"
}
