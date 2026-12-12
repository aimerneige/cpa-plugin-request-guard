package guard

import (
	"encoding/base64"
	"encoding/json"
	"errors"
	"strings"
	"unsafe"

	"github.com/tidwall/gjson"
)

// interceptRequest is the subset of pluginapi.RequestInterceptRequest the
// guard needs. Request headers are deliberately not decoded: client headers
// are never trusted for policy decisions.
type interceptRequest struct {
	RequestID      string
	SourceFormat   string
	ToFormat       string
	Model          string
	RequestedModel string
	Stream         bool
	Body           []byte
	CallerScope    string
	RequestPath    string
	AuthID         string
	MetaCaller     string
	MetaRequested  string
}

var errBadInterceptRequest = errors.New("malformed interceptor request")

// decodeInterceptRequest reads the host's JSON-encoded RequestInterceptRequest
// in a single pass and base64-decodes Body directly, which is several times
// faster than encoding/json for multi-megabyte bodies. Key matching is
// case-insensitive, like encoding/json.
func decodeInterceptRequest(raw []byte) (interceptRequest, error) {
	var out interceptRequest
	if len(raw) == 0 {
		return out, errBadInterceptRequest
	}
	root := gjson.Parse(unsafe.String(&raw[0], len(raw)))
	if !root.IsObject() {
		return out, errBadInterceptRequest
	}
	var err error
	root.ForEach(func(k, v gjson.Result) bool {
		switch strings.ToLower(k.Str) {
		case "requestid":
			out.RequestID = strings.Clone(v.String())
		case "sourceformat":
			out.SourceFormat = strings.Clone(v.String())
		case "toformat":
			out.ToFormat = strings.Clone(v.String())
		case "model":
			out.Model = strings.Clone(v.String())
		case "requestedmodel":
			out.RequestedModel = strings.Clone(v.String())
		case "stream":
			out.Stream = v.Bool()
		case "callerscope":
			out.CallerScope = strings.Clone(v.String())
		case "body":
			switch v.Type {
			case gjson.Null:
			case gjson.String:
				enc := v.Str
				buf := make([]byte, base64.StdEncoding.DecodedLen(len(enc)))
				n, errDecode := base64.StdEncoding.Decode(buf, unsafe.Slice(unsafe.StringData(enc), len(enc)))
				if errDecode != nil {
					err = errDecode
					return false
				}
				out.Body = buf[:n]
			default:
				err = errBadInterceptRequest
				return false
			}
		case "metadata":
			if !v.IsObject() {
				return true
			}
			v.ForEach(func(mk, mv gjson.Result) bool {
				if mv.Type != gjson.String {
					return true
				}
				switch mk.Str {
				case "request_path":
					out.RequestPath = strings.Clone(mv.Str)
				case "selected_auth_id":
					out.AuthID = strings.Clone(mv.Str)
				case "caller_scope":
					out.MetaCaller = strings.Clone(mv.Str)
				case "requested_model":
					out.MetaRequested = strings.Clone(mv.Str)
				}
				return true
			})
		}
		return true
	})
	if err != nil {
		return interceptRequest{}, err
	}
	return out, nil
}

// decodeInterceptRequestStd is the reference decoder used by tests.
func decodeInterceptRequestStd(raw []byte) (interceptRequest, error) {
	var req struct {
		RequestID, SourceFormat, ToFormat, Model, RequestedModel, CallerScope string
		Stream                                                                bool
		Body                                                                  []byte
		Metadata                                                              map[string]any
	}
	if err := json.Unmarshal(raw, &req); err != nil {
		return interceptRequest{}, err
	}
	out := interceptRequest{
		RequestID: req.RequestID, SourceFormat: req.SourceFormat, ToFormat: req.ToFormat, Model: req.Model,
		RequestedModel: req.RequestedModel, Stream: req.Stream, Body: req.Body, CallerScope: req.CallerScope,
	}
	out.RequestPath = metaString(req.Metadata, "request_path")
	out.AuthID = metaString(req.Metadata, "selected_auth_id")
	out.MetaCaller = metaString(req.Metadata, "caller_scope")
	out.MetaRequested = metaString(req.Metadata, "requested_model")
	return out, nil
}
