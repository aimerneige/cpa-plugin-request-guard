#!/usr/bin/env bash
# End-to-end test: loads dist/linux/amd64/request-guard.so into a real
# CLIProxyAPI container in front of a mock OpenAI-compatible upstream and
# checks that rejected requests never reach the upstream.
#
#   make build-linux        # or see README "Build"
#   CPA_IMAGE=eceasy/cli-proxy-api:v8.1.20 test/e2e/run.sh
set -euo pipefail

ROOT="$(cd "$(dirname "$0")/../.." && pwd)"
IMAGE="${CPA_IMAGE:-eceasy/cli-proxy-api:v8.1.17}"
WORK="${E2E_WORK:-$ROOT/test/e2e/.work}"
CPA_PORT="${CPA_PORT:-18317}"
MOCK_PORT="${MOCK_PORT:-18081}"
NAME="request-guard-e2e-$$"
SO="$ROOT/dist/linux/amd64/request-guard.so"

[ -f "$SO" ] || { echo "missing $SO; build the plugin first" >&2; exit 1; }
rm -rf "$WORK" && mkdir -p "$WORK/conf" "$WORK/plugins/linux/amd64" "$WORK/req" "$WORK/auth"
cp "$SO" "$WORK/plugins/linux/amd64/request-guard.so"
python3 "$ROOT/test/e2e/gen_requests.py" "$WORK/req"
(cd "$ROOT" && go build -o "$WORK/mockupstream" ./test/e2e/mockupstream)
SCOPE_B="$(echo client-key-b | (cd "$ROOT" && go run ./cmd/caller-scope))"

write_config() { # $1 = mode
	cat >"$WORK/conf/config.yaml" <<EOF
config-version: 8
server:
  server-id: "00000000-0000-4000-8000-00000000e2e0"
  host: "127.0.0.1"
  port: $CPA_PORT
access:
  api-keys: ["client-key-a", "client-key-b"]
oauth:
  auth-dir: "/work/auth"
api-keys:
  openai-compatibility:
    - name: mock
      base-url: "http://127.0.0.1:$MOCK_PORT/v1"
      keys:
        - api-key: "upstream-key"
      models:
        - {name: "mock-model", alias: "chat-mock"}
        - {name: "mock-model", alias: "coding-mock"}
        - {name: "mock-model", alias: "legacy-mock"}
plugins:
  enabled: true
  dir: "/work/plugins"
  configs:
    request-guard:
      enabled: true
      priority: 1
      mode: $1
      log: all
      tools:
        deny: ["mcp__codex_apps__finances___*", "mcp__codex_apps__health___*"]
      callers:
        trusted-agents: ["$SCOPE_B"]
      profiles:
        default:
          limits: {max_request_bytes: 4194304}
        chat:
          capabilities: {allow_tools: false}
          limits: {max_request_bytes: 262144, max_system_bytes: 16384}
        coding:
          limits: {max_request_bytes: 2097152, max_tools: 64, max_tool_schema_bytes: 131072, max_single_tool_bytes: 16384}
        full-agent:
          limits: {max_request_bytes: 8388608, max_tools: 512, max_tool_schema_bytes: 1048576}
        no-stream:
          capabilities: {allow_streaming: false}
      rules:
        - {name: trusted-agents, match: {callers: [trusted-agents]}, profile: full-agent}
        - {name: restricted-chat, match: {models: ["chat-*"]}, profile: chat}
        - {name: coding-models, match: {models: ["coding-*"]}, profile: coding}
        - {name: legacy-openai-upstream, match: {models: ["legacy-*"], to_formats: [openai]}, profile: no-stream}
EOF
}

cleanup() {
	docker logs "$NAME" >"$WORK/cpa.log" 2>&1 || true
	docker rm -f "$NAME" >/dev/null 2>&1 || true
	[ -n "${MOCK_PID:-}" ] && kill "$MOCK_PID" 2>/dev/null || true
}
trap cleanup EXIT

write_config reject
"$WORK/mockupstream" -addr "127.0.0.1:$MOCK_PORT" >"$WORK/mock.log" 2>&1 &
MOCK_PID=$!
docker run -d --name "$NAME" --network host -u "$(id -u):$(id -g)" -e HOME=/tmp \
	-v "$WORK:/work" "$IMAGE" ./CLIProxyAPI -config /work/conf/config.yaml -local-model >/dev/null

for _ in $(seq 1 60); do
	curl -fsS -o /dev/null -H "Authorization: Bearer client-key-a" "http://127.0.0.1:$CPA_PORT/v1/models" 2>/dev/null && break
	sleep 1
done

hits() { curl -fsS "http://127.0.0.1:$MOCK_PORT/hits"; }
PASS=0
FAIL=0
# check NAME METHOD-PATH KEY BODYFILE WANT_STATUS WANT_SUBSTRING EXTRA_HEADER...
check() {
	local name=$1 path=$2 key=$3 file=$4 want=$5 substr=$6
	shift 6
	local before after status
	before=$(hits)
	status=$(curl -sS -o "$WORK/out.json" -D "$WORK/out.headers" -w '%{http_code}' -X POST \
		-H "Content-Type: application/json" -H "Authorization: Bearer $key" -H "x-api-key: $key" -H "x-goog-api-key: $key" "$@" \
		--data-binary "@$file" "http://127.0.0.1:$CPA_PORT$path")
	after=$(hits)
	local ok=1
	[ "$status" = "$want" ] || ok=0
	grep -q -- "$substr" "$WORK/out.json" || ok=0
	if [ "$want" != 200 ] && [ "$after" != "$before" ]; then ok=0; fi
	if [ "$want" != 200 ] && ! grep -qi '^x-should-retry:[[:space:]]*false' "$WORK/out.headers"; then ok=0; fi
	if [ $ok = 1 ]; then
		PASS=$((PASS + 1))
		printf 'PASS %-46s %s upstream_hits %s->%s\n' "$name" "$status" "$before" "$after"
	else
		FAIL=$((FAIL + 1))
		printf 'FAIL %-46s got %s want %s upstream_hits %s->%s\n' "$name" "$status" "$want" "$before" "$after"
		head -c 600 "$WORK/out.json"
		echo
	fi
	if [ "$want" != 200 ]; then head -c 400 "$WORK/out.json" | sed 's/^/     body: /'; echo; fi
}

R="$WORK/req"
echo "== reject mode ($IMAGE)"
check "chat plain admitted" /v1/chat/completions client-key-a "$R/chat_plain.json" 200 '"ok"'
check "chat profile rejects tools (400)" /v1/chat/completions client-key-a "$R/chat_tools.json" 400 unsupported_capability
check "codex 418 tools denied apps (403, openai)" /v1/responses client-key-a "$R/codex_418.json" 403 tool_not_allowed
check "codex small streaming admitted" /v1/responses client-key-a "$R/codex_small.json" 200 'response'
check "anthropic 418 tools (403, anthropic)" /v1/messages client-key-a "$R/anthropic_418.json" 403 '"permission_error"'
check "gemini 100 declarations > 64 (400, google)" "/v1beta/models/coding-mock:generateContent" client-key-a "$R/gemini_100.json" 400 INVALID_ARGUMENT
check "duplicate tools key (400)" /v1/chat/completions client-key-a "$R/duplicate_tools.json" 400 invalid_json
check "trusted caller full-agent admitted" /v1/responses client-key-b "$R/codex_allowed_300.json" 200 'response'
check "trusted caller still hits global deny" /v1/responses client-key-b "$R/codex_418.json" 403 tool_not_allowed
python3 -c 'import json,sys; d=json.load(open(sys.argv[1])); d["model"]="legacy-mock"; d["stream"]=True; json.dump(d,open(sys.argv[2],"w"))' "$R/chat_plain.json" "$R/legacy_stream.json"
python3 -c 'import json,sys; d=json.load(open(sys.argv[1])); d["model"]="legacy-mock"; json.dump(d,open(sys.argv[2],"w"))' "$R/chat_plain.json" "$R/legacy_plain.json"
check "after-auth to_formats rule: stream rejected" /v1/chat/completions client-key-a "$R/legacy_stream.json" 400 '"param":"stream"'
check "after-auth to_formats rule: non-stream ok" /v1/chat/completions client-key-a "$R/legacy_plain.json" 200 '"ok"'

echo "== hot reload to observe mode"
write_config observe
sleep 6
check "observe: codex 418 forwarded" /v1/responses client-key-a "$R/codex_418.json" 200 'response'

cleanup
trap - EXIT
echo "== plugin log lines"
grep -c 'request-guard' "$WORK/cpa.log" | sed 's/^/request-guard log lines: /'
grep -m1 'would be rejected' "$WORK/cpa.log" | cut -c1-400 || echo "no observe log line found"
grep -m1 'configuration loaded' "$WORK/cpa.log" | cut -c1-300 || true
echo "PASS=$PASS FAIL=$FAIL"
[ "$FAIL" = 0 ]
