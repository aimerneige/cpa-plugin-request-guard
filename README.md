# cpa-plugin-request-guard

CLIProxyAPI v8 的请求准入（Request Guard）动态库插件。在请求被发送到上游模型之前，按模型、协议、上游格式、调用方等维度匹配策略，对请求体积、系统提示词、消息、工具定义、工具结果、估算 Token 和上游能力进行检查。不符合策略的请求在本地终止，**不会发送给上游**。

- 默认明确拒绝，不做静默改写：不删除工具、不改写系统提示词、不修改消息、工具参数或调用 ID。
- 不修改 CLIProxyAPI 源码，只使用官方插件 ABI（`request.intercept_before` / `request.intercept_after` / `request.complete`）。
- 无数据库、无外部服务、无遥测；日志不包含提示词正文、工具 Schema 或凭证。

## 兼容性

| 项目 | 说明 |
|---|---|
| 宿主 | CLIProxyAPI **v8**（已在 v8.1.17、v8.1.20 上做端到端验证） |
| SDK | `github.com/router-for-me/CLIProxyAPI/v8` v8.1.20 的 `sdk/pluginabi`、`sdk/pluginapi` |
| ABI / RPC schema | C ABI v1；RPC schema 与宿主协商为 `min(宿主, 12)`，最低要求 2（请求终止能力） |
| 平台 | 需要 CGO。官方 Docker 镜像基于 Debian bookworm（glibc 2.36），请用相同或更旧的 glibc 构建 |

> 参考项目 `cpa-plugin-antigravity-coding-filter` 基于 v7.3.2。v8 的差异：模块路径变为 `/v8`；`RequestInterceptRequest` 使用 `SourceFormat`（不是 `FromFormat`）；宿主拒绝 schema 高于自身的插件；元数据的 `Name/Version/Author/GitHubRepository` 均不能为空，否则插件不会注册。

## 构建

```bash
# 纯 Go 策略引擎测试（不需要 C 编译器）
CGO_ENABLED=0 go test ./internal/...

# 本机有 C 工具链时
make build PLUGIN_REPO=https://github.com/<owner>/cpa-plugin-request-guard

# 没有 C 工具链：在 golang:1.26-bookworm 容器内 vet + race 测试 + 构建
make build-linux
# 产物：dist/linux/amd64/request-guard.so
```

文件名就是插件 ID：`request-guard.so` → `plugins.configs.request-guard`。CLIProxyAPI 依次搜索 `plugins/<GOOS>/<GOARCH>-<variant>`、`plugins/<GOOS>/<GOARCH>`、`plugins`。

Docker 部署示例：把 `request-guard.so` 挂载到容器内 `<plugins.dir>/linux/amd64/`，在 `config.yaml` 中加入 `plugins` 段（见 [examples/config.yaml](examples/config.yaml)）。配置文件修改后宿主会热加载并调用 `plugin.reconfigure`。

## 处理流程

```text
客户端请求
  └─ request.intercept_before（凭证选择前）
       解析 JSON → 统计指标 → 匹配规则 → 检查
       · 规则只依赖 前置可知 字段时，在此处直接给出结论
       · 若遇到依赖 to_formats / upstream_models / auth_ids 的规则，推迟到 after
  └─ CLIProxyAPI：模型路由 / Provider / 凭证选择
  └─ request.intercept_after（每次凭证尝试，执行器翻译之前）
       复用同一请求的分析结果（按请求 ID + 请求体哈希缓存）→ 完整匹配 → 检查
  └─ 上游
  └─ request.complete：清理缓存
```

两个阶段看到的都是**客户端协议**的请求体（after 阶段发生在执行器翻译之前），`ToFormat` 给出将要使用的上游协议。

## 支持的协议

| 协议 | 系统指令 | 工具定义 | 工具调用 / 结果 |
|---|---|---|---|
| OpenAI Chat Completions | `messages[].role = system/developer` | `tools[].function`、旧版 `functions` | `tool_calls`、`function_call` / `role: tool/function` |
| OpenAI Responses（含 codex） | `instructions`、`input[].role = system/developer` | `tools[]`（function、内置工具、`mcp`、嵌套 `tools` 分组） | `*_call` / `*_call_output` |
| Anthropic Messages | `system`（字符串或块数组） | `tools[]`（含服务端工具） | `tool_use` / `tool_result`、`*_tool_result` |
| Gemini GenerateContent | `systemInstruction`、`system_instruction` | `tools[].functionDeclarations` / `function_declarations`（**每个声明计 1 个工具**），以及 `googleSearch` 等内置工具 | `functionCall` / `functionResponse` |
| Antigravity / Gemini CLI 包装 | `request.systemInstruction` | `request.tools` | `request.contents` |

所有协议字段都会被识别（与 `SourceFormat` 无关），因此标错协议的请求体也无法藏起系统提示词或工具列表。

JSON 处理使用单遍解析（gjson），不做任何字符串替换。**插件读取的字段如果出现重复键（例如两个 `tools`），请求按非法 JSON 拒绝**：不同解析器对重复键取第一个还是最后一个并不一致，否则插件统计的请求和上游实际收到的请求可能不同。

## 指标

| 指标 | 含义 |
|---|---|
| `request_bytes` | 请求体字节数 |
| `system_bytes` / `system_blocks` | 系统 + developer 指令的序列化字节数 / 块数 |
| `message_count` / `message_bytes` | 非系统消息（Responses 的 input 项、Gemini 的 contents）数量与字节数 |
| `tool_count` | 实际可调用工具数（Gemini 按 functionDeclarations 计数） |
| `tool_schema_bytes` / `max_single_tool_bytes` | 工具定义总字节数 / 单个最大工具字节数 |
| `tool_result_bytes` | 历史工具执行结果字节数 |
| `estimated_input_tokens` | **启发式估算值，不是 tokenizer 结果**：`ceil(ASCII字节/4 + 非ASCII字符/1)`，排除内联图片/音频/文件的 base64 数据。系数可通过 `token_estimate` 调整，错误信息中会注明 "heuristic estimate" |

所有字节数都是请求中原样的序列化 JSON 字节（包含引号与转义）。

## 配置

完整示例见 [examples/config.yaml](examples/config.yaml)。顶层字段：

| 字段 | 默认 | 说明 |
|---|---|---|
| `mode` | `reject` | `reject` 终止违规请求；`observe` 只记录"本应拒绝"的原因，不改变请求 |
| `log` | `violations` | `none` / `violations` / `all`（`all` 为每个请求记录指标，适合 observe 阶段收集分布） |
| `reject_invalid_json` | `true` | JSON 协议请求体不是合法 JSON 对象时返回 400 |
| `on_internal_error` | reject 模式为 `reject`，observe 模式为 `allow` | 插件自身异常时的处理 |
| `after_auth_terminate_scope` | `request` | `credential`：after 阶段拒绝时先尝试下一个凭证（可能是其他上游），都不满足才返回错误 |
| `expose_details` | `true` | 错误响应中是否包含规则名、Profile 名和被拒绝的工具名 |
| `token_estimate` | `{ascii_bytes_per_token: 4, non_ascii_runes_per_token: 1}` | 估算系数 |
| `limits` / `capabilities` / `tools` | 空 | 全局基线，所有 Profile 继承 |
| `callers` | 空 | 调用方分组（见下文） |
| `profiles` | 空 | 命名策略 |
| `rules` | 空 | 有序规则 |

宿主注入的 `enabled`、`priority`、`store` 会被忽略；其他未知顶层键只告警；**嵌套段中的未知键是配置错误**（防止拼写错误导致策略静默失效）。

### 限额语义（`limits`）

`max_request_bytes`、`max_system_bytes`、`max_message_count`、`max_message_bytes`、`max_tools`、`max_tool_schema_bytes`、`max_single_tool_bytes`、`max_tool_result_bytes`、`max_estimated_input_tokens`

- **未配置**：继承全局 `limits`；全局也未配置则不限制。
- **`0`**：显式关闭该限制（Profile 可用 0 关闭全局限制）。要禁止工具，请用 `capabilities.allow_tools: false`。
- **负数**：配置错误。
- **等于限额**：允许；只有 `实际值 > 限额` 才算违规。
- 合并：Profile 中设置的字段逐项覆盖全局值。

### 能力（`capabilities`）

`allow_system_prompt`、`allow_developer_prompt`、`allow_tools`、`allow_streaming`、`allow_images`、`allow_audio`、`allow_files`、`allow_reasoning`。未配置时继承全局，全局也未配置则视为允许。

| 能力 | 检测依据 |
|---|---|
| system / developer | system 角色或 `system`/`instructions`/`systemInstruction`；developer 角色单独由 `allow_developer_prompt` 控制 |
| tools | 存在工具定义，或历史中存在工具调用/结果 |
| streaming | 宿主报告的 `Stream` |
| images / audio / files | `image_url`/`input_image`/`image`；`input_audio`、`modalities: [audio]`；`file`/`input_file`/`document`；Gemini 按 mimeType 区分 |
| reasoning | `reasoning_effort`（非 none）、`reasoning.effort`（非 none）、Anthropic `thinking`（非 disabled）、Gemini `thinkingConfig`、CLIProxyAPI 模型后缀 `model(high)` |

不支持的能力**直接返回错误，不会删掉工具或系统提示词后继续发送**——否则 Codex、Claude Code 等客户端会误以为模型收到了完整指令。

### 工具权限（`tools`）

```yaml
tools:
  deny: ["mcp__codex_apps__finances___*"]   # 命中即拒绝，优先于 allow
  allow: ["*"]                               # 非空时，每个工具都必须命中某个模式
  check_history: false                       # 是否也检查历史中的工具调用名
```

- 模式为 glob：`*` 匹配任意字符（可跨 `/`），`?` 匹配单个字符，`\*` 表示字面量；工具名区分大小写，模型名不区分。
- 合并：**deny 为全局与 Profile 的并集**（Profile 不能解除全局 deny）；Profile 设置了 `allow` 时替换全局 `allow`。
- 第一版采用整请求拒绝（403 `tool_not_allowed`），错误中列出命中的模式与工具名。
- 历史一致性：`check_history` 默认关闭。若开启，客户端在会话中途移除了某个 MCP Server 后，历史里残留的调用会导致该会话一直被拒绝；如需"禁止的工具在任何历史中都不能出现"的严格语义再开启。工具结果的体积始终计入 `tool_result_bytes`。

### 规则（`rules`）

```yaml
rules:
  - name: coding-models
    match:
      models: ["coding-*"]           # 客户端请求的模型名（别名改写前）
      protocols: [responses, anthropic]   # 同 from_formats：客户端协议
      # to_formats: [codex]          # 上游协议（仅 after 阶段可知）
      # upstream_models: ["gpt-*"]   # 别名改写后的上游模型（仅 after 阶段可知）
      # auth_ids: ["codex-*"]        # 选中的凭证 ID（仅 after 阶段可知，尽力而为）
      # stream: true
      # paths: ["/v1/responses"]
      # callers: [agents]            # 调用方分组
      # caller_scopes: ["<64位hex>"]
    profile: coding
  - name: blocked
    match: {models: ["forbidden-*"]}
    deny: true                       # 直接 403 policy_denied
    message: "This model is not available."
```

- **优先级**：按顺序，第一条匹配的规则生效；都不匹配时使用 `default` Profile（未声明则为全允许的空 Profile）。
- **匹配方式**：同一规则内各字段为 AND，字段内列表为 OR；空字段不参与匹配。
- 协议名别名：`chat`/`openai`、`responses`/`openai-response`、`anthropic`/`claude`、`gemini`、`gemini-cli`、`antigravity`、`codex`。
- **把依赖 after 阶段字段的规则放在后面**：before 阶段遇到这类规则（且其他条件都匹配）时，会把整个决策推迟到 after 阶段。
- Profile 可以单独设置 `mode: observe`，用于灰度新策略。

### 调用方身份（`callers`）

插件**不使用客户端可控的 Header 作为权限依据**。CLIProxyAPI 不会把客户端 API Key 传给插件，而是传递不可逆的 `caller_scope = sha256("cli-proxy-api:caller-scope:v1\0" + apiKey)`。生成方式：

```bash
echo "$CLIENT_API_KEY" | go run ./cmd/caller-scope
```

把结果填入 `callers.<组名>`，在规则中用 `match.callers` 引用。

## 错误响应

按客户端协议返回：

```json
// OpenAI Chat / Responses
{"error":{"message":"Tool schema budget exceeded: 659940 bytes, limit 131072 bytes. [request-guard rule=coding-models profile=coding code=tool_schema_limit_exceeded]","type":"invalid_request_error","param":"tools","code":"tool_schema_limit_exceeded"}}
// Anthropic
{"type":"error","error":{"type":"invalid_request_error","message":"Tool schema budget exceeded: ..."}}
// Gemini / Antigravity
{"error":{"code":400,"message":"Tool count exceeded: ...","status":"INVALID_ARGUMENT"}}
```

| 场景 | 错误码 | HTTP |
|---|---|---:|
| 非法 JSON / 重复键 | `invalid_json` | 400 |
| 不支持的能力 | `unsupported_capability`（`param` 指出能力） | 400 |
| 工具数量 / Schema / 单工具 / 工具结果 / 系统 / 消息 / 估算 Token 超限 | `tool_count_limit_exceeded` 等 | 400 |
| 请求体积超限 | `request_too_large` | 413 |
| 工具权限拒绝 | `tool_not_allowed` | 403 |
| 规则拒绝 | `policy_denied` | 403 |
| 插件配置无效 / 内部错误 | `request_guard_misconfigured` / `request_guard_internal_error` | 500 |
| 请求频率（未来功能） | — | 429 |

多项违规时，按严重程度选出主错误决定状态码，其余违规附在 message 中。响应头包含 `X-Request-Guard: rejected`、`X-Request-Guard-Code`、`X-Request-Guard-Rule`、`X-Request-Guard-Profile`，以及 **`X-Should-Retry: false`**（OpenAI / Anthropic 官方 SDK 遵循该头，不会重试本地策略拒绝）。

避免误判为上游故障：插件只返回 4xx（配置错误/内部错误除外），不返回 429/5xx；CLIProxyAPI 将插件终止视为**请求级错误**：不冷却凭证，也不轮换到其他凭证重试（除非设置 `after_auth_terminate_scope: credential`）。

## 运行模式

- **observe**：分析与匹配照常进行，记录本应拒绝的原因（`request would be rejected (observe mode)`），请求原样转发。建议部署初期配合 `log: all` 收集真实分布。
- **reject**：不符合策略的请求在本地终止。
- 未实现通用 Rewrite 模式。

日志示例（经 CLIProxyAPI 的 `host.log` 输出，一个请求的多次凭证尝试只记录一次相同结论）：

```text
[warn ] request-guard: request rejected phase=before_auth rule=coding-models profile=coding codes=tool_count_limit_exceeded,tool_schema_limit_exceeded,tool_not_allowed from=openai-response requested_model=coding-mock stream=false protocol=openai-responses request_bytes=706347 system_bytes=52802 messages=1 message_bytes=104 tools=418 tool_schema_bytes=652522 largest_tool=mcp__codex_apps__google_drive___tool_100(1566) tool_result_bytes=0 est_input_tokens~=176587 blocked_tools=...
```

## 可靠性

- 配置通过 `atomic.Pointer` 整体替换，请求处理无锁读取，热更新安全。
- 热更新时新配置无效：返回错误，**保留旧配置**（宿主同样会恢复旧配置）。
- 首次注册时配置无效：插件**仍然注册**，但对所有请求返回 500 `request_guard_misconfigured`（fail-closed）。若注册失败，宿主会直接跳过插件，导致所有流量不受保护。
- 宿主对插件 RPC 错误是 **fail-open** 的（记录日志后放行）。因此插件内部捕获 panic，并按 `on_internal_error` 决定拒绝或放行，而不是把错误交给宿主。
- 分析缓存按请求 ID 存放，校验请求体哈希（其他插件改写了请求体会重新分析），在 `request.complete` 时清除，另有 TTL 和容量上限。

## 性能

在 3 vCPU 机器上，对 706 KB、418 个工具的 Codex 风格请求：分析约 4–5 ms、约 100 KB 分配；包括解码宿主 RPC 信封（约 950 KB base64）在内的单次 Hook 约 9 ms。after 阶段与重试复用分析结果。小请求为亚毫秒级。

## 已知限制

- **Provider 名称不可用**：宿主不向拦截器提供 Provider 名称，只提供上游协议 `ToFormat`（例如 `codex` 同时对应 codex 与 xai）以及尽力而为的 `selected_auth_id`。因此不提供 `providers` 匹配项，请使用 `to_formats` 或 `auth_ids`。
- **插件执行器路由**：经 ModelRouter 路由到插件执行器的请求，宿主同样调用 after 阶段，`ToFormat` 为插件执行器的格式，但没有凭证选择，`auth_ids` 规则不会命中。
- **Token 估算** 是启发式的，不同模型的 tokenizer 差异可能很大；需要精确限制时请保守设置。
- **字节统计** 为 JSON 序列化字节，含转义；同一内容在不同客户端的序列化形式下数值略有不同。
- **count_tokens** 等接口同样会经过拦截器；如不希望限制，可用 `paths` 规则映射到宽松 Profile。
- 能力检测只覆盖上表列出的字段；新协议字段需要更新插件。
- 重复键检测覆盖插件读取的字段；工具 Schema 内部（插件不解释的部分）的重复键交由上游处理。
- CLIProxyAPI 自身的 `server.max-request-body-bytes` 可作为更外层的硬上限，与本插件互补。

## 测试

```bash
CGO_ENABLED=0 go test ./internal/...       # 单元测试
make bench                                 # 基准测试
make e2e                                   # 构建 .so 并在真实 CLIProxyAPI 容器中端到端测试
CPA_IMAGE=eceasy/cli-proxy-api:v8.1.20 test/e2e/run.sh
```

端到端测试启动一个统计请求次数的 Mock 上游，验证每个被拒绝的请求都没有到达上游，覆盖 OpenAI Chat / Responses / Anthropic / Gemini 的错误格式、调用方身份规则、after 阶段 `to_formats` 规则、重复键拒绝以及热更新到 observe 模式。
