# APIBang LLM Check · AI 大模型中转站真实性检测

APIBang（域名：`apibang.cc`，官网网址：<https://apibang.cc>）是一个专注于 **AI 大模型中转站排行榜**及**模型真实性检测**的平台，帮助用户了解中转站表现，评估其提供的模型是否真实、可靠。

本项目是 APIBang 平台的重要组成部分，也是独立、可自托管的中转站模型真实性检测工具。通过自动化实际请求、模型响应分析、模型能力验证及模型指纹特征比对，为中转站模型的真实性与可靠性评估提供证据。Go 检测内核 + 内嵌 Web 页面，可作为 Go 包嵌入项目，也可通过 HTTP API 接入 sub2api、newapi 或其他网关。

项目面向 Claude、GPT、Gemini 等主流模型的检测需求，关注最新模型及热门型号，内置模型目录包含 Claude 系列的 `claude-fable-5-2`、`claude-opus-5-5`，GPT 系列的 `gpt-6.3-astra`、`gpt-6.2-astra`、`gpt-6.2-sol`，以及 Gemini 系列的 `gemini-4-carbon`。具体检测能力与指纹基线以[模型覆盖范围](docs/model-support.md)及页面显示为准。结合 APIBang 中转站排行榜与实际检测报告，用户可以从站点表现和模型行为两方面评估中转服务。

检测核心由本项目作者开发，最初用于 APIBang 和作者维护的 sub2api 二开版；本项目将其独立，并参考 APIBang 的 `/detection` 页面实现前端。原版 sub2api 不包含这套模型真实性检测功能。支持 Gemini 原生 generateContent / streamGenerateContent、OpenAI Chat Completions、OpenAI Responses 和 Anthropic Messages；不依赖数据库、账号系统或商业服务。

> 检测得到的是协议与行为证据，不能证明模型权重或供应商身份。`passed` 表示本次特征符合，`unknown` 表示证据不足；连通成功不能认定为真模型。

## 快速开始

需要 Go 1.25+，无需 Node。

```sh
go run ./cmd/llm-check
```

打开 <http://127.0.0.1:8080/detection>，输入 API 地址、API Key 和模型 ID，然后开始检测。也可以先同步模型列表或执行单次连通测试。默认只允许公网 HTTPS 上游。

重启前先在原服务终端按 `Ctrl+C`，等待退出后再运行启动命令。若提示 `address already in use`，说明该地址已有进程监听；停止原服务，或使用 `-listen 127.0.0.1:8081` 换端口，并访问相应端口的页面。程序仅在成功绑定端口后打印 `listening`。

```sh
# 构建单个可执行文件，已包含前端与公开参考库
go build -trimpath -o bin/llm-check ./cmd/llm-check
./bin/llm-check

# 检测本机的 sub2api / newapi，显式允许 HTTP 和私网
./bin/llm-check -allow-private
```

页面功能：模型同步、按模型前缀自动选择请求协议、模型检测（协议检查 + 指纹比对）/ 连通测试 / 鹈鹕测试、图片预览、取消、逐项证据、JSON 导出。点击开始检测时，表单（API 地址、API Key、模型 ID、协议、检测项目及服务访问令牌）自动保存到当前浏览器的 localStorage；刷新后恢复，API Key 默认遮罩显示。可通过“清空密钥”删除已保存密钥，或“清除本地配置”删除整份配置。最近 20 次报告仅在页面内存中保留，刷新即清除；导出的报告不含 API 地址或密钥。

模型 ID 支持自定义自动完成：内置由 APIBang、sub2api 的公开价格目录及本项目指纹参考库合并生成的模型 ID，输入时筛选，使用方向键和 Enter 选择；同步上游模型后优先显示当前 API 的候选。同系列较新版本优先展示。请求协议位于模型 ID 下方：输入或选择 Claude 自动选 Messages，GPT/o 系列选 Responses，Gemini 选原生协议，其他模型选 Chat。之后可手动修改协议；再次改变模型时重新选择推荐协议，刷新恢复时保留上次保存的手动选择。目录只是输入建议，不代表当前 API 提供该模型或已有指纹基线。此列表为构建时内置快照，未启用在线价格同步；更新方法见 [模型目录说明](docs/model-catalog.md)。

## 本地代理与 Fake-IP

如果公网 API 地址报 `upstream address is not permitted`，而浏览器或 APIBang 部署可以访问，请检查本机代理的 DNS 模式。Clash/Mihomo 等代理可能将域名解析成 `198.18.x.x` 或 `198.19.x.x`，这类 Fake-IP 默认被保留地址保护拦截，与 API Key 或模型 ID 无关。

使用可信本地代理时，启用专用兼容选项：

```sh
go run ./cmd/llm-check -allow-fake-ip
# 或构建后使用
./bin/llm-check -allow-fake-ip
# 也可通过环境变量启用
LLM_CHECK_ALLOW_FAKE_IP=true go run ./cmd/llm-check
```

SDK 对应 `detector.Config{AllowFakeIP: true}`。该选项只放行域名解析出的 `198.18.0.0/15` 地址，仍要求 HTTPS、校验证书，仍拦截其他私网/本机地址和直接填写的 Fake-IP；不依赖 `-allow-private`。Docker 可设置同名环境变量，但容器网络本身也必须能连接本地代理分配的 Fake-IP。

域名同时返回公网和受限地址时，检测器会跳过受限地址并尝试允许的公网地址。若所有地址都受限，则返回拦截原因。

## Docker

```sh
export LLM_CHECK_TOKEN="$(openssl rand -hex 32)"
docker compose up --build -d
```

打开同一地址，填写部署时的服务访问令牌。Compose 默认只将端口发布到本机。令牌独立于上游 API Key；`.env.example` 仅为占位模板，Go 程序不会自动读取 `.env`。

外部监听必须设置至少 24 字符的 `LLM_CHECK_TOKEN`：

```sh
./bin/llm-check -listen 0.0.0.0:8080
```

公网访问应由反向代理终止 HTTPS；代理超时需覆盖检测的最长运行时间。`-allow-private` 会放开 HTTP 与私网目标，只适合有访问控制的可信部署。默认不读取系统 HTTP 代理，不跟随重定向。

## 接入 Go 项目

```go
checker := detector.New(detector.Config{})
defer checker.Close()
result, err := checker.Check(ctx, detector.Request{
    BaseURL: endpoint,
    APIKey: apiKey,
    Model: modelID,
    Protocol: detector.Auto,
    Mode: detector.Authenticity,
    StrictNative: true,
})
```

导入路径：`github.com/apibang/apibang-llm-check/pkg/detector`。这是当前项目的模块标识，尚不表示已发布到该 GitHub 地址；正式发布到其他仓库时统一替换 `go.mod` 与 Go import。发布前可在接入方使用本地 `replace`。

- `pkg/detector`：安全默认值、取消、请求预算、模型同步和脱敏结果。
- `pkg/httpapi`：`net/http.Handler`，可挂载在现有管理员鉴权中间件之后。
- `pkg/modelfingerprint`：纯 Go 的实验性指纹采集、归档、校准与评分工具。
- `internal/engine`：从两个项目合并的原生探针与公开数值参考检测器。
- `web`：静态页面，编译时通过 `go:embed` 内嵌。

完整可编译示例见 [Go 嵌入](examples/embedded/main.go) 与 [HTTP 客户端](examples/http-client/main.go)。[集成指南](docs/integration.md) 包含 sub2api 适配器和 newapi 接入方式。[HTTP API](docs/api.md) 说明输入输出与错误语义。

## 检测范围

| 模式 | 行为 | 评分含义 |
| --- | --- | --- |
| `authenticity` | 一次执行协议能力检查与公开指纹比对，合并证据 | 单一总分：协议 40% + 指纹 60% |
| `connectivity` | 一次带随机挑战的流式请求，校验回复与正常结束事件 | 不产生评分 |
| `pelican` | 让模型绘制“鹈鹕骑自行车”，预览生成图片 | 不参与真实性评分 |

连通测试在 Responses、Chat Completions 和 Anthropic Messages 协议下均使用 `stream: true`，支持只接受流式请求的上游；缺少结束事件、流内报错或未返回挑战回复均判为失败。完整模型检测仍保留独立的非流式协议能力检查。

默认是 `authenticity`。Gemini 自动选择原生 `gemini` 协议，Claude 自动选择 `anthropic_messages`，GPT/o 系列使用 Responses。旧版 `adaptive`、`protocol`、`fingerprint` 参数兼容映射到统一模型检测，不再提供单独的协议或指纹模式。报告保留 `protocol_status`、`fingerprint_status` 及每项 `category`，便于判断问题来自哪类证据。

协议和指纹均通过才返回 `passed`；有明确不符则为 `failed`，请求错误为 `error`。已注册规则但缺少指纹参考时仍执行能力检查，真实性保持 `unknown`，不计总分；没有规则或基线的未知 ID 直接返回未支持，不请求上游。任一类证据不足时总分为 `null`，已完成的检查明细保留。取消任务、连通测试及鹈鹕测试也不产生总分。`identity_verified` 始终为 `false`。

默认最多 80 次上游请求、整体 9 分钟、单次 60 秒（个别原生复杂探针可延长，但仍受整体截止时间约束）。协议阶段默认最多 6 分钟，为指纹阶段预留 3 分钟；两阶段共享请求次数上限。鹈鹕测试单次绘图最多 180 秒、输出上限 16384 tokens，返回的图片文本最多 1 MiB。服务默认最多同时执行 2 个任务。实际请求消耗上游额度，不估算账单金额。

鹈鹕测试沿用原项目提示词，并支持 Gemini 原生、Messages、Responses、Chat 四种协议，支持静态 SVG 和内嵌 PNG/JPEG/GIF/WebP。SVG 经过服务端白名单清理，再由浏览器作为图片加载，不执行模型返回的脚本或加载外部资源。JSON 报告包含清理后的生成图片，不包含上游响应包。不同模型的检测评分不能直接用于跨模型质量排行。

详见 [检测方法与限制](docs/methodology.md)、[隐私与安全边界](SECURITY.md)、[来源及许可证](THIRD_PARTY_NOTICES.md)。私有产品环境采集的行为基线未纳入本项目，只有带来源和 MIT 许可的公开参考资产。

## 原生协议与严格验收

页面默认勾选“严格验收：要求原生协议”，该选项随本地表单保存。SDK / HTTP 请求通过 `strict_native: true` 启用（省略时为 false）。严格模式仅影响模型检测，不影响单次连通或绘图测试。

- Gemini 使用 `POST /v1beta/models/{model}:generateContent` 和 `:streamGenerateContent?alt=sse`，API Key 放在 `x-goog-api-key` 请求头。支持根地址、`/v1`、`/v1beta` 和带网关前缀的地址；`/v1` 会转为 `/v1beta`。`google/`、`models/` 前缀在原生调用和指纹匹配时归一化，未知模型后缀不会被当作已有基线。
- Gemini 原生探针检查基础对话、函数调用往返（保留思考签名与调用 ID）、JSON Schema 输出和 SSE 完整性。缓存语义使用两次相同的长前缀请求，检查 `cachedContentTokenCount`；未命中或未暴露缓存字段不会扣分。该观察会消耗额外输入 tokens。
- Gemini 与 Claude 的原生模型检测先发起一次流式原生协议支持检查。响应明确声明协议/端点不支持时，严格模式返回 `failed`、`score=0`、`verdict_reason=native_protocol_required`，其含义是未满足验收要求。普通模式返回 `unknown`，不会自动降级到 Chat。
- 泛化 404、模型不存在、参数错误和无法校验的响应属于 `unknown`；鉴权、限流、网络及服务错误属于 `error`，取消属于 `cancelled`，这些情况 `score=null`。原生支持检查未通过时停止后续检测，并说明指纹未执行。
- 严格模式下 Gemini / Claude 会强制使用原生协议。协议下拉仍可展开；显式选择兼容协议时，页面会关闭严格验收并提示已进入兼容协议诊断，避免控件看起来一直加载。SDK/API 的 strict_native=true 仍会强制原生协议。仅提供兼容协议不直接说明模型造假。

原生支持检查、协议探针和指纹采样共享整体时限与请求次数上限。Gemini 3.8 标准检测通常为 18 次请求，已知 Gemini 4 型号为 20 次（含原生支持、基础能力、版本对照、隐式缓存观察与三组指纹）。3.7 只增加签名对照，不推断未经核实的推理档位规则。数值指纹遇到允许重试的状态可额外请求 1 次；没有参考基线时不发送三组指纹采样。

## 公网网关路径与 403

Gemini 原生 API 使用 `/v1beta/`，不是 `/v1/`。如果后台渠道探测成功、用户 Key 通过公网 API 域名却失败，请检查 Nginx/网关是否只转发了 `/v1/`。应给 `/v1beta/` 配置同样的后端、请求头转发、流式缓冲和超时规则，并验证后平滑重载。

`403` 不一定表示 Key 错误。检测器会区分网关的 `API access only` / `Invalid endpoint` 路径拒绝、一般访问策略拒绝、明确的 Key 校验失败，以及余额/额度问题。网关拒绝仍是检测错误，不能作为模型不真实或不支持原生协议的 0 分依据。

## Gemini 版本差异增强

Gemini 3.8 Flash 及已知 Gemini 4 型号默认增加版本检查，和原生协议、指纹一起给出结论：

| 检查 | Gemini 3.8 Flash | Gemini 4 Carbon / Argon | Gemini 4 Neon / Hydrogen |
| --- | --- | --- | --- |
| 正常推理档位 | low / medium / high | low / medium / high | low / medium / high / xhigh |
| 预期拒绝的档位 | minimal / xhigh | minimal / xhigh | minimal |
| 旧预算兼容 | 不推断 | 单独 thinkingBudget 可用；与 thinkingLevel 同传应拒绝 | 同左 |
| 签名对照 | 正常工具回传后，删除、篡改签名应拒绝 | 同左 | 同左 |
| 显式缓存（可选深度） | 创建、读取、删除 | 预期明确不支持 | 预期明确不支持 |

这些规则按型号和有效日期快照匹配，不套用到任意后缀、cyber 或未来型号。Gemini 3.7 Flash 仅使用 Gemini 3 系列的签名规则。签名负向检查不会使用官方提供的跳过校验占位值；上游返回这类占位值会被标为冲突。

新检查使用 `version_status`（passed / failed / unknown / error / not_applicable），逐项列出合法请求和异常请求的结果。**明确冲突阻止整体通过，证据不足不算通过。** 新规则尚未经过真实端点校准，不赋予额外加减分；发生冲突或无法判断时，汇总分数为 null，避免出现“版本冲突但 100 分”。只有此前的严格原生协议验收失败规则会直接给 0 分。

深度检查默认关闭，页面可勾选，SDK / HTTP 请求使用 `deep_checks: true`。3.8 的缓存创建、读取、删除通常额外 3 次请求；4 系列预期拒绝创建，通常额外 1 次，若意外创建成功仍会删除该资源。创建前预留删除请求预算；删除始终计入请求上限。缓存 TTL 请求设为 60 秒，取消或超时后仍会尝试最多 5 秒的清理。删除失败会写入报告；创建响应丢失或资源名无效时无法可靠删除，依赖请求中的 TTL 限制生命周期，不自动重试创建。只删除本次创建响应返回的资源，不列举或修改既有缓存。

## 更多文本模型与未支持型号

已增加 DeepSeek V4/V4.1、GLM 5.3/5.4、Kimi K3/K3.1、Qwen 3.8/4、MiniMax M3/M3.1 和 Muse 的明确型号适配，包含工具往返、JSON 输出、流式检查、推理行为和缓存观察。指纹库更新至 83 模型版本，包含 GPT-6.3 Astra、GLM-5.4 与 Qwen4-Max。GPT-6.3 Astra 使用独立指纹和专用协议探针，包含五档推理与 Pro / Ultrafast 参数规则观察，详见[检测覆盖范围](docs/model-support.md#gpt-63-astra)。

输入模型 ID 后，页面会查询实际检测覆盖并显示“支持 / 部分支持 / 暂不支持”的原因。未注册且没有指纹基线的 ID 不再发送探针请求（requests=0），可切换到连通测试。MiniMax-M3、Kimi-K3.1-Pro-Highspeed、DeepSeek-V4-Flash-Vision-Exp、Qwen3.8-2.4T-A95B 有能力检查但暂无独立指纹基线，最终真实性不计分、不判通过。

完整型号列表和接口语义见 [模型覆盖范围](docs/model-support.md)。同系列任意后缀不自动继承已有基线；模型候选目录不等于检测支持目录。

## 可选用量异常检测

页面默认开启“用量异常检测”，可随时取消；API / SDK 通过 `usage_audit: true` 启用。它会在模型检查后额外发送 6 次长文本对照请求，并遵守总超时与请求预算。报告展示基础分、扣分和最终分，例如 **100 − 10 = 90**。

重复出现的计数矛盾或等价输入计数不稳定可扣分，默认最多 20 分。内置本地估算，使用短/中/长三档受控英文文本及两段增量检查明显倍率膨胀，无需官方计数接口、额外凭据或中转站支持。满足重复证据与宽容阈值时按“疑似 Token 膨胀”扣 10 分，并显示估算区间与倍率。三档输入呈现稳定固定额外量时，按“疑似固定提示词注入”扣 2 分，与比例膨胀不叠加。正常消息封装、单档偏高、首轮缓存命中或缓存未命中不直接扣分。基础真实性无分数时仍显示用量明细，不凭空生成总分。

详细规则、协议计数差异和独立计数器接口见 [用量异常检测](docs/usage-audit.md)。

## 开发与验证

```sh
go test -race ./...
go vet ./...
python3 scripts/check-privacy.py
node --check web/app.js
```

测试使用本地模拟上游和公开离线样本，不需要真实密钥，不产生第三方模型调用费用。可选浏览器检查见 [开发说明](docs/development.md)。

本项目代码采用 MIT 许可证；第三方 SDK 与公开参考资产保留各自的许可证和版权声明。当前实现没有自动同步模型目录或基线，更新流程见检测方法文档。
