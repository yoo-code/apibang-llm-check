# HTTP API v1

请求和响应使用 JSON。除 `/healthz`、`GET /api/v1/meta`、`GET /api/v1/support` 外，配置了服务令牌的部署要求 `Authorization: Bearer <LLM_CHECK_TOKEN>`。访问令牌与请求体中的上游 `api_key` 相互独立。

## POST /api/v1/check

```json
{
  "base_url": "https://api.example.com/v1",
  "api_key": "YOUR_UPSTREAM_KEY",
  "model": "YOUR_MODEL_ID",
  "protocol": "auto",
  "mode": "authenticity",
  "strict_native": true,
  "deep_checks": false,
  "usage_audit": true
}
```

`protocol`：`auto`（默认）、`openai_chat`、`openai_responses`、`anthropic_messages`、`gemini`。自动选择：Gemini 用原生 generateContent / streamGenerateContent，Claude 用 Messages，GPT/o 系列用 Responses，其他用 Chat。`strict_native=true` 时，Gemini / Claude 的模型检测强制使用各自原生协议；关闭严格模式后可手动选择兼容协议。

`mode`：`authenticity`（默认，协议检查与指纹比对一起执行）、`connectivity`、`pelican`。旧版 `adaptive`、`protocol`、`fingerprint` 均兼容映射到 `authenticity`，响应返回规范化后的模式。

示例报告（未注册模型 ID，没有规则或参考；省略检查明细）：

```json
{
  "version": "0.8.0",
  "model": "YOUR_MODEL_ID",
  "protocol": "openai_chat",
  "mode": "authenticity",
  "status": "unknown",
  "score": null,
  "identity_verified": false,
  "scope": "unsupported",
  "protocol_status": "not_checked",
  "fingerprint_status": "unknown",
  "identity_status": "unsupported",
  "test_version": "coverage-v1",
  "verdict_reason": "model_not_supported",
  "started_at": "2026-01-01T00:00:00Z",
  "duration_ms": 0,
  "requests": 0,
  "checks": []
}
```

`checks` 的每项包含 `category`（`protocol`、`fingerprint`、`connectivity`、`visual`、`coverage`、`usage`）、`name`、`status`、`duration_ms`、`description`、可选 `details`。详情只允许内部产生的数字、布尔值及公开参考模型名称，不包含上游原始内容、签名、地址或密钥。

`numeric_fingerprint` 对应“模型指纹比对”，汇总前三组指纹采样的结果，不另外采样。`details.reason` 区分 `reference_missing`（模型 ID 未匹配到基线）、`insufficient_valid_samples`（有效样本不足三组）、`ambiguous_match`（候选区分度或样本一致性不足）、`sampling_error`（采样或分析失败）、`comparison_skipped`（取消、超时或请求预算耗尽）。前三种状态为 `unknown`，不会被显示为接口不支持。匹配与不匹配分别为 `pass` / `fail`。

| 字段 | 语义 |
| --- | --- |
| `status=passed` | 本次探针特征符合；仍非身份认证 |
| `status=failed` | 检查特征不符；不直接断言造假 |
| `status=unknown` | 参考缺失、证据不完整或区分度不足 |
| `status=error` | 上游请求、响应验证或运行预算错误 |
| `status=cancelled` | 请求上下文被取消 |
| `score` | 0–100 的探针评分；不适用时 `null` |
| `scope` | `protocol_and_fingerprint`、`connectivity`、`visual` 或 `unsupported` |
| `protocol_status` / `fingerprint_status` | 同一次模型检测中两类证据的状态，明细统一放在 `checks` 中 |
| `identity_status` | 指纹可能返回 `matched`、`mismatched`、`inconclusive`、`unsupported`；连通和绘图为 `unverified` |

模型检测只有两类证据都通过才通过；任一明确不符为 failed，任一执行错误为 error，其余为 unknown。总分按协议 40% + 指纹 60% 合成；任一证据不完整或无法判定时总分为 null，不能把缺失部分的权重补给另一项。严格验收确认原生协议不支持时另行返回 0，详见下文。

`mode=pelican` 使用原提示词 `Generate an SVG of a pelican riding a bicycle. Reply with the SVG code only.`，成功时返回 `scope=visual`、`status=passed`、`score=null` 和 `output`。`output` 是白名单清理后的静态 SVG 或内嵌栅格 data URL，最多 1 MiB，不包含上游响应包。无法生成有效预览时返回 error，不计真实性分。集成方应以图片方式渲染，禁止将其直接插入 HTML DOM。

HTTP 200 表示生成了报告，请检查其中的 `status`。即使模型请求失败，部分探针报告仍会返回。输入无效为 400；鉴权失败 401；跨站请求 403；服务繁忙 429（带 `Retry-After`）；模型列表上游失败 502。客户端断开后取消上下游请求，不建立后台任务，也不保存报告。

报告最长等待时间默认为 9 分钟，HTTP 客户端和反向代理的超时应更长。可用服务启动参数缩短预算。

## 原生协议验收字段

`strict_native` 为布尔值，SDK / HTTP API 默认 false，页面默认 true，仅 `mode=authenticity` 生效。Gemini 原生使用 `x-goog-api-key` 请求头；Messages 使用 `x-api-key`，不将凭据放入 URL。Gemini 路径由 API Base URL 与模型 ID 构造，根地址及 `/v1` 转为 `/v1beta`；已有 `/v1beta` 或 `/v1alpha` 保留版本与网关前缀。

| 字段 | 语义 |
| --- | --- |
| `native_protocol` | 对应模型的原生协议：`gemini` / `anthropic_messages` |
| `native_protocol_status` | `supported`、`unsupported`、`unknown`、`error`，或手动兼容协议时的 `not_checked` |
| `native_protocol_reason` | 脱敏原因码，例如 `native_protocol_unsupported`、`endpoint_or_model_not_found`、`authentication_failed`、`gateway_endpoint_blocked`、`access_denied`、`billing_restricted`、`rate_limited`、`timeout` |
| `verdict_reason` | `native_protocol_required` 表示明确不支持原生协议，未满足严格验收要求 |

严格模式下，只有结构化响应明确表示协议/端点未实现时返回 `score=0`。泛化 404、模型/参数错误不触发这个规则；它们返回 unknown / null。401/403、429、5xx 和网络/超时错误返回 error / null。原生协议无法确认时不继续能力探测或指纹采样。成功后仍须协议检查与指纹比对均通过才能通过检测。

`gemini_cache_semantics` 为 `scored=false` 的观察项。重复前缀未命中缓存或未返回缓存计数时，显示 unavailable 及具体说明，不扣总分，也不代表原生协议不支持。

## Gemini 版本检查与深度选项

`deep_checks` 为布尔值，默认 false；仅原生 Gemini 模型检测中的已知 3.8 / 4 型号使用。开启后尝试显式缓存创建：3.8 应能创建、读取并清理；4 系列应明确拒绝创建。60 秒 TTL、创建前预留删除预算、取消后的清理均在服务端处理。请求总数仍受 MaxRequests 限制；清理可在取消后延续最多 5 秒。

`version_status` 表示版本证据结论：`passed` / `failed` / `unknown` / `error` / `not_applicable`。`gemini_thinking_levels`、`gemini_thinking_validation`、`gemini_signature_validation`、`gemini_budget_compatibility` 和 `gemini_explicit_cache` 都在 `checks` 中，category 仍为 protocol。

版本项 `details.version_assessment` 使用 `matched` / `conflict` / `inconclusive`；对照字段如 `level_minimal`、`signature_removed`、`signature_tampered` 使用 `accepted` / `rejected` / `inconclusive`。`positive_control=not_confirmed` 表示合法对照尚未确认，负向请求未执行。`cleanup_succeeded` 记录实际临时缓存删除结果。字段均为本地枚举或数字/布尔值，不导出签名、缓存资源名、原始错误或模型输出。

版本项不分配未经校准的数值权重（scored=false），但明确冲突会使整体 failed；无法判断会阻止通过。版本状态为 failed / unknown / error 时，总分为 null，不用协议或指纹的高分掩盖冲突。鉴权、限流、网络异常返回 error；泛化 400、缺少参数细节或响应不可校验只算 inconclusive，不能当作预期拒绝。原生协议严格验收的明确不支持判 0 分规则保持适用。

## 用量异常检测

`usage_audit: true` 为可选开关，页面默认勾选，SDK / HTTP API 省略时为 false，仅 authenticity 模式生效。正常完成模型检查后发送 6 次受控请求；原生支持门槛未通过、前序请求错误或剩余预算不足时跳过。详见 [计数与扣分规则](usage-audit.md)。

结果新增 `base_score`、`usage_deduction` 及可选 `usage_audit`。`score=max(0,base_score-usage_deduction)`；base_score 为 null 时，score 仍为 null。`usage_audit` 包含 version、status（anomaly / no_anomaly_observed / inconclusive / skipped）、usage_source、deduction、max_deduction、requests、duration_ms、samples 和 findings。`requests` 为本次额外请求数，顶层 requests 包含它们。

每项 finding 有固定 code、status、实际 points、说明和采样名。samples 仅包含合成请求的输入字节数、归一化用量及状态，可选 baseline_min_tokens / baseline_max_tokens 来自独立计数器；没有原始请求、密钥、地址或模型输出。默认每轮均有 `local_estimate`（method / words / min_tokens / max_tokens）；`estimation_method=controlled-english-range-v1`，`input_growth` 为短到中、中到长的估算和报告增量。`estimated_input_inflation` 的 finding status 为 `suspected`，满足重复证据及容差时扣 10 分，与计量矛盾和独立计数超额不重复扣分。`estimated_fixed_injection` 同样标记 suspected，用于各档增量正常但存在稳定固定额外量的情况，扣 2 分；finding 的 `estimated_extra_min_tokens` / `estimated_extra_max_tokens` 为额外量范围。固定注入与比例膨胀、已记录的计量矛盾不重复扣分。无需配置官方计数服务。用量计数缺失不等于 0，缓存字段在 OpenAI/Gemini 下不重复加到 input。

用量检测的访问错误、超时或缺失字段本身不扣分，也不删除已完成的基础证据。顶层 status 仍表示模型检测结论；消费方还应检查 usage_audit.status，页面会并列显示“特征符合 · 用量异常”。报告 category=usage 的项目汇总了相同 findings，不可再次把它们按 points 加入扣分。

## POST /api/v1/models

使用相同的 `base_url`、`api_key`、`protocol`，`model` 可省略。选择 `gemini` 时调用原生 `/v1beta/models` 并保留支持 `generateContent` 的模型；其他协议调用 `/v1/models`，返回 `{"models":["model-a","model-b"]}`。最多返回 2000 个去重模型 ID，响应上限 2 MiB；不支持分页遍历。上游不提供此接口时，可手动填写模型 ID。

## GET /api/v1/support

`GET /api/v1/support?model=qwen4-max&protocol=auto` 查询本地覆盖，无需 API Key 或服务令牌，不访问上游。响应包括 `level`（supported / partial / unsupported）、`profile`、`reference_model`、`recommended_protocol`、`protocol_supported`、`reason` 和 `description`。该结果也放入检测报告的 `support` 字段。

未知 ID 没有规则或基线时，`POST /api/v1/check` 返回 `status=unknown`、`identity_status=unsupported`、`score=null`、`requests=0`、`scope=unsupported`、`verdict_reason=model_not_supported`。有专用规则却没有独立参考时仍执行能力检查，最终真实性为 unknown / null，reason 为 reference_missing。协议未被专用实现支持时，不发送上游请求，返回 profile_protocol_not_supported 并给出推荐协议。连通测试和鹈鹕测试不受真实性覆盖限制。

## GET /api/v1/meta

返回 `{"version":"0.8.0","auth_required":false}`，供页面判断是否需要服务令牌。无敏感信息。

## GET /healthz

仅独立服务器提供，返回 `ok`；不请求上游。
