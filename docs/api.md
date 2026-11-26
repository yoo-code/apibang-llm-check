# HTTP API v1

请求和响应使用 JSON。除 `/healthz`、`GET /api/v1/meta` 外，配置了服务令牌的部署要求 `Authorization: Bearer <LLM_CHECK_TOKEN>`。访问令牌与请求体中的上游 `api_key` 相互独立。

## POST /api/v1/check

```json
{
  "base_url": "https://api.example.com/v1",
  "api_key": "YOUR_UPSTREAM_KEY",
  "model": "YOUR_MODEL_ID",
  "protocol": "auto",
  "mode": "authenticity"
}
```

`protocol`：`auto`（默认）、`openai_chat`、`openai_responses`、`anthropic_messages`。自动选择：Claude 用 Messages，GPT/o 系列用 Responses，其他用 Chat；兼容网关可手动覆盖。

`mode`：`authenticity`（默认，协议检查与指纹比对一起执行）、`connectivity`、`pelican`。旧版 `adaptive`、`protocol`、`fingerprint` 均兼容映射到 `authenticity`，响应返回规范化后的模式。

示例报告（协议通过，模型未收录；省略检查明细）：

```json
{
  "version": "0.2.0",
  "model": "YOUR_MODEL_ID",
  "protocol": "openai_chat",
  "mode": "authenticity",
  "status": "unknown",
  "score": null,
  "identity_verified": false,
  "scope": "protocol_and_fingerprint",
  "protocol_status": "passed",
  "fingerprint_status": "unknown",
  "identity_status": "unsupported",
  "test_version": "combined-v1/native-go-v33/general-fingerprint-v2",
  "started_at": "2026-01-01T00:00:00Z",
  "duration_ms": 350,
  "requests": 4,
  "checks": []
}
```

`checks` 的每项包含 `category`（`protocol`、`fingerprint`、`connectivity`、`visual`）、`name`、`status`、`duration_ms`、`description`、可选 `details`。详情只允许内部产生的数字、布尔值及公开参考模型名称，不包含上游原始内容、签名、地址或密钥。

`numeric_fingerprint` 对应“模型指纹比对”，汇总前三组指纹采样的结果，不另外采样。`details.reason` 区分 `reference_missing`（模型 ID 未匹配到基线）、`insufficient_valid_samples`（有效样本不足三组）、`ambiguous_match`（候选区分度或样本一致性不足）、`sampling_error`（采样或分析失败）、`comparison_skipped`（取消、超时或请求预算耗尽）。前三种状态为 `unknown`，不会被显示为接口不支持。匹配与不匹配分别为 `pass` / `fail`。

| 字段 | 语义 |
| --- | --- |
| `status=passed` | 本次探针特征符合；仍非身份认证 |
| `status=failed` | 检查特征不符；不直接断言造假 |
| `status=unknown` | 参考缺失、证据不完整或区分度不足 |
| `status=error` | 上游请求、响应验证或运行预算错误 |
| `status=cancelled` | 请求上下文被取消 |
| `score` | 0–100 的探针评分；不适用时 `null` |
| `scope` | `protocol_and_fingerprint`、`connectivity` 或 `visual` |
| `protocol_status` / `fingerprint_status` | 同一次模型检测中两类证据的状态，明细统一放在 `checks` 中 |
| `identity_status` | 指纹可能返回 `matched`、`mismatched`、`inconclusive`、`unsupported`；连通和绘图为 `unverified` |

模型检测只有两类证据都通过才通过；任一明确不符为 failed，任一执行错误为 error，其余为 unknown。总分按协议 40% + 指纹 60% 合成；任一证据不完整或无法判定时总分为 null，不能把缺失部分的权重补给另一项。

`mode=pelican` 使用原提示词 `Generate an SVG of a pelican riding a bicycle. Reply with the SVG code only.`，成功时返回 `scope=visual`、`status=passed`、`score=null` 和 `output`。`output` 是白名单清理后的静态 SVG 或内嵌栅格 data URL，最多 1 MiB，不包含上游响应包。无法生成有效预览时返回 error，不计真实性分。集成方应以图片方式渲染，禁止将其直接插入 HTML DOM。

HTTP 200 表示生成了报告，请检查其中的 `status`。即使模型请求失败，部分探针报告仍会返回。输入无效为 400；鉴权失败 401；跨站请求 403；服务繁忙 429（带 `Retry-After`）；模型列表上游失败 502。客户端断开后取消上下游请求，不建立后台任务，也不保存报告。

报告最长等待时间默认为 9 分钟，HTTP 客户端和反向代理的超时应更长。可用服务启动参数缩短预算。

## POST /api/v1/models

使用相同的 `base_url`、`api_key`、`protocol`，`model` 可省略。调用 `/v1/models`，返回 `{"models":["model-a","model-b"]}`。最多返回 2000 个去重模型 ID，响应上限 2 MiB；不支持分页遍历。上游不提供此接口时，可手动填写模型 ID。

## GET /api/v1/meta

返回 `{"version":"0.2.0","auth_required":false}`，供页面判断是否需要服务令牌。无敏感信息。

## GET /healthz

仅独立服务器提供，返回 `ok`；不请求上游。
