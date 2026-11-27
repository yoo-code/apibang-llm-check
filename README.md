# APIBang LLM Check

独立、可自托管的中转站模型真实性检测工具。Go 检测内核 + 内嵌 Web 页面，可作为 Go 包嵌入项目，也可通过 HTTP API 接入 sub2api、newapi 或其他网关。

检测核心由本项目作者开发，最初用于 APIBang 和作者维护的 sub2api 二开版；本项目将其独立，并参考 APIBang 的 `/detection` 页面实现前端。原版 sub2api 不包含这套模型真实性检测功能。支持 OpenAI Chat Completions、OpenAI Responses 和 Anthropic Messages；不依赖数据库、账号系统或商业服务。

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

页面功能：模型同步、自动选择请求协议、模型检测（协议检查 + 指纹比对）/ 连通测试 / 鹈鹕测试、图片预览、取消、逐项证据、JSON 导出。点击开始检测时，表单（API 地址、API Key、模型 ID、协议、检测项目及服务访问令牌）自动保存到当前浏览器的 localStorage；刷新后恢复，API Key 默认遮罩显示。可通过“清空密钥”删除已保存密钥，或“清除本地配置”删除整份配置。最近 20 次报告仅在页面内存中保留，刷新即清除；导出的报告不含 API 地址或密钥。

模型 ID 支持自定义自动完成：内置从 APIBang 公开价格目录提取的 176 个文本模型 ID，输入时筛选，使用方向键和 Enter 选择；同步上游模型后优先显示当前 API 的候选。目录只是输入建议，不代表当前 API 提供该模型或已有指纹基线。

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

默认是 `authenticity`。旧版 `adaptive`、`protocol`、`fingerprint` 参数兼容映射到统一模型检测，不再提供单独的协议或指纹模式。报告保留 `protocol_status`、`fingerprint_status` 及每项 `category`，便于判断问题来自哪类证据。

协议和指纹均通过才返回 `passed`；有明确不符则为 `failed`，请求错误为 `error`。缺少指纹参考时仍执行协议检查；协议通过也只能返回 `unknown`，不计总分。任一类证据不足时总分为 `null`，已完成的检查明细保留。取消任务、连通测试及鹈鹕测试也不产生总分。`identity_verified` 始终为 `false`。

默认最多 80 次上游请求、整体 9 分钟、单次 60 秒（个别原生复杂探针可延长，但仍受整体截止时间约束）。协议阶段默认最多 6 分钟，为指纹阶段预留 3 分钟；两阶段共享请求次数上限。鹈鹕测试单次绘图最多 180 秒、输出上限 16384 tokens，返回的图片文本最多 1 MiB。服务默认最多同时执行 2 个任务。实际请求消耗上游额度，不估算账单金额。

鹈鹕测试沿用原项目提示词与三种协议适配，支持静态 SVG 和内嵌 PNG/JPEG/GIF/WebP。SVG 经过服务端白名单清理，再由浏览器作为图片加载，不执行模型返回的脚本或加载外部资源。JSON 报告包含清理后的生成图片，不包含上游响应包。不同模型的检测评分不能直接用于跨模型质量排行。

详见 [检测方法与限制](docs/methodology.md)、[隐私与安全边界](SECURITY.md)、[来源及许可证](THIRD_PARTY_NOTICES.md)。私有产品环境采集的行为基线未纳入本项目，只有带来源和 MIT 许可的公开参考资产。

## 开发与验证

```sh
go test -race ./...
go vet ./...
python3 scripts/check-privacy.py
node --check web/app.js
```

测试使用本地模拟上游和公开离线样本，不需要真实密钥，不产生第三方模型调用费用。可选浏览器检查见 [开发说明](docs/development.md)。

本项目代码采用 MIT 许可证；第三方 SDK 与公开参考资产保留各自的许可证和版权声明。当前实现没有自动同步模型目录或基线，更新流程见检测方法文档。
