# 集成到 sub2api / newapi

可以在进程中调用 Go 包，或部署独立检测服务通过 HTTP 调用。检测不直接修改账号、渠道、价格或路由配置；宿主程序决定如何展示、保存和应用报告。

## 发布前本地接入

模块路径暂定 `github.com/apibang/apibang-llm-check`。发布到不同仓库时替换该前缀。发布前在宿主 Go 模块执行：

```sh
go mod edit -require=github.com/apibang/apibang-llm-check@v0.0.0
go mod edit -replace=github.com/apibang/apibang-llm-check=../apibang-llm-check
go mod tidy
```

`replace` 右侧按宿主模块的相对位置调整。本项目要求 Go 1.25+；不便升级宿主 Go 版本时可使用独立 HTTP 服务。

## 原版 sub2api 接入

原版 sub2api 没有模型真实性检测功能，也没有下文的 `ModelAuthenticityChecker` 接口。接入时可新增管理员检测入口，在后端读取获授权的渠道地址、密钥及映射后的模型 ID，直接调用 `pkg/detector`；完整调用方式见 `examples/embedded`。如果希望独立部署，则调用 HTTP API，示例见 `examples/http-client`。

报告展示与持久化由宿主实现；无需先复制二开版的检测接口或业务代码。`pkg/httpapi` 也可按下文的处理器挂载方式接入现有管理员路由。

## 自维护 sub2api 二开版接口适配

作者的本地二开版已新增 `ModelAuthenticityChecker`，可在该版本的 `internal/service` 中添加以下适配器。此代码依赖二开版新增的请求/结果类型，不可直接用于原版 sub2api；可编译的独立使用示例另见 `examples/embedded`。

```go
package service

import (
    "context"
    "github.com/apibang/apibang-llm-check/pkg/detector"
)

type LLMCheckAdapter struct { Detector *detector.Detector }

func (*LLMCheckAdapter) ProviderName() string { return "llm-check" }

func (a *LLMCheckAdapter) Check(ctx context.Context, in ModelAuthenticityRequest) (ModelAuthenticityResult, error) {
    report, err := a.Detector.Check(ctx, detector.Request{
        BaseURL: in.Endpoint, APIKey: in.APIKey, Model: in.Model,
        Protocol: detector.Protocol(in.Protocol), Mode: detector.Authenticity,
        StrictNative: true,
    })
    if report.Version == "" { return ModelAuthenticityResult{}, err }
    score := 0
    if report.Score != nil { score = *report.Score }
    return ModelAuthenticityResult{
        Score: score, Status: report.Status,
        TestVersion: report.TestVersion, ExternalID: in.RequestID,
        Checks: map[string]any{
            "report": report,
            "score_available": report.Score != nil,
            "identity_verified": false,
        },
    }, err
}
```

在原有依赖注入位置创建并复用 `detector.New(detector.Config{})`，关闭应用时调用 `Close()`。宿主若使用内部 HTTP 上游，显式设定 `AllowPrivate: true`。适配器使用 `in.Model` 作为实际发送的模型 ID，渠道的模型映射应由宿主先完成。

该适配器对应基础 `ModelAuthenticityChecker`，不包含原宿主的账号代理、深度检测及业务持久化扩展。特殊鉴权和代理路由应由宿主网关统一处理，再将已授权的兼容端点交给检测器；不要把 OAuth Cookie 或工作区会话交给公共检测端点。

`unknown` 和 `score_available=false` 必须保留为证据不足，不得强制转成 passed 或写为真实性 0 分。协议分数不应单独触发永久封禁、退款或自动路由切换。

## newapi 管理端集成

newapi 各版本渠道结构和鉴权中间件有所差异，建议从管理员按钮触发后端调用，使用对应渠道/分组的实际 API 地址、可用测试密钥和映射后模型 ID。密钥从后端读取，不返给前端。前端只接收脱敏报告。

若在同一 Go 进程运行，可复用 `pkg/httpapi`。标准库示例：

```go
checker := detector.New(detector.Config{})
handler := httpapi.New(checker, httpapi.Config{MaxConcurrent: 2})
// 在宿主管理员鉴权中间件之后挂载。
mux.Handle("/admin/llm-check/", adminOnly(
    http.StripPrefix("/admin/llm-check", handler),
))
```

请求路径为 `/admin/llm-check/api/v1/check`。使用 Gin 时，可在已鉴权的管理员路由组中通过 `gin.WrapH` 挂载同一 `http.Handler` 并保留/调整前缀。不要使用空令牌把处理器直接暴露给匿名用户。

更独立的方式是调用 `POST /api/v1/check`，参见 `examples/http-client`。独立服务使用 `LLM_CHECK_TOKEN` 鉴权；宿主取消请求应传递到 HTTP 请求 Context。跨网络连接检测服务时使用 HTTPS；反向代理不要记录检测请求体或鉴权头。

## 数据流与存储

浏览器或宿主 → 检测服务 → 指定的上游 API。参考比对只在本机进行，不联网查询指纹提供商。独立服务器不保存报告；需要持久化时由宿主保存 `detector.Result`，避免保存 `detector.Request` 或 HTTP 请求体。`Request` 的 JSON 与格式化输出特意隐藏地址和密钥，因此 HTTP 客户端必须显式构造请求体。

Gemini 原生接入可使用 `detector.Gemini` 或 `detector.Auto`，Base URL 支持根地址或 `/v1beta`。宿主若采用严格验收，传入 `StrictNative: true`，持久化 `native_protocol_status` 和 `verdict_reason`，以区分验收 0 分与指纹不匹配；鉴权或网络错误的 null 分数不应转为 0。
