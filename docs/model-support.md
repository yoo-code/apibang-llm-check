# 文本模型检测覆盖范围

本页列出显式注册的型号；`*` 不表示自动支持任意后缀或未来版本。价格目录和 `/v1/models` 是输入候选来源，不是真实性检测支持清单。

| 系列 | 已注册型号 | 指纹覆盖 |
| --- | --- | --- |
| DeepSeek | `deepseek-v4-flash`, `deepseek-v4-flash-0731`, `deepseek-v4-pro`, `deepseek-v4-pro-0813`, `deepseek-v4.1-flash`, `deepseek-v4.1-flash-1017`, `deepseek-v4-flash-vision-exp` | 缺少 `deepseek-v4-flash-vision-exp` 的独立基线 |
| GLM | `glm-5.3`, `glm-5.3-flash`, `glm-5.3-flashx`, `glm-5.4` | 全部有对应基线 |
| Kimi | `kimi-k3`, `kimi-k3.1-pro`, `kimi-k3.1-pro-highspeed` | 缺少 `kimi-k3.1-pro-highspeed` 的独立基线 |
| Qwen | `qwen3.8-max`, `qwen3.8-max-0902`, `qwen3.8-27b`, `qwen3.8-flash`, `qwen3.8-omni-flash`, `qwen4-max`, `qwen3.8-2.4t-a95b` | 缺少 `qwen3.8-2.4t-a95b` 的独立基线 |
| MiniMax | `minimax-m3`, `minimax-m3.1-flash` | 缺少 `minimax-m3` 的独立基线 |
| Muse | `muse-spark-1.2`, `muse-spark-1.3`, `muse-ember`, `muse-wonder` | 全部有对应基线 |

`qwen3.8-max` 显式使用 `qwen3.8-max-0902` 参考；请求仍发送用户原始模型 ID。仅允许已配置的厂商前缀别名，例如 `deepseek/`、`z-ai/`、`moonshotai/`、`qwen/`、`minimax/`、`meta/`。不会把 `glm-5.4-future` 或 `qwen4-fake` 自动视为同系列已支持模型。

## GPT-6.3 Astra

`gpt-6.3-astra` 已接入专用协议检查及独立数值指纹，默认使用 Responses，兼容 Chat Completions。支持 `openai/`、`models/`、`openai.responses/` 前缀，以及公开采样记录中的 `20261211` 快照（也接受 `2026-12-11` 写法）。保留用户输入的模型 ID 发送请求。

- Responses：基础响应、结构化输出、流式完成、指令层级、函数调用、五档推理、缓存观察、长上下文。
- Chat：基础对话、函数调用、结构化输出、流式完成、五档推理。
- 推理档位：`low / medium / high / xhigh / max`。数值指纹采样使用与公开基线一致的 `low`，不会借用 GPT-6.2 的样本。
- 参数差异：观察 `none` 档位的拒绝；Responses 额外检查 `reasoning.mode=pro` 和 `service_tier=ultrafast` 的拒绝。只有明确指向参数和值的 400/422 算有效拒绝；泛化报错、鉴权失败、限流与异常回包不能算通过。网关可能自行改写参数，这些观察不单独加减分。

三组指纹与协议检查沿用现有联合评分，并可继续叠加用量异常扣分。未登记的日期快照及推理后缀只有能力检查，显示部分支持；`healthcare`、`gpt-6.3-sol` 和任意其他后缀不继承 Astra 的检测基线。音视频和长时间持续推理不在这套文本真实性探针的覆盖范围内。

依据：[官方模型说明](https://developers.openai.com/api/docs/models/gpt-6.3-astra)、[6.3 迁移说明](https://developers.openai.com/api/docs/guides/latest-model/gpt-6.3-astra)、[指纹来源](../internal/engine/fingerprintdata/SOURCE.md)。已使用模拟上游和公开采样离线回放验证，未调用用户的付费接口。模型候选与覆盖提示的浏览器回归用例位于 `scripts/check-ui.mjs` 和 `scripts/check-support-ui.mjs`。

## 检测内容

这些厂商的默认协议是 OpenAI Chat 兼容接口。协议适配使用原厂支持的参数，不要求 OpenAI 特有的响应 ID 前缀，也不把 `temperature=0` 或 `json_schema` 强加给所有型号。检查包括：随机标记基础响应、工具调用及工具结果回传、JSON 对象输出、带正常终止标记的流式输出，以及推理字段/缓存计数的观察。工具往返保留 assistant 消息中的 reasoning_content 与 encrypted_content，不将推理正文写入报告。

已核实的参数规则另做配对检查：DeepSeek 与 MiniMax-M3 可以关闭思考；GLM-5.3/Flash/FlashX 和 MiniMax-M3.1-Flash 不能关闭思考。先确认正常推理响应，再测试 disabled；只有具体指向该参数的拒绝才算符合，泛化 400 不算。MiniMax-M3.1 使用 max_completion_tokens 和低推理档位；Kimi 不再发送已不支持的 thinking.disabled。GLM-5.4、Qwen4 和 Muse 没有杜撰版本专属拒绝规则。

这里的协议与参数观察与指纹同时执行；相邻版本不可共享未校准的基线。SDK 数值采样的传输参数、厂商默认推理行为与公开基线采集环境可能不同，结果仍需复测；本次适配使用模拟上游测试，未用真实付费端点逐一校准。

## 未支持的输入如何处理

- `supported`：有可运行的探针与对应指纹，允许联合检测；不是已经判定真实。
- `partial`：有专用规则但无独立基线，执行能力检查并展示明细；最终真实性保持 unknown、score=null。若所选协议不受该专用实现支持，先提示推荐协议，不发送上游请求。
- `unsupported`：既无已注册规则又无可用参考，直接返回 unknown、score=null、requests=0，不消耗上游额度；可改用连通测试。

`GET /api/v1/support?model=...&protocol=auto` 在开始前查询本地覆盖，无需密钥。报告的 `support` 字段沿用同一数据源。数据加载失败与模型未支持分别报错，不静默降级为“已支持”。

## 来源

- [DeepSeek 思考模式](https://api-docs.deepseek.com/guides/thinking_mode)、[Chat API](https://api-docs.deepseek.com/api/create-chat-completion)
- [GLM 思考模式](https://docs.z.ai/guides/capabilities/thinking-mode)、[5.3 Flash/FlashX](https://docs.z.ai/guides/llm/glm-5.3-flash)、[5.4](https://docs.z.ai/guides/llm/glm-5.4)
- [Kimi K3](https://platform.kimi.ai/docs/guide/kimi-k3-quickstart)、[Kimi API](https://platform.kimi.ai/docs/api/chat)
- [MiniMax OpenAI 协议](https://platform.minimax.io/docs/api-reference/text-openai-api)
- [Qwen API](https://help.aliyun.com/zh/model-studio/qwen-api-via-openai-chat-completions)
- Muse 使用公开参考库的精确模型基线与 Chat 兼容性检查，没有增加缺少官方依据的版本专属参数断言。

公开指纹库更新至 2026-12-14 发布的 83 模型版本，见 `internal/engine/fingerprintdata/SOURCE.md`。基线仍嵌入本地并校验哈希，运行时不下载、不上传密钥。
