# 更新日志

[English](CHANGELOG.md) | [简体中文](CHANGELOG.zh-CN.md)

## 0.2.0（预览版）

### 变更

- **设备模式默认使用Agent预设`call`**。`rtc::DEFAULT_DEVICE_AGENT_PROFILE`现为`call`，即所在环境的实时AI Agent，也是OneSay提供的唯一Agent预设。之前的默认值`voice.realtime.v1`不是Agent预设，所以这类通话不会有Agent加入。对于其他预设，服务会在创建任何内容之前拒绝，返回404 `resource_not_found`（`details.resource`为`agent_profile`）。
- **生成的OpenAPI契约与模型更新至接口协议5–8**。重新生成`generated_spec.rs`与`generated_models.rs`，包含已提供服务的接口协议`&[5, 6, 7, 8]`、`getRTCMediaKeys`协议声明支持、已发布的Agent预设错误码与授权，以及基于代次的`RtcMediaKeysResource`（`key_model`、`current_key`、可选`keys`与`expires_at`）DTO更新。
- **E2EE密钥轮询器空安全处理与`0.2.0` Crate版本标记**。`E2eeKeyPoller`现可安全处理基于代次的`RtcMediaKeysResource`响应中的可选`keys`列表，导出的`Cargo.toml`已标记`version = "0.2.0"`。

## 0.1.0（预览版）

OneSay Rust SDK（`onesay-sdk`，`OneSay-AI/onesay-rust-sdk`）首个预览版本。0.x期间API可能变化。

### 新增

- **零外部依赖核心库（`onesay-sdk`，Rust 2021，`#![forbid(unsafe_code)]`）：** 纯标准库实现RFC 6234 SHA-256、RFC 2104 HMAC-SHA256、RFC 5869 HKDF-SHA256、恒定时间字节比较、RFC 4648 Base64、内存清零以及有界HTTP/1.1回环传输（`StdHttpTransport`），并提供可插拔`HttpTransport` trait以接入生产TLS客户端（如`reqwest`、`hyper`或`ureq`）。
- **`onesay_sdk::control`：** 确定性OpenAPI生成的操作描述、`OneSayEnvironment`（`production`、`custom`）、协议注册摘要、标准错误码与强类型JSON模型；线程安全的`OneSayControlClient`（构造及每次`TokenProvider`调用强制拒绝`osp_*`密钥）与后端`OneSayServerClient`；规范JSON与同意SHA-256摘要工具、`AuthorityRevision`、`Idempotency-Key`校验、RFC 8628硬件伴侣二维码配对工具，以及支持多密钥轮换与时间窗口防重放的Standard Webhooks HMAC-SHA256验签。
- **`onesay_sdk::rtc`：** 线程安全`OneSayTokenSource`（访客内存`rejoin_secret`轮换与`clear_secrets()`清零、已认证HTTP 202 `:ready-<n>`轮询与255字节预检、设备零`OneSay-Registry-Digest`模式）、单调`(state, epoch)`状态机`OneSayConsentStateMachine`与`OneSayConsentObserver`、先暂存未来纪元再激活当前纪元且在瞬态HTTP/429下保留密钥的可选15秒`OneSayE2eeKeyPoller`、断线后诊断`fetch_call_end_reason`，以及面向未修改上游`livekit::Room::connect`的透明组合辅助函数`connect_with_token_source`与`connect_with_token_source_async`。
- **示例：** 可离线运行的`examples/voice_agent_quickstart.rs`，演示`OneSayTokenSource`、透明上游`livekit::Room::connect`接入、单调访客同意状态机与RFC 8628硬件配对。

### 已知限制

- 内置零依赖`StdHttpTransport`仅支持回环HTTP（`127.0.0.1`、`localhost`、`[::1]`）；生产HTTPS请求需通过`OneSayClientConfig::with_transport`注入支持TLS的`HttpTransport`实现（如封装`reqwest`、`hyper`或`ureq`）。
- 实时WebRTC音视频连接需在消费方应用的`Cargo.toml`中直接添加未修改上游`livekit` crate（`https://github.com/livekit/rust-sdks`）。
- 本crate不包含旧版非LiveKit的Task WebSocket二进制听写通道。
