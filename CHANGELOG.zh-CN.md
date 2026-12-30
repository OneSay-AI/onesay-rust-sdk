# 更新日志

[English](CHANGELOG.md) | [简体中文](CHANGELOG.zh-CN.md)

## 0.2.2（预览版）

### 变更

- **已提供服务的接口约定协议更新至5–11（`CURRENT_CONTRACT_PROTOCOL = 11`）**。重新生成`generated_spec.rs`与`generated_models.rs`，`SERVED_CONTRACT_PROTOCOLS`更新为`&[5, 6, 7, 8, 9, 10, 11]`并补齐协议9、10和11的摘要（SDK默认`SDK_CONTRACT_PROTOCOL`仍为`5`）；`ListDevices`与`GetDevice`现支持`OneSay-Registry-Digest`协议声明请求头，设备主体操作`GetOwnDeviceConfiguration`不再声明接受`OneSay-Registry-Digest`。
- **`DeviceSummary`新增可选字段`call_setup`与`last_firmware_update`**。声明接口约定协议11的调用方可在`listDevices`与`getDevice`响应中读取`call_setup`与`last_firmware_update`（`Option<BTreeMap<String, JsonValue>>`）。
- **快速入门访客内容同意示例更新为仅按键触发确认**。更新`docs/QUICKSTART.md`与`docs/QUICKSTART.zh-CN.md`，将`grant_visitor_consent`与`withdraw_visitor_consent`严格绑定在访客按键处理函数中：按一次只发一次请求，失败或未收到答复时显示为“未确认”（不显示为拒绝，也不由代码自动重试），仅在撤回请求成功后显示已撤回，`rejoin_secret`始终留在SDK里。

## 0.2.1（预览版）

### 新增

- **设备配对发起、轮询与设备访问令牌换取的类型化方法**。`OneSayControlClient`与`OneSayServerClient`现已提供`create_device_pairing`（`DevicePairingStartRequest`，支持`esp32_device`与`desktop_app`及可选`gateway_host`）、`poll_device_pairing`（`DevicePairingPollRequest`）与`exchange_device_access_token`（`POST /v1/device-access-tokens`）。

### 变更

- **`onesay_sdk::crypto`迁移至经审计的标准密码学与工具crate（最低Rust版本1.88）**。移除`onesay_sdk::crypto`中手写的纯标准库密码学、编码、内存清零、UUID熵源与时间戳解析代码，改用经审计的宽松许可证crate（`sha2`、`hmac`、`zeroize`、`subtle`、`base64`、`hex`、`getrandom`与`time`），完整保留全部既有公开API与`#![forbid(unsafe_code)]`。内存清零（`zeroize_slice`、`zeroize_vec`与HKDF中间缓冲）现由`zeroize`提供抗LLVM死存储消除保障，恒定时间比较改由`subtle::ConstantTimeEq`实现，UUIDv4改由`getrandom`直接读取操作系统CSPRNG。
- **`StdHttpTransport`迁移至`ureq`并默认支持`rustls` HTTPS**。移除手写`std::net::TcpStream` HTTP/1.1回环客户端，改为封装`ureq`（`>= 3.5`，`default-features = false`，默认启用`rustls`特性引入`rustls` + `ring` + `webpki-roots`，随`time`最低Rust版本为1.88）。生产`https://`端点现已开箱可用，无需强制注入自定义`HttpTransport`，同时完整保留既有安全不变量（3xx重定向拒止、流式`max_response_bytes`上限、仅限回环明文`http://`、请求头与userinfo校验、显式`proxy(None)`以及`--no-default-features`纯Rust HTTP模式下对`https://`返回`sdk.tls_transport_required`）。
- **`OneSayMediaKeyController`取代`OneSayE2eeKeyPoller`**。密钥在`Room::connect`之前读取一次（出错则加入失败），之后只在三种情况下重新读取：收到服务端轮换通知（LiveKit数据主题`onesay.e2ee.rotate`，且不带发送方参与者）、收到`RoomEvent::Reconnected`，或在出现E2EE失败状态、订阅到尚未装入密钥的发布者的轨道时自愈。后台读取失败后按1、2、4、8、16秒做一次性退避重试，仍失败则调用一次`failed`；已装密钥保留，房间保持连接。15秒轮询循环、`start` / `stop`、`DEFAULT_E2EE_POLL_INTERVAL`、按`starts_at`定时激活、时钟钩子、HKDF二次派生选项，以及`E2eePollerStats`、`E2eeKeyPollErrorEvent`、`PollErrorCallback`、`UtcClockFn`和`MediaKeysFetcher`均已移除：原始32字节密钥直接交给LiveKit密钥提供器，由它自行派生。`E2eeKeyPollerConfig`改为`MediaKeyControllerConfig`（`with_control`、`with_reader`），`MediaKeySink`不变。请在`RoomEvent::LocalTrackPublished`时调用`on_local_track_published`，让之后发布的本地轨道也使用当前的发送方密钥序号。
- **`LiveKitE2eeKeyProviderProfile`写明密钥派生方式**。新增字段`key_derivation_algorithm`（`onesay_default()`中为`LiveKitKeyDerivationAlgorithm::Hkdf`）对应上游`KeyProviderOptions::key_derivation_algorithm`，需要`livekit` crate `>= 0.7.34`。
- **只加密媒体**。示例以`RoomOptions::e2ee`传入E2EE选项，只加密音视频，与JavaScript SDK一致。上游未弃用的`encryption`字段还会加密数据包，并非每个OneSay参与者都能读取；上游已将`e2ee`标为弃用，因此示例在`#[allow(deprecated)]`中设置它。

### 修复

- **E2EE帧密钥与其他OneSay SDK一致**。`LiveKitE2eeKeyProviderProfile`和示例选用`KeyDerivationAlgorithm::HKDF`，沿用上游默认的棘轮盐值，同一媒体密钥派生出的帧密钥与JavaScript、Swift、Go和C++ SDK相同。此前版本沿用LiveKit原生默认的PBKDF2，在混合E2EE通话中，本SDK与其他SDK无法解密彼此的媒体。本SDK的0.2.1客户端与0.2.0客户端之间同样无法互相解密：同一E2EE通话中的所有Rust参与者需要一起升级。
- **发送方启用失败后会重试**。发送方密钥要等`activate_sender_key_index`成功后才算装好，因此启用失败后，下一次刷新会重新装入并启用，不会跳过。
- **按轮次返回的E2EE媒体密钥现在能正确安装**。从接口协议7起，`getRTCMediaKeys`返回`key_model: "generation"`，发送方和每个接收方都带`current_key`，不再带按纪元划分的`keys`列表。之前SDK只读取`keys`，结果一个密钥也没装，却仍然报告成功。`OneSayMediaKeyController`会安装每个`current_key`（`key_index = key_generation % 16`）；轮次响应中的条目缺少`current_key`时，返回`sdk.rtc_encryption`错误（`resource_state_invalid`），不再静默地什么都不装；接口协议5和6的纪元响应仍可正常使用。

## 0.2.0（预览版）

### 变更

- **设备模式默认使用Agent预设`call`**。`rtc::DEFAULT_DEVICE_AGENT_PROFILE`现为`call`，即所在环境的实时AI Agent，也是OneSay提供的唯一Agent预设。之前的默认值`voice.realtime.v1`不是Agent预设，所以这类通话不会有Agent加入。对于其他预设，服务会在创建任何内容之前拒绝，返回404 `resource_not_found`（`details.resource`为`agent_profile`）。
- **生成的OpenAPI契约与模型更新至接口协议5–8**。重新生成`generated_spec.rs`与`generated_models.rs`，包含已提供服务的接口协议`&[5, 6, 7, 8]`、`getRTCMediaKeys`协议声明支持、已发布的Agent预设错误码与授权，以及基于轮次的`RtcMediaKeysResource`（`key_model`、`current_key`、可选`keys`与`expires_at`）DTO更新。
- **E2EE密钥轮询器空安全处理与`0.2.0` Crate版本标记**。`E2eeKeyPoller`现可安全处理基于轮次的`RtcMediaKeysResource`响应中的可选`keys`列表，导出的`Cargo.toml`已标记`version = "0.2.0"`。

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
