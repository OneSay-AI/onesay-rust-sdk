<picture><source media="(prefers-color-scheme: dark) and (max-width: 600px)" srcset="assets/banner-dark-640.png"><source media="(prefers-color-scheme: light) and (max-width: 600px)" srcset="assets/banner-light-640.png"><source media="(prefers-color-scheme: dark)" srcset="assets/banner-dark-1280.png"><img alt="OneSay Rust SDK：面向Rust服务与原生应用的实时语音和中枢API" src="assets/banner-light-1280.png" width="100%"></picture>

# OneSay Rust SDK

为Rust后端服务、机器人节点与原生客户端接入OneSay实时语音、AI Agent通话、中枢API管理、RFC 8628硬件伴侣配对与Standard Webhooks HMAC-SHA256验签：基于OpenAPI确定性生成契约模型、内置`ureq` + `rustls` HTTPS传输、`#![forbid(unsafe_code)]`，并直接通过`OneSayTokenSource`与未修改上游[`livekit/rust-sdks`](https://github.com/livekit/rust-sdks)（`livekit::Room::connect`）透明组合。

**预览版** · Rust 2021（MSRV 1.88） · 内置`ureq` + `rustls` HTTPS · `#![forbid(unsafe_code)]` · [English](README.md) | [简体中文](README.zh-CN.md)

> 预览期间API可能变化。

## 功能

| 能力 | 说明 |
| --- | --- |
| 极简安全核心与开箱即用HTTPS | `onesay-sdk`开启`#![forbid(unsafe_code)]`，采用经审计的标准密码学与工具crate（`sha2`、`hmac`、`zeroize`、`subtle`、`base64`、`hex`、`getrandom`、`time`），内置基于`ureq`的有界HTTP/HTTPS传输（默认启用`rustls`，零Tokio运行时）及可插拔`HttpTransport` trait |
| 严格的客户端/服务端凭据隔离 | `OneSayControlClient`在构造时与每次`TokenProvider`调用时均强制拒绝`osp_*`服务端密钥；`OneSayServerClient`专用于受信任后端携带`osp_*`密钥调用 |
| LiveKit `TokenSource`透明组合 | `OneSayTokenSource`、`connect_with_token_source`与`connect_with_token_source_async`将自动清零的加入凭据直接传入未修改上游`livekit::Room::connect`，不封装也不隐藏`livekit::Room` |
| 三种加入前准入模式 | 支持访客通话链接（`POST /v1/agent-calls/join`，内存态`rejoin_secret`轮换与`clear_secrets()`清零）、已认证房间准入（`POST /v1/rtc/connections`，HTTP 202 `:ready-<n>`轮询与255字节预检）以及设备发起通话（`POST /v1/devices/{device_id}/agent-calls`） |
| 访客内容同意 | 线程安全的单调`(state, epoch)`状态机`OneSayConsentStateMachine`、非侵入式`OneSayConsentObserver`以及访客授予/撤回接口 |
| E2EE媒体密钥 | `OneSayMediaKeyController`在`Room::connect`之前读取一次本连接的密钥，之后只在三种情况下重新读取：收到服务端轮换通知（LiveKit数据主题`onesay.e2ee.rotate`，且不带发送方参与者）、重连成功，或在E2EE出错、订阅到未知发布者的轨道时自愈。不轮询，也不读本机时钟；密钥交给上游LiveKit密钥提供器（通过`LiveKitE2eeKeyProviderProfile`选用HKDF，帧密钥与JavaScript SDK相同），先装接收方，最后装本地发送方；刷新失败时保留已装密钥，通话不中断 |
| Standard Webhooks验签 | 基于恒定时间比较的HMAC-SHA256验签（`verify_webhook_headers`、`parse_webhook_event`），支持多密钥轮换与可注入`now_unix_secs`时间防重放窗口 |
| 设备配对与令牌换取 | 提供RFC 8628二维码URL解析与Crockford Base32规范化（`parse_pairing_qr_url`），支持`create_device_pairing`（支持`esp32_device`与`desktop_app`）、`poll_device_pairing`、`exchange_device_access_token`、`lookup_device_pairing`、`claim_device_pairing`与`list_my_devices` |

## 模块结构

| 模块 | 职责 |
| --- | --- |
| `onesay_sdk::control` | OpenAPI生成的操作与DTO模型（`generated_spec`、`generated_models`）、`OneSayControlClient`、`OneSayServerClient`、`HttpTransport` / `StdHttpTransport`、`OneSayError`、规范JSON与同意SHA-256（`canonical`）、`Idempotency-Key`（`idempotency`）、RFC 8628硬件配对（`pairing`）及Standard Webhooks验签（`webhooks`） |
| `onesay_sdk::rtc` | `OneSayTokenSource`、`LiveKitJoinCredentials`、`OneSayConsentStateMachine`、`OneSayConsentObserver`、`OneSayMediaKeyController`、`fetch_call_end_reason`、`connect_with_token_source`与`connect_with_token_source_async` |
| `onesay_sdk::crypto` | 经审计的RFC 6234 SHA-256（`sha2`）、RFC 2104 HMAC-SHA256（`hmac`）、RFC 5869 HKDF-SHA256、恒定时间字节比较（`subtle`）、抗死存储消除内存清零（`zeroize`）、RFC 4648 Base64（`base64`）、OS CSPRNG UUIDv4（`getrandom`）与RFC 3339 / RFC 9110 UTC时间解析（`time`） |

## 环境要求

- **Rust 2021（稳定版`rustc` / `cargo` >= 1.88）。** 核心直接依赖经审计的`ureq`（默认开启`rustls`支持HTTPS；若注入自定义TLS `HttpTransport`，可加`--no-default-features`切换至极简纯Rust HTTP模式）以及宽松许可证标准密码学与工具crate（`sha2`、`hmac`、`zeroize`、`subtle`、`base64`、`hex`、`getrandom`、`time`）。
- **内置HTTPS传输：** `StdHttpTransport`默认通过`ureq` + `rustls`（`ring` + `webpki-roots`）开箱支持生产`https://`端点与本地回环HTTP（`127.0.0.1`、`localhost`、`[::1]`），内置3xx重定向拒止与流式响应体字节上限；如需自定义根证书、代理或复用既有`reqwest`/`hyper`客户端，仍可通过`OneSayClientConfig::with_transport`注入自定义`HttpTransport`。
- **上游LiveKit Rust SDK（可选）：** 接入实时WebRTC房间时，在消费方应用的`Cargo.toml`中引入未修改上游[`livekit/rust-sdks`](https://github.com/livekit/rust-sdks)的`livekit` crate（`>= 0.7.34`）。
- **OneSay账号和项目。** 默认连接`OneSayEnvironment::production()`（`https://api.onesay.com`）。如需连接其他地域节点，请传入`OneSayEnvironment::custom(url)`；实时SFU地址由加入前准入响应动态下发。

## 安装

在应用的`Cargo.toml`中直接从GitHub引用`onesay-sdk`：

```toml
[dependencies]
onesay-sdk = { git = "https://github.com/OneSay-AI/onesay-rust-sdk.git", tag = "v0.2.1" }
```

接入实时LiveKit WebRTC房间时，请在应用自身`Cargo.toml`中同时添加未修改上游`livekit` crate（`>= 0.7.34`及所选异步运行时）。

## 快速入门

### 使用未修改上游`livekit::Room::connect`加入访客AI Agent通话

```rust
use std::sync::Arc;
use onesay_sdk::rtc::{connect_with_token_source_async, GuestConfig, OneSayTokenSource, TokenSourceOptions};
use onesay_sdk::OneSayEnvironment;

async fn join_call(join_secret: String) -> Result<(), Box<dyn std::error::Error>> {
    let mut cfg = GuestConfig::new(join_secret, "Visitor");
    cfg.environment = OneSayEnvironment::production();

    let token_source = OneSayTokenSource::guest(cfg, TokenSourceOptions::default())?;

    // 直接调用未修改上游livekit::Room::connect（不封装Room，不套外层超时）。
    // LiveKitJoinCredentials在connect结束后释放时自动清零participant_token。
    let ((room, mut events), meta) = connect_with_token_source_async(
        &token_source,
        None,
        |creds| async move {
            livekit::Room::connect(
                creds.server_url(),
                creds.participant_token(),
                livekit::RoomOptions::default(),
            )
            .await
        },
    )
    .await?;

    println!("Connected to room {} via {}", meta.room_name, meta.server_url);
    // 直接消费标准livekit::RoomEvent（绝不在Reconnecting分支清理订阅或监听）。
    let _ = (&room, &mut events);

    // 挂断时立即清零内存态密钥。
    token_source.clear_secrets();
    Ok(())
}
```

### 校验入站Standard Webhooks（HMAC-SHA256）

```rust
use onesay_sdk::control::webhooks::{parse_webhook_event, WebhookVerifyOptions};

let event = parse_webhook_event(
    &request_headers,
    raw_body_bytes,
    &[webhook_signing_secret],
    WebhookVerifyOptions::default(),
)?;
println!("received event {} ({})", event.event_id, event.event_type);
```

### 硬件伴侣二维码配对（RFC 8628）

```rust
use onesay_sdk::control::generated_models::DevicePairingConfirmRequest;
use onesay_sdk::control::pairing::parse_pairing_qr_url;
use onesay_sdk::{OneSayClientConfig, OneSayControlClient};

let parsed = parse_pairing_qr_url(scanned_url, &[])?;
let client = OneSayControlClient::with_token_provider(
    fetch_short_lived_user_token,
    OneSayClientConfig::new(),
)?;
let _lookup = client.lookup_device_pairing(&parsed.user_code, None)?;
let _claimed = client.claim_device_pairing(
    &DevicePairingConfirmRequest {
        user_code: parsed.user_code,
        workspace_mode: "personal_default".to_string(),
        project_id: None,
        environment_id: None,
        device_name: None,
        transfer_confirmed: None,
        copy_configuration: None,
    },
    None,
)?;
```

关键说明：

- **默认环境：** `OneSayEnvironment::production()`默认连接`https://api.onesay.com`。连接其他地域节点时传入`OneSayEnvironment::custom(url)`。
- **凭据隔离：** 公开客户端或伴侣应用使用`OneSayControlClient`配短期Bearer令牌（自动拒绝`osp_*`密钥）；受信任后端服务使用`OneSayServerClient`配`osp_*` API密钥。
- **服务端权威校验JWT过期：** SDK不在本地拿本机时钟校验RTC JWT `exp`，避免时钟偏差误拒。
- **入房后零续期：** 加入LiveKit房间后不发起中枢续期调用，也不设本地过期定时器。

包含自定义TLS `HttpTransport`接入、后端`OneSayServerClient`、已认证房间准入、访客内容同意、E2EE媒体密钥与断线诊断的完整说明请阅读[快速入门](docs/QUICKSTART.zh-CN.md)。

## 示例

| 示例 | 说明 |
| --- | --- |
| [`examples/voice_agent_quickstart.rs`](examples/voice_agent_quickstart.rs) | 可离线运行的示例，演示`OneSayTokenSource`、透明`connect_with_token_source`接入`livekit::Room::connect`、单调`OneSayConsentObserver`与RFC 8628 `parse_pairing_qr_url` |

## 文档

- [快速入门：在Rust中接入AI Agent通话、中枢API与Webhook验签](docs/QUICKSTART.zh-CN.md)
- [快速示例源码](examples/voice_agent_quickstart.rs)
- [OneSay开发者文档与API参考](https://developers.onesay.com/zh-CN/)
- [更新日志](CHANGELOG.zh-CN.md)

## 安全

请假定客户端代码、协议及不受信任宿主上处理的连接材料均可被观察和复现。客户端内的检查不授予任何权限，所有鉴权、用户同意、委托与额度检查均由OneSay服务端统一执行。

切勿在公开客户端嵌入`osp_*`服务端API密钥，也不要在日志中输出真实凭据或Webhook签名密钥。

报告安全漏洞请见[SECURITY.zh-CN.md](SECURITY.zh-CN.md)。

## 参与贡献

请见[CONTRIBUTING.zh-CN.md](CONTRIBUTING.zh-CN.md)。

## 联系方式

- SDK咨询：`sdk@onesay.com`
- 安全报告：`security@onesay.com`（见[SECURITY.zh-CN.md](SECURITY.zh-CN.md)）

## 许可证

OneSay自身源代码采用Apache License 2.0，详见[LICENSE](LICENSE)与[NOTICE](NOTICE)。

所依赖及可选第三方crate保留各自许可证（包括`ureq`及其默认`rustls`传输栈、可选的`livekit/rust-sdks`），列于[THIRD_PARTY_NOTICES.md](THIRD_PARTY_NOTICES.md)。
