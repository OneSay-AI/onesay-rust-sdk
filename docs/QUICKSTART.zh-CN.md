# 快速入门：OneSay Rust SDK

[English](QUICKSTART.md) | [简体中文](QUICKSTART.zh-CN.md)

本指南介绍如何为`onesay-sdk`接入生产TLS `HttpTransport`、透明连接未修改上游LiveKit房间（`livekit/rust-sdks`）、同步单调访客内容同意、启用可选E2EE密钥轮询、校验Standard Webhooks以及完成RFC 8628硬件配对。

## 1. 接入生产TLS `HttpTransport`

`onesay-sdk`默认零外部crate依赖，内置纯标准库有界HTTP/1.1回环传输（`StdHttpTransport`）用于离线开发和测试。生产环境访问`https://api.onesay.com`或任意地域HTTPS节点时，只需为偏好的TLS客户端（如`reqwest`、`hyper`或`ureq`）实现`HttpTransport` trait，禁用自动重定向并按`max_response_bytes`限长读取：

```rust
use onesay_sdk::control::transport::{HttpRequest, HttpResponse, HttpTransport};
use onesay_sdk::control::OneSayError;

pub struct ReqwestTlsTransport {
    client: reqwest::blocking::Client, // 配置 redirect::Policy::none()
}

impl HttpTransport for ReqwestTlsTransport {
    fn send(&self, req: &HttpRequest) -> Result<HttpResponse, OneSayError> {
        // 1. 将 req.timeout 应用于单次中枢HTTP请求。
        // 2. 禁止跟随3xx重定向。
        // 3. 使用有界读取（如 std::io::Read::take）强制执行 req.max_response_bytes。
        let _ = (&self.client, req);
        unimplemented!("在此接入 reqwest::blocking::Client 或 hyper")
    }
}
```

## 2. 环境与多地域节点配置

默认使用`OneSayEnvironment::production()`（`https://api.onesay.com`），也可通过`OneSayEnvironment::custom(url)`指定其他地域HTTPS节点：

```rust
use onesay_sdk::OneSayEnvironment;

let env = match std::env::var("ONESAY_BASE_URL") {
    Ok(url) if !url.trim().is_empty() => OneSayEnvironment::custom(&url)?,
    _ => OneSayEnvironment::production(),
};
```

## 3. 已认证房间准入（`OneSayServerClient` / `OneSayControlClient`）

受信任后端服务携带`osp_*`密钥时使用`OneSayServerClient`；公开客户端或伴侣应用必须使用`OneSayControlClient`配短期Bearer令牌。

```rust
use std::sync::Arc;
use onesay_sdk::control::ControlApi;
use onesay_sdk::rtc::{AuthenticatedConfig, OneSayTokenSource, TokenSourceOptions};
use onesay_sdk::{OneSayClientConfig, OneSayEnvironment, OneSayServerClient};

let server_client = Arc::new(OneSayServerClient::with_api_key(
    server_api_key,
    OneSayClientConfig::new()
        .with_environment(OneSayEnvironment::production())
        .with_transport(tls_transport),
)?);

let auth_cfg = AuthenticatedConfig::new(
    server_client as Arc<dyn ControlApi>,
    room_id,
    app_session_id,
);
let token_source = OneSayTokenSource::authenticated(auth_cfg, TokenSourceOptions::default())?;
```

当服务端返回HTTP `202`房间准备中响应时，SDK自动使用`<idempotency_key>:ready-<n>`轮询，并在休眠前预先校验255字节上限。

## 4. 透明接入未修改上游`livekit::Room::connect`

切勿在结构体中隐藏`livekit::Room`，切勿对`livekit::Room::connect`套外层`tokio::time::timeout`，也不要在`RoomEvent::Reconnecting`事件中清理订阅或监听器：

```rust
use onesay_sdk::rtc::connect_with_token_source_async;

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
```

> **异步运行时说明：** `connect_with_token_source_async` 在 `await` `livekit::Room::connect` 之前会同步执行预加入 `token_source.fetch(...)` Control API 请求。在高并发 Tokio 服务中，建议先通过 `tokio::task::spawn_blocking({ let ts = Arc::clone(&token_source); move || ts.fetch(None) }).await??` 获取 `LiveKitJoinCredentials`，再将其直接传给 `livekit::Room::connect(creds.server_url(), creds.participant_token(), RoomOptions::default()).await`。

## 5. 单调访客内容同意

将`OneSayConsentStateMachine`与`OneSayConsentObserver`接到你的`livekit::RoomEvent`事件循环中。所有属性方法均直接兼容上游`livekit` crate使用的`&HashMap<String, String>`（以及`&BTreeMap<String, String>`），无需复制或转换：

- 连接成功后调用`observer.on_connected(&room.local_participant().attributes())`。
- 收到`RoomEvent::ParticipantAttributesChanged`时调用`observer.on_participant_attributes_changed(participant.identity().as_str(), room.local_participant().identity().as_str(), &participant.attributes(), &changed_attributes)`。
- 收到`RoomEvent::Reconnected`时调用`observer.on_reconnected(&room.local_participant().attributes())`。
- 收到`RoomEvent::Reconnecting`时保持订阅与状态不变（`observer.on_reconnecting()`零副作用）。
- 调用`observer.grant_visitor_consent(Some("v1"), None)`或`observer.withdraw_visitor_consent(None)`即可在不暴露`rejoin_secret`的前提下变更访客同意状态。

## 6. 可选E2EE密钥轮询

对于开启E2EE的房间，基于上游`livekit::e2ee::key_provider::KeyProvider`和`FrameCryptor`实现`MediaKeySink`，按`LiveKitE2eeKeyProviderProfile::onesay_default()`（`keyring_size = 16`、`ratchet_window_size = 0`、`failure_tolerance = -1`、`shared_key = false`）配置密钥环，并启动默认15秒间隔的`OneSayE2eeKeyPoller`。未来纪元会在当前纪元激活前预先装入，临时密钥切片在安装后立即清零，瞬态HTTP/429失败时保留现有密钥不断线。

## 7. 断线后业务原因诊断

在LiveKit触发`RoomEvent::Disconnected`之后，可调用`fetch_call_end_reason(&*control_client, &CallEndDiagnosisRequest { device_id: ..., connection_id: ..., room_id: ... })`查询OneSay权威`end_reason`（如`budget_exceeded`或`consent_revoked`）。请勿在通话进行中轮询此接口。

## 8. 离线运行快速示例与测试套件

```bash
RUSTFLAGS="-D warnings" cargo test --offline
cargo run --example voice_agent_quickstart --offline
```

另见[`examples/voice_agent_quickstart.rs`](../examples/voice_agent_quickstart.rs)与[README](../README.zh-CN.md)。
