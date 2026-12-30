# 快速入门：OneSay Rust SDK

[English](QUICKSTART.md) | [简体中文](QUICKSTART.zh-CN.md)

本指南介绍如何为`onesay-sdk`接入生产TLS `HttpTransport`、透明连接未修改上游LiveKit房间（`livekit/rust-sdks`）、同步单调访客内容同意、安装E2EE媒体密钥、校验Standard Webhooks以及完成RFC 8628硬件配对。

## 1. 内置HTTPS传输（以及可选自定义`HttpTransport`）

`onesay-sdk`内置基于`ureq`的`StdHttpTransport`（默认开启`rustls` + `ring` + `webpki-roots`，零Tokio运行时），开箱即可访问`https://api.onesay.com`（或任意地域HTTPS节点）以及本地测试回环HTTP（`127.0.0.1`、`localhost`、`[::1]`），并强制执行3xx重定向拒止、流式`max_response_bytes`字节上限、显式禁用环境代理劫持（`proxy(None)`）与单请求总超时。

如果应用需要自定义根证书、企业代理，或希望复用既有的`reqwest`/`hyper`客户端，可关闭默认`rustls`特性（`default-features = false`）并通过`OneSayClientConfig::with_transport`注入自定义`HttpTransport`实现：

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
    OneSayClientConfig::new().with_environment(OneSayEnvironment::production()),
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

把访客的两个按钮接到观察器上，`rejoin_secret`始终留在SDK里：

```rust
// 由访客自己按下，按一次只发一次请求；失败时告诉访客，代码不重发。
let allow_observer = observer.clone();
allow_button.on_press(move || {
    if allow_observer.grant_visitor_consent(Some("v1"), None).is_err() {
        show_message("We couldn't confirm your choice. Please press again.");
    }
});
let withdraw_observer = observer.clone();
withdraw_button.on_press(move || {
    if withdraw_observer.withdraw_visitor_consent(None).is_err() {
        show_message("We couldn't confirm the withdrawal. Please press again.");
    }
});
```

**只有访客自己按下，才能给出或撤回用户同意。** 授予和撤回方法只能在访客按下按钮的处理函数里调用，不能在加入、重连、定时器或后台调用。按一次只发一次请求。请求失败或没有收到答复时，告诉访客尚未确认，由访客再按一次；即使错误标记为可重试，也不要用代码自动重发。收到确认之前，状态应显示为“未确认”，不要显示为“未同意”，因为请求可能已经生效。只有撤回请求成功后，才能显示已撤回。

## 6. E2EE媒体密钥

准入结果中的`capabilities.e2ee`为真时，由`OneSayMediaKeyController`把本连接的媒体密钥装进上游LiveKit密钥提供器。它在`Room::connect`之前读取一次密钥，之后只在以下情况重新读取：

- LiveKit送来服务端轮换通知：`RoomEvent::DataReceived`不带发送方参与者，类型为`DataPacketKind::Reliable`，主题为`onesay.e2ee.rotate`，长度1到512字节（`is_server_rotation_notice`）。其他参与者发来的数据不会触发读取；通知里的轮次如果已经装过，也会直接忽略。
- 房间重连成功（`RoomEvent::Reconnected`）。
- 出现E2EE失败状态（`RoomEvent::E2eeStateChanged`），或`RoomEvent::TrackSubscribed`来自尚未装入密钥的发布者，此时自愈读取。

SDK不轮询，也不拿本机时钟做校验。同一时刻只有一次读取；后台读取失败后按1、2、4、8、16秒做一次性退避重试，仍失败则调用一次`failed`。已装密钥保持不变，房间也不会断开。接收方密钥先装，本地发送方最后装。原生LiveKit把`KeyProvider::set_key`和发送方当前密钥序号分开处理，所以控制器随后会调用`activate_sender_key_index`；发送方密钥要等这次调用成功后才算装好，因此启用失败后，下一次刷新会重新装入并启用。之后发布的本地轨道要用同一序号，请调用`on_local_track_published`。

`MediaKeySink`用上游密钥提供器和帧加密器实现，密钥提供器按参与者分别管理密钥（`LiveKitE2eeKeyProviderProfile::onesay_default()`：密钥环16、棘轮窗口0、容错-1、不用共享密钥、`KeyDerivationAlgorithm::HKDF`）。HKDF配合上游默认的棘轮盐值，派生出的帧密钥与JavaScript、Swift、Go和C++ SDK相同；需要`livekit` `>= 0.7.34`。请把选项传给`RoomOptions::e2ee`，它与JavaScript SDK一样只加密媒体：上游未弃用的`encryption`字段还会加密数据包，并非每个OneSay参与者都能读取。

```rust
use std::sync::{Arc, OnceLock};
use livekit::e2ee::key_provider::{KeyDerivationAlgorithm, KeyProvider, KeyProviderOptions};
use livekit::e2ee::{E2eeOptions, EncryptionType};
use livekit::prelude::*;
use livekit::webrtc::native::frame_cryptor::EncryptionState;
use onesay_sdk::control::{ControlApi, OneSayError};
use onesay_sdk::rtc::{MediaKeyControllerConfig, MediaKeySink, OneSayMediaKeyController};

struct LiveKitKeySink {
    key_provider: KeyProvider,
    room: OnceLock<Arc<Room>>,
}

impl MediaKeySink for LiveKitKeySink {
    fn install_media_key(&self, key: &[u8], identity: &str, key_index: u32) -> Result<(), OneSayError> {
        let identity = ParticipantIdentity::from(identity.to_string());
        if self.key_provider.set_key(&identity, key_index as i32, key.to_vec()) {
            Ok(())
        } else {
            Err(OneSayError::invalid_input("LiveKit refused the media key"))
        }
    }

    fn activate_sender_key_index(&self, key_index: u32, identity: &str) -> Result<(), OneSayError> {
        if let Some(room) = self.room.get() {
            for ((owner, _track), cryptor) in room.e2ee_manager().frame_cryptors() {
                if owner.as_str() == identity {
                    cryptor.set_key_index(key_index as i32);
                }
            }
        }
        Ok(())
    }
}

let creds = token_source.fetch(None)?;
let admission = token_source.last_admission().expect("admitted");
let key_provider = KeyProvider::new(KeyProviderOptions {
    key_ring_size: 16,
    ratchet_window_size: 0,
    failure_tolerance: -1,
    key_derivation_algorithm: KeyDerivationAlgorithm::HKDF,
    ..Default::default()
});
let sink = Arc::new(LiveKitKeySink { key_provider: key_provider.clone(), room: OnceLock::new() });
let keys = Arc::new(OneSayMediaKeyController::new(MediaKeyControllerConfig::with_control(
    admission.connection_id,
    admission.room_id,
    admission.connection_generation,
    Arc::clone(&control_client) as Arc<dyn ControlApi>,
    Arc::clone(&sink) as Arc<dyn MediaKeySink>,
))?);
// 加入前阻塞读取一次密钥；出错时直接让加入失败。
tokio::task::spawn_blocking({ let keys = Arc::clone(&keys); move || keys.refresh() }).await??;

let mut options = RoomOptions::default();
#[allow(deprecated)] // `e2ee`只加密媒体；`encryption`还会加密数据包。
{
    options.e2ee = Some(E2eeOptions { encryption_type: EncryptionType::Gcm, key_provider });
}
let (room, mut events) = Room::connect(creds.server_url(), creds.participant_token(), options).await?;
let room = Arc::new(room);
let _ = sink.room.set(Arc::clone(&room));
room.e2ee_manager().set_enabled(true);
keys.on_local_track_published()?;

while let Some(event) = events.recv().await {
    match event {
        RoomEvent::DataReceived { payload, topic, kind, participant } => keys.on_data_received(
            &payload,
            topic.as_deref(),
            matches!(kind, DataPacketKind::Reliable),
            participant.is_some(),
        ),
        RoomEvent::E2eeStateChanged { participant, state } => {
            if !matches!(state, EncryptionState::New | EncryptionState::Ok | EncryptionState::KeyRatcheted) {
                keys.on_encryption_error(Some(participant.identity().as_str()));
            }
        }
        RoomEvent::TrackSubscribed { participant, .. } => keys.on_track_subscribed(participant.identity().as_str()),
        RoomEvent::LocalTrackPublished { .. } => keys.on_local_track_published()?,
        RoomEvent::Reconnected => keys.on_reconnected(),
        RoomEvent::Disconnected { .. } => {
            keys.dispose();
            break;
        }
        _ => {}
    }
}
```

各事件方法都不会阻塞：后台读取在一次性的短生命周期线程上执行（如需使用自己的运行时，可注入`MediaKeyControllerConfig::run_after`）。每次刷新结束后密钥字节都会清零，也不会出现在错误信息里。

## 7. 断线后业务原因诊断

在LiveKit触发`RoomEvent::Disconnected`之后，可调用`fetch_call_end_reason(&*control_client, &CallEndDiagnosisRequest { device_id: ..., connection_id: ..., room_id: ... })`查询OneSay权威`end_reason`（如`budget_exceeded`或`consent_revoked`）。请勿在通话进行中轮询此接口。

## 8. 离线运行快速示例与测试套件

```bash
RUSTFLAGS="-D warnings" cargo test --offline
cargo run --example voice_agent_quickstart --offline
```

另见[`examples/voice_agent_quickstart.rs`](../examples/voice_agent_quickstart.rs)与[README](../README.zh-CN.md)。
