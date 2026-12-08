# 安全

## 报告漏洞

请私下发送到`security@onesay.com`，不要提交公开的issue。

请写明SDK版本、`rustc`版本与目标平台三元组、复现步骤和影响。不要发送API密钥、Webhook签名密钥、join secret或访问令牌。OneSay会在3个工作日内确认收到。

## 支持的版本

预览期间，安全修复只提供给最新发布的版本。

| 版本 | 安全修复 |
| --- | --- |
| 最新发布的版本 | 提供 |
| 更早的版本 | 不提供 |

## 本SDK的安全前提

- **服务端密钥仅用于受信任后端。** `osp_*` API密钥只能通过`OneSayServerClient`在受信任服务端进程中使用。公开客户端、CLI、桌面端或伴侣应用必须使用`OneSayControlClient`配短期Bearer令牌（会自动拒绝`osp_*`前缀）。
- **权限以服务端为准。** 客户端校验不授予任何权限，所有鉴权、用户同意、委托与额度检查均由OneSay服务端统一执行。
- **挂断时清空通话凭据。** 通话结束时请调用`token_source.clear_secrets()`（并在`livekit::Room::connect`后立即释放`LiveKitJoinCredentials`），为下一次通话创建新的`OneSayTokenSource`。
- **对原始请求体做Webhook验签。** 务必在解析JSON之前对原始HTTP请求体字节调用`verify_webhook_headers`或`parse_webhook_event`，并按`webhook-id`去重。
- **谨慎对待日志。** 不要记录`osp_*`密钥、Bearer令牌、join secret、rejoin secret、Webhook签名密钥或原始连接材料。

## 依赖

核心`onesay-sdk` crate开启`#![forbid(unsafe_code)]`，且仅依赖Rust标准库（`std`）。当消费方应用引入未修改上游`livekit` crate（`https://github.com/livekit/rust-sdks`）或生产TLS HTTP客户端（如`reqwest`、`hyper`或`ureq`）时，应用自身的`Cargo.lock`记录实际解析依赖的校验和。详见[THIRD_PARTY_NOTICES.md](THIRD_PARTY_NOTICES.md)。

## 你的责任

`osp_*` API密钥与`whsec_*` Webhook密钥的安全保管、自定义`HttpTransport`的TLS配置、终端用户鉴权与应用数据保留策略由你负责。
