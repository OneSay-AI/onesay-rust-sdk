# Security

## Reporting a vulnerability

Report it privately to `security@onesay.com`. Please do not open a public issue.

Include the SDK version, your `rustc` version and target triple, the steps to reproduce, and the impact. Do not send API keys, webhook secrets, join secrets, or access tokens. OneSay acknowledges receipt within 3 working days.

## Supported versions

During the preview, security fixes go to the latest published version only.

| Version | Security fixes |
| --- | --- |
| Latest published version | Yes |
| Earlier versions | No |

## What this SDK assumes

- **Server keys belong only on trusted backends.** Use `OneSayServerClient` exclusively inside trusted server processes for `osp_*` API keys. Public, CLI, desktop, or companion binaries must use `OneSayControlClient` with short-lived bearer tokens (which automatically rejects `osp_*` prefixes).
- **Server-side authority.** Client-side validation grants no privilege; OneSay enforces all authorization, consent, delegation, and quota checks on the server.
- **Zeroize call secrets on hangup.** Call `token_source.clear_secrets()` when a call ends (and drop `LiveKitJoinCredentials` immediately after `livekit::Room::connect`), then allocate a fresh `OneSayTokenSource` for the next call.
- **Verify webhooks on raw body bytes.** Always call `verify_webhook_headers` or `parse_webhook_event` over the unmodified raw HTTP request body before JSON decoding, and de-duplicate deliveries by `webhook-id`.
- **Treat logs with care.** Do not log `osp_*` keys, bearer tokens, join secrets, rejoin secrets, webhook signing secrets, or raw connection material.

## Dependencies

The core `onesay-sdk` crate uses `#![forbid(unsafe_code)]` and depends solely on the Rust standard library (`std`). When your application adds unmodified upstream crates such as `livekit` (`https://github.com/livekit/rust-sdks`) or a TLS HTTP client (`reqwest`, `hyper`, or `ureq`) for production `https://` transport, your application's `Cargo.lock` records exact checksums for resolved dependencies. See [THIRD_PARTY_NOTICES.md](THIRD_PARTY_NOTICES.md).

## Your responsibilities

Secret management for `osp_*` API keys and `whsec_*` webhook secrets, TLS configuration in your custom `HttpTransport`, user authentication, and application data retention are yours.
