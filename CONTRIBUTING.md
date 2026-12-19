# Contributing

[English](CONTRIBUTING.md) | [简体中文](CONTRIBUTING.zh-CN.md)

Issues are welcome. During the preview:

- **Issues:** include the steps to reproduce, the SDK version, your `rustc` version and target triple, and the `OneSayError` code and `request_id`.
- **Pull requests to the SDK core are not merged during 0.x.** Describe the problem or need in an issue; OneSay implements it and ships it in a later release.
- **Keep upstream LiveKit unmodified.** `onesay_sdk::rtc` composes stock [`livekit/rust-sdks`](https://github.com/livekit/rust-sdks) (`livekit::Room::connect`) transparently without hiding `livekit::Room`, without outer connect timeouts, and without teardown inside `Reconnecting`.
- **Keep the core crate minimal and safe.** `onesay-sdk` maintains `#![forbid(unsafe_code)]` and restricts `[dependencies]` strictly to `ureq` (`default-features = false`, with default `rustls` feature) so builds and audits stay deterministic.
- **Sign your commits.** Any contribution must carry the Developer Certificate of Origin, with `git commit -s`, stating that you have the right to submit it. Contributions are under the Apache License 2.0.
- **Never attach credentials or tokens** to an issue or a log. Report a security problem privately, as [SECURITY.md](SECURITY.md) says.
