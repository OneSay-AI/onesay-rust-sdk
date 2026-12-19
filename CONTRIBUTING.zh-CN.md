# 参与贡献

[English](CONTRIBUTING.md) | [简体中文](CONTRIBUTING.zh-CN.md)

欢迎提交问题（issue）。预览期的规则如下：

- **问题：** 请写明复现步骤、SDK版本、`rustc`版本与目标平台三元组，以及`OneSayError`错误码和`request_id`。
- **SDK核心的合并请求（PR）在0.x期间暂不合并。** 请先在issue中说明问题或需求，由OneSay实现并在之后的版本中发布。
- **保持上游LiveKit原样复用。** `onesay_sdk::rtc`透明组合标准[`livekit/rust-sdks`](https://github.com/livekit/rust-sdks)（`livekit::Room::connect`），不隐藏`livekit::Room`，不对外层建连套超时，也不在`Reconnecting`阶段清理订阅。
- **保持核心crate极简依赖与内存安全。** `onesay-sdk`保持`#![forbid(unsafe_code)]`，并将`[dependencies]`严格限定为经审计的`ureq`（`default-features = false`，默认启用`rustls`特性），确保编译与审计确定性。
- **请签署提交。** 任何贡献都需要带上Developer Certificate of Origin（使用`git commit -s`），表示你有权提交这些内容。贡献内容采用Apache License 2.0。
- **不要在issue或日志中附上凭据或令牌。** 安全问题请按[SECURITY.zh-CN.md](SECURITY.zh-CN.md)私下报告。
