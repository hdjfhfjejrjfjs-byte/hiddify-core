# Archived Legacy Go & C Implementations

本目录归档了 `hiddify-core` 中已经完整迁移到 Rust 原生实现（`cmd/launcher/` 或 `hiddify-app/rust/` 的 `libhiddify_rust` C-ABI 动态库）并与之重叠的旧版 Go / C 代码（共 **17 个归档文件**）。
所有 `.go` 归档文件均在文件首行添加了 `//go:build ignore`，不参与 Go 编译、`go vet`、`go test` 与 `go mod tidy`，仅保留作历史对照与审计参考。

---

## 归档清单

| 归档文件 (`archive/...`) | 原路径 | 迁移后的 Rust 模块 |
|---|---|---|
| `c_legacy/cmd/launcher/main.c` | `cmd/launcher/main.c` | `hiddify-core/cmd/launcher/src/main.rs` (`#![no_std]` Windows launcher) |
| `go_legacy/cmd/bydll/clibydll.go` | `cmd/bydll/clibydll.go` | `hiddify-core/cmd/launcher/src/main.rs` (`#![no_std]` Linux/macOS/Windows dynamic loader) |
| `go_legacy/v2/db/hiddify_db_leveldb.go` | `v2/db/hiddify_db.go` | 轻量原子 JSON 存储 (`v2/db/hiddify_db.go`) + `hiddify-app/rust/` |
| `go_legacy/cmd/cmd_vlessenc.go` | `cmd/cmd_vlessenc.go` | `hiddify-app/rust/crates/hiddify-crypto` (`generate_vless_enc_pair`) |
| `go_legacy/v2/hcore/fetch_url.go`<br/>`go_legacy/v2/hcore/fetch_url_test.go` | `v2/hcore/fetch_url.go`<br/>`v2/hcore/fetch_url_test.go` | `hiddify-app/rust/crates/hiddify-net/src/fetch_url.rs` (`hiddify_net_fetch_url`) |
| `go_legacy/v2/hcore/admin_bgservice.go`<br/>`go_legacy/v2/hcore/admin_bgservice_cli_other.go`<br/>`go_legacy/v2/hcore/admin_bgservice_cli_windows.go`<br/>`go_legacy/v2/hcore/admin_bgservice_elevate_linux.go`<br/>`go_legacy/v2/hcore/admin_bgservice_elevate_stub.go`<br/>`go_legacy/v2/hcore/admin_bgservice_elevate_windows.go`<br/>`go_legacy/v2/hcore/admin_bgservice_terminal_linux.go` | `v2/hcore/admin_bgservice*.go` | `hiddify-app/rust/crates/hiddify-net/src/admin_service.rs` (`hiddify_net_is_admin`, `hiddify_net_need_admin_bg_service`, `hiddify_net_ensure_admin_bg_service`) |
| `go_legacy/v2/hcore/system_proxy_user_legacy.go`<br/>`go_legacy/v2/hcore/system_proxy_cleanup_test.go` | `v2/hcore/system_proxy.go`<br/>`v2/hcore/system_proxy_cleanup_test.go` | `hiddify-app/rust/crates/hiddify-net/src/system_proxy.rs` (`hiddify_net_set_system_proxy_enabled`, `hiddify_net_get_system_proxy_status`) |
| `go_legacy/v2/hcore/diagnostics_encryption.go`<br/>`go_legacy/v2/hcore/diagnostics_network_windows.go` | `v2/hcore/diagnostics_encryption.go`<br/>`v2/hcore/diagnostics_network_windows.go` | `hiddify-app/rust/crates/hiddify-diagnostics/src/report_export.rs` (`hiddify_diagnostics_list_crash_reports`, `hiddify_diagnostics_export_report`) |
