# zeroio 硬约束

开源(0BSD)内存安全零拷贝 Rust 网络数据面。与私有下游严格解耦。审查口径见 workspace 根 REVIEW.md(致命模式:**it corrupts**)。

## 仓容纪律

- 禁提交 `tasks/`、`plans/`、`evidence/`、AI handoff、日期调查日志——调查进 Issue/PR 描述。
- 顶层 md 只允许 `README/AGENTS/ARCHITECTURE/CHANGELOG`;API 文档写在 Rustdoc(CI `-D warnings` 检查)。

## Crate 边界(硬不变量)

| crate | 不变量 |
|---|---|
| `zeroio-xdp-common` | `#![no_std]` 可编译;每个 ABI 结构有显式 padding+布局测试 |
| `zeroio-core` | `#![forbid(unsafe_code)]`;纯 sans-I/O,状态机内禁 `Instant::now()`(显式传 `TransportInstant`) |
| `zeroio-dataplane` | `unsafe` 只限 FFI/UMEM/ring 模块,每个块有 `// SAFETY:` |
| `zeroio-xdp-ebpf` | verifier 安全有界循环;`publish = false` |
| `zeroio` | facade,只 re-export |

## 热路径

- L2–L4 解析/SNI/QUIC 检查/拥塞控制/XSK RX-TX 环路:**零逐包堆分配**。
- 不信任输入无 panic:wire 字节/对端字段上禁 `unwrap`/`expect`/未检查索引——畸形输入 typed error 或 drop+计数。
- thread-per-core 所有权:队列环路独占 UMEM 帧槽与连接 slab,包路径无跨线程 mpsc/mutex。
- 新拥塞控制/调度/TCP 状态机行为:先有 `zeroio-core` 确定性 sim 测试,再进 dataplane。

## IP 与验证

- 0BSD;禁引用/内嵌私有下游基建、内网域名、生产 IP、凭据、专有业务逻辑;不从 GPL/AGPL 仓拷贝。
- 推送前:`cargo fmt --check`、`cargo check --workspace --all-targets`、`check -p zeroio-xdp-common --no-default-features`、`clippy --workspace --all-targets -- -D warnings`、`cargo test --workspace`、`RUSTDOCFLAGS=-D warnings cargo doc`。
- Conventional Commits;署名仅项目所有者。
