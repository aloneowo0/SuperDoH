# `domain = 0.13.1` 及其底层生态源码深度调研与 WASM 重构参考手册

> **调研基线（Primary Sources）**
> - **`domain = 0.13.1`**：`C:\Users\aloneowo\.cargo\registry\src\index.crates.io-1949cf8c6b5b557f\domain-0.13.1`
> - **`octseq = 0.6.1`**：`C:\Users\aloneowo\.cargo\registry\src\index.crates.io-1949cf8c6b5b557f\octseq-0.6.1`
> - **`base64 = 0.22.1`**：`C:\Users\aloneowo\.cargo\registry\src\index.crates.io-1949cf8c6b5b557f\base64-0.22.1`
> - **Rust 工具链与标准库**：`rustc 1.100.1 (20ddd0171 2026-11-25)`，Edition `2024`（`core::net` / `std::net`）
> - **对标仓库源码**：
>   - `D:\code\cloudflare\doh\SuperDoH\packages\dns\rust\src\*`
>   - `D:\code\cloudflare\doh\SuperDoH\packages\dns\src\*`
>   - `D:\code\cloudflare\doh\SuperDoH\src\*`

---

## 核心发现速览（Executive Summary）

通过对 `domain 0.13.1`、`octseq 0.6.1`、`base64 0.22.1` 全量核心源码及当前仓库 Rust/TypeScript 实现的逐行交叉比对，得出以下 8 项高价值结论：

1. **`domain::base::StreamTarget` 原生内置 RFC 1035 TCP 2 字节大端长度帧封装**：位于 `domain-0.13.1/src/base/message_builder.rs:1874-2028`（重导出为 `domain::base::StreamTarget`），纯 `no_std + alloc` 可用。它在缓冲区头部预置 2 字节长度前缀并在每次追加/截断时自动刷新，且其 `AsRef<[u8]>` 故意切在 `[2..]`，因此与域名压缩器组合时 **14-bit 压缩指针偏移天然相对于 DNS 报文头而非 TCP 长度头计算**。
2. **当前 `packages/dns` 发出的所有 DNS 报文完全没有域名压缩（0% Compression）**：`Vec<u8>` 的 `Composer` 默认实现不启用压缩（`wire.rs:39`），且 `packages/dns/rust/src/message.rs:213, 278` 直接使用裸 `Vec<u8>` 并预先将 RDATA 编码进 `UnknownRecordData`，导致无论是 RR Owner Name 还是 `CNAME`/`NS`/`SOA`/`MX`/`PTR` 内部域名均未压缩。`domain` 原生提供栈上零分配的 `StaticCompressor`（最多 24 个域名，`<16384` 偏移）以及在 `no_std + alloc` 下同样可用的 `domain::base::message_builder::HashCompressor`（每 label 仅 4–5 字节开销），且 `ZoneRecordData` / `AllRecordData` 严格遵循 **RFC 3597 §4** 压缩边界规则。
3. **`MessageBuilder::set_push_limit` 存在 `>=` 差一（Off-by-One）陷阱**：`message_builder.rs:495` 的检查条件是 `if new_pos >= self.limit`（注意是 `>=` 而非 `>`）。当前 `packages/dns/rust/src/message.rs:215, 407` 调用 `b.set_push_limit(65535)` 会错误拒绝合法的 65,535 字节报文；正确上限必须传 **`65536`**（即 `usize::from(u16::MAX) + 1`）。
4. **`MessageBuilder::start_answer(&msg, rcode)` 的两处隐蔽语义陷阱**：见 `message_builder.rs:244-262`：① 它仅设置 `QR=1` 并拷贝 `ID`、`OPCODE`、`RD` 与低 4 位 `RCODE`，**不会拷贝 `CD` 标志，也不会设置 `RA=1`**（DoH 递归代理需手动补齐）；② 第 `258` 行使用 `for item in msg.question().flatten()`，若未事先校验 `msg.question()`，遇到畸形 Question 时会**静默丢弃错误记录而非返回错误**。
5. **【上游 Bug 预警】`OptRcode::checked_from_int` 与 `TryFrom<u16>` 位掩码写反**：`src/base/iana/rcode.rs:511-517` 将掩码误写为 `if value & 0x0FFF != 0 { None }`（本应为 `0xF000`，上游测试 `iana/mod.rs:332` 仍标为 `#[ignore] todo!()`），导致 `1..=4095` 范围内所有非零 RCODE 全部返回 `None`！工程中必须先手动校验 `code <= 0x0FFF`，再调用正确的 `OptRcode::masked_from_int(code)` 或 `OptRcode::from_parts(rcode, ext)`。
6. **`domain::rdata::svcb::value::Ech` 仅做 `len <= 65535` 长度检查**：`src/rdata/svcb/value.rs:1166-1169` 中 `Ech::check_slice` 仅调用 `LongSvcParam::check_len(slice.len())`，既不拒绝空值，也不检查外层 `uint16` `ECHConfigList` 长度头，更不解析内部 RFC 9849 `0xfe0d` `ECHConfigContents`。当前 `packages/dns/src/ech.ts:216-397` 用近 200 行 TS 手写了 TLS 线格式解析器，极适合基于 `octseq::Parser` 下沉到 Rust WASM。
7. **隐藏的纯 Rust `no_std` Feature `siphasher` 与 `base64` 库选型结论**：`domain` 包含隐式可选依赖特性 `siphasher`（`Cargo.toml:401-403`），无需 `std` 或 `ring` 即可解锁 `domain::base::opt::cookie` 中的 RFC 9018 SipHash-2-4 DNS Server Cookie 计算与恒定时间校验。同时，`domain::utils::base64` 仅支持标准 Base64 且**不校验尾部非零残余 bit**（`utils/base64.rs:280-301`），而仓库已引入的 `base64 = 0.22.1` 默认开启 `decode_allow_trailing_bits: false` 与严格 padding 模式（`decode_suffix.rs:94-141`），可直接替代 `doh.ts` 与 `ech.ts` 中手写的规范性 Base64/Base64url 编解码器。
8. **消除热路径 `wire -> JSON -> JS Object -> JSON -> wire` 往返的巨大空间**：当前 `SuperDoH/src/{doh,edns,ech,profile,cidr}.ts` 在每次查询和响应处理中跨越 WASM/JSON 边界多达 **5–10 次**（甚至在 `buildIpResponseWire` 中将 4/16 字节二进制 IP 格式化为字符串再 `JSON.stringify` 传回 Rust 重新解析为 `IpAddr`，在 `padMessage` 中对整包做两次完整 WASM JSON 编码）。利用 `Message::from_slice`、`Message::copy_records`、`MessageBuilder::start_answer`、`StaticCompressor` 与 `core::net` 的 `u32`/`u128` 位运算，可将核心数据面收敛为 **单次零 JSON `wire -> wire` 原生 WASM 调用**。

---

## 第一章：`domain = 0.13.1` 顶层模块架构与 `wasm32-unknown-unknown` Feature 矩阵

### 1.1 Crate 根属性与常驻依赖

在 `domain-0.13.1/Cargo.toml:12-16` 与 `src/lib.rs:184-236` 中：

- **语言版本与 MSRV**：`edition = "2024"`，`rust-version = "1.87.0"`（`Cargo.toml:13-14`）。
- **严格 `#![no_std]` 架构**：`src/lib.rs:184` 在 crate 根部声明 `#![no_std]`，并在 `L197-199` 强制开启：
  - `#![deny(clippy::alloc_instead_of_core)]`
  - `#![deny(clippy::std_instead_of_alloc)]`
  - `#![deny(clippy::std_instead_of_core)]`
  仅在 `#[cfg(feature = "alloc")]` 时引入 `extern crate alloc;`（`L206-207`），在 `#[cfg(feature = "std")]` 时引入 `extern crate std;`（`L211-212`）。
- **常驻非可选依赖（`default-features = false` 时）**：仅有 2 个纯 `no_std` crate：
  1. `octseq = { version = "0.6.1", default-features = false }`（`Cargo.toml:368-370`，并在 `src/dep.rs:1-3` 重导出为 `domain::dep::octseq`）。
  2. `jiff = { version = "1.0.2", default-features = false }`（`Cargo.toml:349-351`，用于 `Serial::from(jiff::Timestamp)` 及 `Rrsig` 签名时间戳字符串 `YYYYMMDDHHmmSS` 解析）。
- **默认 Feature**：`default = ["std", "rand"]`（`Cargo.toml:57-60`）。因此针对 `wasm32-unknown-unknown` 必须设置 `default-features = false`（与 `packages/dns/rust/Cargo.toml:12` 当前做法一致）。

### 1.2 12 个顶层模块全景与编译门控矩阵

`src/lib.rs:224-235` 无条件声明了 12 个顶层 `pub mod`，各模块内部通过 `#![cfg(...)]` 控制编译门控：

| 顶层模块 | 源码位置与门控条件 | 核心职责 | `wasm32-unknown-unknown` (`no_std + alloc`) 可用性 |
| :--- | :--- | :--- | :--- |
| `domain::base` | `src/base/mod.rs:1-131`（无门控，纯 `core` + 可选 `alloc`/`serde`） | DNS 报文解析/构建、Header、Question、Record、EDNS(0) OPT、域名体系、IANA 常量、线格式 Trait、压缩器、`StreamTarget` | **完全可用**（核心主力模块） |
| `domain::rdata` | `src/rdata/mod.rs:1-611`（无门控，纯 `core` + 可选 `alloc`/`serde`） | 29 种标准区域记录 + `Opt` + `Tsig` RDATA + `UnknownRecordData` + `svcb`/`https` 参数解析与构建 | **完全可用**（含 `Dnskey`/`Rrsig`/`Nsec3`/`Tsig` 报文数据模型） |
| `domain::utils` | `src/utils/mod.rs:1-12`（无门控，纯 `core` + 可选 `alloc`/`serde`） | `base16`、`base32`（Hex/DNSSEC 变体）、`base64` 编解码与展示格式化器 | **完全可用** |
| `domain::dep` | `src/dep.rs:1-3`（无门控） | `pub use octseq;` 重导出底层字节序列抽象库 | **完全可用** |
| `domain::tsig` | `src/tsig/mod.rs:47` `#![cfg(feature = "tsig")]` | RFC 8945 TSIG 事务密钥管理与请求/响应流式 HMAC 签名验证（`ClientTransaction`/`ServerTransaction`） | **不建议开启**：强绑 `ring 0.17.2`（C/汇编密码学）；注意仅解析/构造 `TSIG` 记录只需 `domain::rdata::tsig::Tsig`（常驻可用） |
| `domain::zonefile` | `src/zonefile/mod.rs:2` `#![cfg(feature = "zonefile")]` | RFC 1035 Master File 文本区文件原地扫描器 `inplace::Zonefile` | **受 `Cargo.toml` 门控阻断**：`zonefile = ["bytes", "serde", "std"]`（因 `Zonefile::load` 依赖 `std::io::Read`） |
| `domain::crypto` | `src/crypto/mod.rs:97` `#![cfg(feature = "unstable-crypto")]` | 公私钥抽象、签名/摘要构建器（`ring` / `openssl` 后端） | **不可用**：强绑 `std` + `ring`/`openssl` |
| `domain::dnssec` | `src/dnssec/{common.rs:3, sign/mod.rs:108, validator/mod.rs}` | DNSSEC 区域签名（`sign`）与信任锚链式验证器（`validator`） | **不可用**：`common`/`sign` 强绑 `ring` 或 `openssl` + `std`；`validator` 额外强绑 `tokio` |
| `domain::zonetree` | `src/zonetree/mod.rs:1` `#![cfg(feature = "unstable-zonetree")]` | 内存多根权威区树（`ZoneTree`、`Zone`、IXFR diff） | **不可用**：`Cargo.toml:162-174` 强绑 `std` 与 `tokio` |
| `domain::net` | `src/net/mod.rs:19` `#![cfg(feature = "net")]` | 异步 UDP/TCP/TLS 客户端与服务端传输状态机、XFR 传输 | **不可用**：强绑 `std`、`tokio/net`（服务端还依赖 `libc`） |
| `domain::resolv` | `src/resolv/mod.rs:33` `#![cfg(feature = "resolv")]` | 基于 Tokio 的异步/同步 Stub Resolver（读取 `/etc/resolv.conf`） | **不可用**：强绑 `std`、`tokio/net`、`tokio/rt-multi-thread` |
| `domain::stelline` | `src/stelline/mod.rs:2` `#![cfg(feature = "unstable-stelline")]` | Unbound `.rpl` 剧本测试回放框架 | **不可用**：强绑 `std`、`tokio`、`resolv`、`net` |

### 1.3 `wasm32-unknown-unknown` 可选 Feature 逐项审计

基于 `domain-0.13.1/Cargo.toml:43-180` 与 `L325-430`：

1. **当前已启用组合（推荐底座）**：`default-features = false, features = ["alloc", "serde"]`
   - `alloc`（`Cargo.toml:44-50`）：激活 `dep:hashbrown`（`0.17.0`，含 `default-hasher` 与 `inline-more`，支撑 `HashCompressor`）、`jiff/alloc`、`octseq/alloc`、`serde?/alloc`。
   - `serde`（`Cargo.toml:91-94`）：激活 `dep:serde`（`derive`）与 `octseq/serde`。
2. **可在纯 `no_std + alloc` WASM 安全按需开启的纯 Rust Feature**：
   - **`siphasher`**（`Cargo.toml:401-403`）：这是一个由可选依赖 `siphasher = { version = "1", optional = true }` 自动生成的隐式 feature！它不引入 `std`、不引入随机数或 C 库，直接解锁 `src/base/opt/cookie.rs:126, 154, 581, 626, 645` 中的 RFC 9018 标准 DNS Server Cookie SipHash-2-4 计算与恒定时间校验（`Cookie::create_response`、`Cookie::check_server_hash`、`StandardServerCookie::calculate`）。
   - **`bytes`**（`Cargo.toml:52-55`）：激活 `bytes = { version = "1.4", default-features = false }` 与 `octseq/bytes`，使 `Bytes` 拥有 O(1) 引用计数子切片能力（在单线程短生命周期 WASM 调用中，`&[u8]` 零拷贝借用更轻量，通常无需开启）。
   - **`smallvec`**（`Cargo.toml:96-99`）/ **`heapless`**（`Cargo.toml:62-65`）：为 `SmallVec` 与 `heapless::Vec<u8, N>` 实现 `octseq` 系列 trait（若仅需定长栈缓冲，`octseq::Array<N>` 已无条件内置，无需额外依赖）。
3. **严禁在纯净 `wasm32-unknown-unknown` 开启的 Feature**：
   - `rand`（`Cargo.toml:71-73`）：依赖 `rand 0.9` 默认特性（含 `getrandom`/`std`），在无 `wasm_js` 配置的 `wasm32-unknown-unknown` 下编译失败；且 `domain::base` 中 `rand` 仅用于 `Header::set_random_id` 与 `ClientCookie::new_random`，WASM 环境应由宿主传入随机种子或 ID。
   - `tsig`、`ring`、`openssl`、`net`、`resolv`、`zonefile`、`unstable-*`：均直接或间接引入 `ring`（C 编译器要求）、`tokio`（不支持 `wasm32-unknown-unknown` 网络/多线程）或 `std`。

---

## 第二章：`octseq = 0.6.1` 零拷贝字节序列抽象层

`domain` 的所有解析与序列化数据结构都建立在 `octseq = 0.6.1`（重导出于 `domain::dep::octseq`）之上：

1. **只读序列与零拷贝子切片：`Octets`、`OctetsFrom`、`OctetsInto`**（`octseq-0.6.1/src/octets.rs:32-255`）
   - `pub trait Octets: AsRef<[u8]> { type Range<'a>: Octets where Self: 'a; fn range(&self, range: impl RangeBounds<usize>) -> Self::Range<'_>; }`（`L32-42`）。
   - 对于 `[u8]`、`&[u8]`、`Vec<u8>`、`Cow<'_, [u8]>`、`Arc<[u8]>`、`Array<N>`，`Range<'a>` 均为 **`&'a [u8]`**（`L44-87`, `array.rs:130-136`）。这意味着只要输入是 `&'a [u8]`（例如 WASM 线性内存中的 wire slice），`Message::from_slice(wire)` 解析出的所有 `ParsedName<&'a [u8]>`、`Opt<&'a [u8]>`、`SvcParams<&'a [u8]>`、`UnknownRecordData<&'a [u8]>` **全程零堆内存分配（Zero-Copy）**！
   - `OctetsFrom<Source>` / `OctetsInto<Target>`（`L129-250`）用于在借用视图（如 `ParsedRecord<'a, [u8]>`）和拥有所有权的结构（如 `Record<Name<Vec<u8>>, AllRecordData<Vec<u8>, Name<Vec<u8>>>>`）之间转换。
2. **构建器体系：`OctetsBuilder`、`EmptyBuilder`、`FreezeBuilder`、`Truncate`**（`octseq-0.6.1/src/builder.rs:40-350`）
   - `OctetsBuilder::AppendError` 只有两种取值（`L43-52`）：对可自动扩容的 `Vec<u8>` / `Cow<[u8]>` / `BytesMut` 为 **`core::convert::Infallible`**（`L74-115`）；对定长栈缓冲 `Array<N>` / `heapless::Vec<u8, N>` 为 **`ShortBuf`**（`L130-138`, `array.rs:150-164`）。
   - `Truncate`（`L144-209`）是 `MessageBuilder` 在写入超限（如触发 UDP 负载大小上限或 65535 字节上限）时原子回滚半条记录的关键底座。
3. **边界安全游标：`Parser<'a, Octs>`**（`octseq-0.6.1/src/parse.rs:19-350`）
   - 结构极简：`{ octets: &'a Octs, pos: usize, len: usize }`（`L19-28`）。注意 `len` 是**允许读取的上界偏移**而非剩余长度，剩余字节数由 `remaining() = self.len - self.pos`（`L165-167`）给出！
   - **关键方法 `parse_parser(&mut self, len: usize) -> Result<Self, ShortInput>`**（`L269-275`）：克隆当前游标并将子 `Parser` 的 `self.len` 锁死在 `pos + len`，同时将父 `Parser` 推进 `len` 字节，但**保留原始 `octets` 切片头指针和绝对 `pos` 偏移**！这保证了在解析 `CNAME`/`SOA`/`RRSIG` RDATA 时，子 `Parser` 既无法越出 `RDLENGTH` 边界，又能使用绝对偏移 `seek()` 回跳解析报文前部的 DNS 压缩指针！
4. **栈上定长容器 `Array<const N: usize>` 与 UTF-8 包装 `Str<Octs>`**
   - `Array<N>`（`octseq-0.6.1/src/array.rs:15-53`）：内部为 `{ octets: [u8; N], len: usize }`，无需 `alloc` 即可在栈上构建域名（如 `Name<Array<255>>` 或 `NameBuilder<Array<255>>`）与 SVCB 参数。
   - `Str<Octs>`（`octseq-0.6.1/src/str.rs:21-120`）：零开销封装已校验 UTF-8 的字节序列（用于 `DohPath` 等）。
5. **Serde 字节桥接：`SerializeOctets` / `DeserializeOctets`**（`octseq-0.6.1/src/serde.rs:18-250`）
   - 在 `serde_json`（`is_human_readable() == true`）下，`domain` 的众多类型会自动切换为人类可读字符串（如域名、IP、Base64 签名或十六进制），而在紧凑格式下走原始字节。仓库当前的 `packages/dns/rust/src/serde_bridge.rs:24-119` 通过自定义 `JsonOcts` 实现这两个 trait，来兼容 JSON 数字数组 `[u8]` 与 `{"0": u8, ...}` 对象。

---

## 第三章：`domain::base` 核心协议层源码深潜与陷阱排查

### 3.1 `Message<Octs>`：零拷贝解析、单趟分区与高阶辅助方法

源码位于 `domain-0.13.1/src/base/message.rs:103-1491`（重导出为 `domain::base::Message`）：

1. **内存布局与 `from_slice` / `from_octets`**
   - `#[repr(transparent)] pub struct Message<Octs: ?Sized>(Octs);`（`L104-105`）。
   - `Message::from_slice(slice: &[u8]) -> Result<&Message<[u8]>, ShortMessage>`（`L208-214`）：**仅检查 `slice.len() >= Header::COMPOSE_LEN`（12 字节）**，随后零成本 `transmute` 为 `&Message<[u8]>`。它不会预先扫描后续 Section，因此对于非法报文过滤（如快速读取 Header ID、QR、OPCODE、QDCOUNT）是真正的 $O(1)$ 操作。
2. **Header 访问**
   - `header(&self) -> Header`（`L259-261`）：按值拷贝前 12 字节头部视图（`Header` 内部为 `[u8; 8]`，`src/base/header.rs:78`）。
   - `header_counts(&self) -> HeaderCounts`（`L274-276`）：读取 `qdcount`、`ancount`、`nscount`、`arcount`（字节 `4..12`）。
3. **【性能关键】Section 访问：`sections()` vs 独立调用 `answer()` / `authority()` / `additional()`**
   - 因为 DNS 线格式中各 Section 都是变长的，源码中：
     - `question(&self) -> QuestionSection<'_, Octs>`（`L323-325`）：$O(1)$ 定位到偏移 `12`。
     - `answer(&self)`（`L336-338`）：调用 `self.question().next_section()`，必须遍历跳过所有 Question！
     - `authority(&self)`（`L350-352`）：调用 `self.answer()?.next_section()`，**重新遍历跳过 Question + Answer**！
     - `additional(&self)`（`L364-366`）：调用 `self.authority()?.next_section()`，**重新遍历跳过 Question + Answer + Authority**！
   - **对比仓库现状**：
     - `packages/dns/rust/src/message.rs:95-98` 与 `packages/dns/rust/src/validation.rs:50-53` 均连续独立调用了 `msg.question()`、`msg.answer()`、`msg.authority()`、`msg.additional()`（甚至再调一次 `msg.opt()`，内部又调一次 `self.additional()`，`message.rs:552`）！这导致每次解析报文时 Question 区被重复扫描 4–5 次，Answer 区被扫描 3–4 次！
   - **正确零冗余范式**：使用 **`msg.sections()`**（`src/base/message.rs:387-403`）：
     ```rust
     let (questions, answers, authorities, additionals) = msg.sections()?;
     ```
     `sections()` 通过链式 `next_section()` **单趟顺序推进游标**，全包仅扫描一遍！
4. **`RecordSection` 的三种迭代器**（`src/base/message.rs:845-930`）
   - 直接迭代 `for item in section`：产出 `Result<ParsedRecord<'_, Octs>, ParseError>`（仅解析 Owner `ParsedName`、TYPE、CLASS、TTL、RDLENGTH 切片，不解码具体 RDATA，极快）。
   - `section.limit_to::<D>()`（`L884-889`，如 `answers.limit_to::<A>()` 或 `answers.limit_to::<Https<_, _>>()`）：自动跳过 `CLASS` 不匹配或 `RTYPE` 不匹配的记录，仅对目标类型解码 `D`！注意若只需跳过伪记录（如 OPT/TSIG），另有 `limit_to_in::<D>()`（`L906-912`，额外限定 `Class::IN`）。
   - `section.into_records::<AllRecordData<_, _>>()`（`L921-925`）：将所有记录解码为强类型枚举。
5. **极具价值但当前仓库尚未利用的 `Message` 内置方法**：
   - **`sole_question(&self) -> Result<Question<ParsedName<Octs::Range<'_>>>, ParseError>`**（`L470-479`）：断言 `qdcount == 1` 并解析返回唯一 Question（非常适合 DoH 标准单问题查询快速提取）。
   - **`is_answer<Other>(&self, query: &Message<Other>) -> bool`**（`L428-441`）：检查 `self.header().qr() && self.header().id() == query.header().id() && qdcount 相等 && Question 区逐项相等`。
     - *注意与 `packages/dns/rust/src/validation.rs:130-138` 对比*：`Message::is_answer` **不检查** `!query.header().qr()`，也**不检查** `self.header().opcode() == query.header().opcode()`；若用于 DoH 上游防投毒校验，保留 `!query.header().qr()` 与 `opcode` 相等检查更严密。
   - **`canonical_name(&self) -> Option<ParsedName<Octs::Range<'_>>>`**（`L519-546`）：从 `sole_question` 的 `qname` 出发，在 Answer 区自动追踪 `CNAME` 别名链（内置 `CNAME_LOOP_LIMIT = 20` 防死循环保护，`L526`），直接返回最终规范域名！如果未来在 Rust 中实现严格校验 Answer 记录归属 CNAME 链，或提取最终目标域名，无需手写追踪。
   - **`opt(&self) -> Option<OptRecord<Octs::Range<'_>>>`**（`L549-557`）与 **`opt_rcode(&self) -> OptRcode`**（`L559-563`）：前者提取首个 `OPT` 记录；后者自动将主 Header 低 4 位 RCODE 与 `OPT` 记录高 8 位拼合为 12 位 `OptRcode`。
   - **`copy_records<'s, Target, RData, F>(&'s self, target: AnswerBuilder<Target>, op: F) -> Result<AdditionalBuilder<Target>, CopyRecordsError<Target::AppendError>>`**（`L615-655`）：
     遍历原报文的 Answer、Authority、Additional 三个区（自动跳过原 `OPT` 记录以便调用方在末尾重新构建新 `OPT`），对每条 `Record<ParsedName, RData>` 执行闭包 `op((section, record)) -> CopyAction`（可保留原记录、修改 TTL/RDATA 后替换、或删除记录），直接写入目标 `MessageBuilder`！这是实现 **零 JSON `wire -> wire` 报文改写（如 HTTPS ECH 注入、剥离 RRSIG、改写 TTL）** 的核心利器。

---

### 3.2 `MessageBuilder<Target>`、状态机与两大隐蔽陷阱

源码位于 `domain-0.13.1/src/base/message_builder.rs:96-1870`：

1. **单向零开销类型状态机**
   - `MessageBuilder::from_target(target)`（`L158-169`）在目标缓冲区头部写入 12 字节全零 DNS Header。
   - 状态转换链：`MessageBuilder` $\xrightarrow{\text{.question()}}$ `QuestionBuilder` $\xrightarrow{\text{.answer()}}$ `AnswerBuilder` $\xrightarrow{\text{.authority()}}$ `AuthorityBuilder` $\xrightarrow{\text{.additional()}}$ `AdditionalBuilder` $\xrightarrow{\text{.opt()}}$ `OptBuilder`。
   - 任何阶段均可调用 `.finish() -> Target`（返回底层缓冲区）或 `.as_message() -> &Message<[u8]>`（查看当前已构建报文切片）。

2. **【陷阱 1】`start_answer(&self, msg: &Message<Octs>, rcode: Rcode)` 的精确语义**（`src/base/message_builder.rs:244-262`）
   让我们看其完整源码实现：
   ```rust
   // domain-0.13.1/src/base/message_builder.rs:244-262
   pub fn start_answer<Octs: Octets + ?Sized>(
       mut self,
       msg: &Message<Octs>,
       rcode: Rcode,
   ) -> Result<AnswerBuilder<Target>, PushError> {
       {
           let header = self.header_mut();
           header.set_id(msg.header().id());
           header.set_qr(true);
           header.set_opcode(msg.header().opcode());
           header.set_rd(msg.header().rd());
           header.set_rcode(rcode);
       }
       let mut builder = self.question();
       for item in msg.question().flatten() {
           builder.push(item)?;
       }
       Ok(builder.answer())
   }
   ```
   **必须注意两件事**：
   - **标志位缺失**：`start_answer` **不设置 `RA = true`**，也**不拷贝 `CD`（Checking Disabled，`msg.header().cd()`）**，且参数 `rcode` 是 4-bit `Rcode`（若要返回扩展 RCODE 如 `BADVERS (16)`，需稍后在 `OptBuilder::set_rcode(OptRcode::BADVERS)` 中设置）。作为 DoH 递归代理构造合成响应（如 `SERVFAIL`、合成 `A`/`AAAA` 阻断/静态应答）时，必须紧接补充：
     ```rust
     answer.header_mut().set_ra(true);
     answer.header_mut().set_cd(query.header().cd());
     ```
   - **`.flatten()` 静默吞错**：第 `258` 行的 `msg.question().flatten()` 在 `msg` Question 区存在格式错误时会把 `Err(ParseError)` 静默丢弃（导致响应中 `QDCOUNT` 变少但未报错）！因此调用 `start_answer` 前必须确保 `msg.question()` 已通过遍历校验，或者手动编写 5 行循环 `for item in msg.question() { builder.push(item?)?; }`。

3. **【陷阱 2】`set_push_limit(limit: usize)` 的 `>=` 差一（Off-by-One）行为**（`src/base/message_builder.rs:480-505`）
   查看 `push_raw` 源码第 `494-498` 行：
   ```rust
   // domain-0.13.1/src/base/message_builder.rs:494-498
   let new_pos = self.target.as_ref().len();
   if new_pos >= self.limit {
       self.target.truncate(old_pos);
       return Err(PushError::LimitExceeded);
   }
   ```
   注意判断操作符是 **`>=` 而非 `>`**！
   - 当 `limit = 0`（默认值，`L163`）时，不做额外软件上限检查。
   - 当传入 `set_push_limit(N)` 时，允许的最大报文字节数实际上是 **`N - 1`**！
   - **仓库当前 Bug 定位**：`packages/dns/rust/src/message.rs:215` 与 `L407` 写了 `b.set_push_limit(65535);`，这会导致恰好 `65535` 字节的合法最大 DNS 报文被误判为 `PushError::LimitExceeded`！若要限制报文长度 `<= 65535`，应当传入 **`b.set_push_limit(65536)`**（同理，若按客户端 EDNS UDP Payload Size 截断，应传 `usize::from(max_udp_size) + 1`）。

4. **自动回滚与 `enable_auto_tc()`**（`src/base/message_builder.rs:1150-1240`）
   - 在 `AnswerBuilder` / `AuthorityBuilder` / `AdditionalBuilder` 上调用 `enable_auto_tc()` 后，若 `push` 因超出 `push_limit` 失败：在 Answer 或 Authority 区会自动回滚半条记录并将 Header 的 **`TC`（Truncated）位置 `true`**；在 Additional 区则仅回滚该条附加记录而不置 `TC=1`（完全符合 RFC 2181 §9 规范）。

---

### 3.3 `StreamTarget<Target>`：原生 DNS-over-TCP 2 字节长度前缀帧封装

针对调研问题：**`domain` 是否在 `domain::base::message_builder` 原生提供 RFC 1035 TCP 2 字节长度前缀 `StreamTarget`？**

**结论：完全原生内置，且 `no_std + alloc` 直接可用！**
源码位于 `domain-0.13.1/src/base/message_builder.rs:1874-2028`，并在 `src/base/mod.rs:98` 重导出为 `domain::base::StreamTarget`：

- **构造方式**：
  - `StreamTarget::new(target: Target) -> Result<Self, Target::AppendError>`（`L1893-1898`）：向底层 `target` 先写入 `0u16`（2 字节占位），无需 `alloc`（甚至可包装 `octseq::Array<514>`）。
  - `StreamTarget::new_vec() -> StreamTarget<Vec<u8>>`（`L1902-1908`，`#[cfg(feature = "alloc")]`）或 `MessageBuilder::new_stream_vec()`（`L185-190`）。
- **长度自动维护与溢出保护**：
  每次 `append_slice`（`L1993-2002`）或 `truncate`（`L2006-2010`）都会调用 `update_shim(&mut self)`（`L1943-1951`）：
  ```rust
  fn update_shim(&mut self) -> Result<(), ShortBuf> {
      let len = u16::try_from(self.target.as_ref().len() - 2)
          .map_err(|_| ShortBuf)?;
      self.target.as_mut()[..2].copy_from_slice(&len.to_be_bytes());
      Ok(())
  }
  ```
  一旦 DNS 净荷超过 `65535` 字节，`u16::try_from` 立即返回 `Err(ShortBuf)` 并自动 `truncate` 回滚到追加前位置！
- **双视图切片导出**：
  - `as_stream_slice(&self) -> &[u8]`（`L1959-1961`）：返回**带 2 字节大端长度头**的完整 TCP 帧切片（可直接写入 TCP Socket）。
  - `as_dgram_slice(&self) -> &[u8]`（`L1968-1970`）：返回 `&self.target.as_ref()[2..]`（纯 UDP/DoH 报文体）。
- **与域名压缩器的无缝正交组合**：
  `StreamTarget` 的 `AsRef<[u8]>` 与 `AsMut<[u8]>` 实现均返回 `[2..]`（`L1975-1985`）！这意味着当你构造：
  ```rust
  let target = StaticCompressor::new(StreamTarget::new(Vec::with_capacity(514)).unwrap());
  let msg = MessageBuilder::from_target(target);
  ```
  `StaticCompressor` 看到的缓冲区偏移 `0` 严格对应 DNS Header 第 0 字节（跳过了前 2 字节 TCP 长度头），生成的 `0xC0xx` 压缩指针 100% 精确无误，构建完成后 `.finish().into_target().into_target()` 直接得到完整的 `Vec<u8>` TCP 帧，省去 `packages/dns/src/tcp.ts:52-59` 的二次内存分配与整包拷贝！

---

### 3.4 域名压缩器（Name Compressors）与当前 `packages/dns` 零压缩缺陷

#### 为什么当前 `packages/dns` 完全没有压缩域名？
1. 在 `domain-0.13.1/src/base/wire.rs:28-56` 中，`Composer` trait 的默认方法 `append_compressed_name` 直接调用未压缩的 `name.compose(self)`，`is_compressing()` 默认返回 `false`。`Vec<u8>` 的实现是空块 `impl Composer for Vec<u8> {}`（`wire.rs:39`）！
2. 在 `packages/dns/rust/src/message.rs:213` 中，代码使用的是裸 `MessageBuilder::from_target(Vec::with_capacity(est_cap))`，且在 `L275-278` 先将每条记录的 RDATA 独立序列化进临时 `Vec<u8>` 再包装为 `UnknownRecordData::from_octets(rdata_bytes)`。即便外层套上压缩器，`UnknownRecordData` 也会把 RDATA 当作不透明字节块写出，无法压缩 `CNAME`、`NS`、`PTR`、`MX`、`SOA` 内部的域名！

#### `domain` 内置的三种压缩器对比（`src/base/message_builder.rs:2030-2719`）

| 压缩器类型 | 源码位置与门控 | 内部数据结构与开销 | 容量与适用场景 |
| :--- | :--- | :--- | :--- |
| `StaticCompressor<Target>` | `message_builder.rs:2049-2221`<br>重导出于 `domain::base::StaticCompressor`（**无 `alloc` 门控**，纯栈） | `[u16; 24]` + `len: usize`（仅 56 字节栈空间，**零堆分配**） | 最多缓存前 24 个不重复域名（偏移 `< 16384`）。**DoH 查询构建、错误响应、常规 A/AAAA/CNAME/HTTPS 响应的首选** |
| `HashCompressor<Target>` | `message_builder.rs:2460-2719`<br>结构体为 `#[cfg(feature = "alloc")]` | `hashbrown::HashTable<HashEntry>` + 随机种子 AHash（每缓存 label 仅 4–5 字节堆内存） | 无数量上限（覆盖前 16384 字节所有 label），$O(1)$ 查找。适合包含数十上百条记录的大型响应 |
| `TreeCompressor<Target>` | `message_builder.rs:2237-2444`<br>结构体为 `#[cfg(feature = "alloc")]` | `Vec<Node>` 256 叉稀疏子节点链表（每缓存 label 约 28 字节堆内存） | 被官方注释视为较重方案，通常不如 `StaticCompressor` 或 `HashCompressor` |

> [!TIP]
> **`HashCompressor` 的重导出可见性细节**：在 `src/base/mod.rs:95-96` 中，顶层重导出 `pub use self::message_builder::{HashCompressor, TreeCompressor};` 被标了 `#[cfg(feature = "std")]`；但由于 `pub mod message_builder;`（`base/mod.rs:116`）本身公开，且 `HashCompressor` 定义处（`message_builder.rs:2460`）仅要求 `#[cfg(feature = "alloc")]`，因此在 `wasm32-unknown-unknown`（`features = ["alloc"]`）下直接通过完整路径 **`domain::base::message_builder::HashCompressor`** 即可正常导入使用！

---

### 3.5 `domain::base::iana` 常量枚举与上游 `OptRcode` Bug 详解

源码位于 `domain-0.13.1/src/base/iana/`：

- **`Rtype`**（`iana/rtype.rs`）、**`Class`**（`iana/class.rs`）、**`Opcode`**（`iana/opcode.rs`）、**`OptionCode`**（`iana/opt.rs`）、**`SvcParamKey`**（`iana/svcb.rs`）：均为包裹 `u16`（`Opcode` 为 `u8`）的零开销透明结构体，内置全部标准助记符常量（如 `Rtype::HTTPS = 65`、`OptionCode::CLIENT_SUBNET = 8`、`OptionCode::PADDING = 12`、`OptionCode::EXTENDED_ERROR = 15`、`SvcParamKey::ECH = 5`、`SvcParamKey::DOHPATH = 7`、`SvcParamKey::OHTTP = 8`、`SvcParamKey::TLS_SUPPORTED_GROUPS = 9`），支持 `to_int()`、`from_int()`、助记符 `FromStr`/`Display` 及 `serde`（人类可读模式下自动接受助记符或 `TYPE1234`/`CLASS123`）。
- **`ExtendedErrorCode`**（`iana/exterr.rs`）：包裹 `u16`，涵盖 RFC 8914 标准 EDE 代码（`OTHER = 0` .. `TOO_EARLY = 29`，如 `DNSSEC_BOGUS = 6`、`CENSORED = 15`、`FILTERED = 16`、`PROHIBITED = 17`、`BLOCKED = 15` 等），并提供 `is_private(&self) -> bool`（`>= 49152` 私有范围判断）。

> [!CAUTION]
> **【上游 Bug 实锤】`OptRcode::checked_from_int` 与 `OptRcode::try_from` 位掩码反转（`src/base/iana/rcode.rs:511-517, 638-644`）**
>
> 在 `domain-0.13.1/src/base/iana/rcode.rs:511-525` 中：
> ```rust
> pub const fn checked_from_int(value: u16) -> Option<Self> {
>     if value & 0x0FFF != 0 { // <-- BUG! 写反了，本应检查高位 0xF000 != 0！
>         None
>     } else {
>         Some(Self(value))
>     }
> }
>
> pub const fn masked_from_int(value: u16) -> Self {
>     Self(value & 0x0FFF) // <-- 这里的掩码是正确的！
> }
> ```
> 且 `TryFrom<u16> for OptRcode`（`L638-644`）内部直接调用了 `Self::checked_from_int(value)`！（上游单元测试 `src/base/iana/mod.rs:331-334` 至今写着 `#[ignore = "not yet implemented"] fn opt_rcode() { todo!() }`）。
> - **后果**：对 `1..=4095` 之间的任何合法 RCODE（如 `SERVFAIL = 2`、`NXDOMAIN = 3`、`BADVERS = 16`）调用 `OptRcode::checked_from_int` 或 `OptRcode::try_from` 都会返回 `None`/`Err`！
> - **安全规避写法**：
>   ```rust
>   let opt_rcode = if raw_rcode <= 0x0FFF {
>       Some(OptRcode::masked_from_int(raw_rcode))
>   } else {
>       None
>   };
>   ```
>   设置响应扩展 RCODE 时，使用 `OptBuilder::set_rcode(opt_rcode)`（`message_builder.rs:1818-1822`），它会原子地将 `opt_rcode.rcode()` 写入主 DNS Header 低 4 位，并将 `opt_rcode.ext()` 写入 OPT 记录 TTL 字段的高 8 位！

---

### 3.6 `domain::base::opt`：EDNS(0) 全量选项剖析

源码位于 `domain-0.13.1/src/base/opt/`：

1. **`Opt<Octs>`、`OptHeader`、`OptRecord<Octs>` 与 `AllOptData<Octs, Name>`**（`opt/mod.rs:89-610`）
   - `Opt::from_slice` 仅验证整个 RDATA 由合法的 4 字节 `[code: u16, len: u16]` TLV 帧序列组成（`opt/mod.rs:139-149`），**惰性解析**内部选项。
   - 快捷访问器：`opt.udp_payload_size()`、`opt.ext_rcode()`、`opt.version()`、`opt.dnssec_ok()`，以及 `opt.client_subnet()`、`opt.cookie()`、`opt.tcp_keepalive()`、`opt.extended_error()`。
   - 遍历全部选项：`for res in opt.iter::<AllOptData<_, _>>()`。
   - 构建选项：`AdditionalBuilder::opt(&mut self, closure)` 传入 `&mut OptBuilder<Target>`，不仅提供 `set_udp_payload_size`、`set_version`、`set_dnssec_ok`、`set_rcode`，还内置了便捷方法 `opt.client_subnet(...)`、`opt.cookie(...)`、`opt.padding(len)`、`opt.extended_error(...)`、`opt.push(&raw_opt)`。

2. **`ClientSubnet`（RFC 7871 ECS，`opt/subnet.rs:36-260`）**
   - **构造自动掩码清零**：`ClientSubnet::new(source_prefix_len, scope_prefix_len, addr)`（`L64-78`）将前缀长度钳制在 `32`（IPv4）或 `128`（IPv6），并通过 `addr_apply_mask`（`L232-258`）使用整数移位自动将网络前缀之外的所有主机位清零！序列化（`compose_opt`，`L192-211`）仅输出最小字节数 `usize::from(source_prefix_len).div_ceil(8)`。
   - **解析校验范围与唯一盲区**：`ClientSubnet::parse`（`L105-175`）严格校验了：① `family` 只能是 `1`（IPv4）或 `2`（IPv6）；② `source_prefix_len <= 32 / 128`；③ 剩余字节数精确等于 `div_ceil(source_prefix_len, 8)`（无少无多）；④ 最后一个字节的尾部非前缀 bit 必须全为 `0`（否则报 `FormError("invalid client subnet address")`）。
     - **唯一未检查项**：`ClientSubnet::parse` **未校验 `scope_prefix_len <= 32`（IPv4）或 `<= 128`（IPv6）**！因此 `packages/dns/rust/src/edns.rs:56-59` 额外补充的 `scope_prefix_len > max_prefix` 检查是完全正确且应当保留的。

3. **`ExtendedError<Octs>`（RFC 8914 EDE，`opt/exterr.rs:42-310`）**
   - 支持零拷贝解析 `ExtendedError::parse`；`code(&self) -> ExtendedErrorCode`；`text(&self) -> Result<&str, str::Utf8Error>`；构造器 `ExtendedError::<&[u8]>::try_from((ExtendedErrorCode::DNSSEC_BOGUS, "validation failure"))` 直接零分配生成可推入 `OptBuilder` 的 EDE 选项！

4. **`Cookie`（RFC 7873 / RFC 9018，`opt/cookie.rs:1-680`）**
   - 包含 8 字节 `ClientCookie` + 可选 `8..=32` 字节 `ServerCookie`。
   - 开启 `siphasher` feature 后，`StandardServerCookie` 原生提供基于客户端 IP + 64-bit 时间戳 + 128-bit 密钥的 SipHash-2-4 生成与时间窗防重放验证。

5. **`Padding`（RFC 7830，`opt/padding.rs:1-150`）与 `TcpKeepalive`（RFC 7828，`opt/keepalive.rs:1-170`）**
   - `OptBuilder::padding(len: u16)` 写入 `len` 个 `0x00` 字节。
   - 注意细微差异：`Padding::parse`（`padding.rs:66-72`）按 RFC 7830 §3.1 规定忽略填充内容（不强制全零），而当前仓库 `packages/dns/rust/src/edns.rs:161` 额外执行了 `raw.iter().any(|&b| b != 0)` 严格全零检查（注意部分上游服务器可能返回非零随机填充，若在接收上游响应时解析 OPT，应当遵循 RFC 7830 允许非零填充字节，仅在写出时发 `0x00`！）。

---

### 3.7 `domain::base::name`：域名表示、转义与规范化

源码位于 `domain-0.13.1/src/base/name/`：

- **`Name<Octs>`**（`name/absolute.rs`）：保证未压缩、以根标签 `\0` 结尾、总线长 `1..=255` 字节（文本表示不含末尾点最长 253 字符，含根标签每 label `<= 63` 字节）。
  - 字符串解析：`Name::<Vec<u8>>::from_str(s)` 或免堆分配的 **`Name::<octseq::Array<255>>::from_str(s)`**！底层通过 `NameBuilder`（`name/builder.rs:285-410`）完整处理 RFC 1035 §5.1 的 `\.` 转义与 **`\DDD` 十进制字节转义**（例如 `\065` 会精确解码为字节 `'A'`，而当前 `packages/dns/src/core.ts:293-338` 的手写 `normalizeDomainName` 并未解码 `\DDD`！）。
- **`ParsedName<Octs>`**（`name/parsed.rs`）：零拷贝包装报文切片中的（可能含 `0xC0xx` 压缩指针的）域名。`ParsedName::parse`（`L168-235`）严格禁止扩展标签类型（`0b01`/`0b10`），并要求每次压缩指针跳转目标偏移**严格小于**前一次跳转偏移（`pos >= last_pointer` 立即报错），从数学上杜绝压缩指针死循环且保证最多 `<= 128` 次跳转。调用 `.to_name::<Vec<u8>>()` 或 `.to_name::<Array<255>>()` 可一键解压缩为连续 `Name`。
- **`ToName` 与 `Label` 的大小写无关语义**（`name/traits.rs`、`name/label.rs:435-485`）：
  - 所有实现 `ToName` 的类型（无论 `Name` 和 `ParsedName` 是否压缩、大小写是否一致），直接调用 `a.name_eq(&b)`（以及 `Name`/`ParsedName` 的 `==`、`Ord`、`Hash`）都是 **零分配、在线展开压缩指针、ASCII 大小写不敏感** 的！
  - `name.compose_canonical(&mut target)`（`traits.rs:154-160`）输出未压缩且全 ASCII 小写的 RFC 4034 规范线格式。

---

### 3.8 `wire` / `cmp` / `serial` / `charstr` 及 Rust `1.100.1` `core::net` 实测边界

1. **`domain::base::net` 已弃用**（`src/base/net/mod.rs:1-8`）：
   源码整文件仅有 `#![deprecated = "Use 'core::net::*' instead"] pub use core::net::{AddrParseError, IpAddr, Ipv4Addr, Ipv6Addr};`。当前仓库 `packages/dns/rust/src/edns.rs:2` 与 `svcb.rs:8` 仍在 `use domain::base::net::...`，应直接改为 `use core::net::...`。
2. **其他基础子模块**：
   - `wire`（`src/base/wire.rs`）：定义 `Compose`、`Composer`、`Parse`、`ParseError`、`FormError`，以及快捷函数 `compose_vec` / `parse_slice`。
   - `cmp`（`src/base/cmp.rs`）：定义 `CanonicalOrd`（DNSSEC RFC 4034 规范排序；注意对 `CharStr` 而言 `Ord` 是 ASCII 大小写不敏感，而 `CanonicalOrd` 是逐字节精确比较！）。
   - `serial`（`src/base/serial.rs`）：RFC 1982 32-bit 序列号回绕算术 `Serial(pub u32)`。
   - `charstr`（`src/base/charstr.rs`）：`0..=255` 字节单段特征串 `CharStr<Octs>` 与 `CharStrBuilder`。

3. **Rust `1.100.1`（Edition `2024`）`core::net` 在 `#![no_std]` 下的精确稳定度实测矩阵**
   经本地 `rustc 1.100.1` 编译器实测（`--edition=2024 --crate-type=lib`），`core::net` 在稳定版 `no_std` 下的能力边界如下：

| 方法类别 | 在 `rustc 1.100.1` Stable `#![no_std]` 下已稳定可用 | 仍处于 Nightly Unstable（不可在 Stable 使用） |
| :--- | :--- | :--- |
| **解析与格式化** | `IpAddr::from_str` / `Ipv4Addr::from_str` / `Ipv6Addr::from_str`（支持全部 RFC 4291 格式，包括 `::ffff:1.2.3.4`、`64:ff9b::8.8.8.8` 内嵌 IPv4 格式）；`Display`（输出规范 RFC 5952 最长零段压缩 IPv6） | `IpAddr::parse_ascii(&[u8])`（`#![feature(addr_parse_ascii)]` #101035）——在 WASM 中只需先 `core::str::from_utf8(bytes)` 再 `.parse()` 即可零分配解析！ |
| **字节与位整数互转** | `Ipv4Addr::from_octets([u8; 4])`、`octets() -> [u8; 4]`、**`to_bits() -> u32`**、**`from_bits(u32)`**；<br>`Ipv6Addr::from([u8; 16])`、`octets() -> [u8; 16]`、`segments() -> [u16; 8]`、**`to_bits() -> u128`**、**`from_bits(u128)`** | —（位整数互转已全部稳定，可直接替代 JS `BigInt` 区间运算！） |
| **IPv4 转换与分类** | `IpAddr::to_canonical()`（自动将 `::ffff:a.b.c.d` 转为 `IpAddr::V4`！）；<br>`v4.is_unspecified()` (`0.0.0.0`)、`is_loopback()` (`127/8`)、`is_private()` (`10/8`, `172.16/12`, `192.168/16`)、`is_link_local()` (`169.254/16`)、`is_multicast()` (`224/4`)、`is_broadcast()` (`255.255.255.255`)、`is_documentation()` (`192.0.2/24`, `198.51.100/24`, `203.0.113/24`) | `ip.is_global()`、`v4.is_global()`、`v4.is_shared()` (`100.64/10` CGNAT)、`v4.is_benchmarking()` (`198.18/15`)、`v4.is_reserved()` (`240/4`) 仍受 `#![feature(ip)]` (#27709) 门控 |
| **IPv6 转换与分类** | `v6.to_ipv4_mapped() -> Option<Ipv4Addr>`、`is_unspecified()` (`::`)、`is_loopback()` (`::1`)、`is_unique_local()` (`fc00::/7`)、`is_unicast_link_local()` (`fe80::/10`)、`is_multicast()` (`ff00::/8`) | `v6.is_global()`、`v6.is_documentation()` (`2001:db8::/32`)、`v6.is_benchmarking()` (`2001:2::/48`) 仍受 `#![feature(ip)]` (#27709) 门控 |

**工程启示**：在 Stable Rust 1.100.1 中编写公网单播客户端 IP 提取器（替代 `SuperDoH/src/edns.ts:42-163`）极其简洁——先用 `ip_str.parse::<IpAddr>()?.to_canonical()` 统一解包 IPv4-mapped IPv6，再结合已稳定的 `is_*` 方法与 4 行 `to_bits()` 掩码即可完整覆盖 IANA 特殊用途地址表（`0.0.0.0/8`、`100.64.0.0/10` CGNAT、`192.0.0.0/24`、`198.18.0.0/15`、`240.0.0.0/4` 以及 IPv6 全局单播范围 `(bits >> 125) == 0b001` 排除 `2001:db8::/32`、`2001:2::/48`、`2001::/23`、`100::/64`），同时顺手修复了当前 TS 版 `parsePublicIpv6`（`SuperDoH/src/edns.ts:82` `if (ip.includes('.')) return null`）误杀合法内嵌 IPv4 记法与 `formatIpv6Bytes`（`L32-40`）不遵循 RFC 5952 的缺陷。

---

## 第四章：`domain::rdata` 资源记录与 SVCB / HTTPS / ECH 源码审计

### 4.1 `ZoneRecordData` vs `AllRecordData` 与 RFC 3597 §4 压缩规则

在 `domain-0.13.1/src/rdata/mod.rs:192-610` 中，通过 `rdata_types!` 宏生成了两大总括枚举：

1. **支持的全量 RFC 记录类型（共 29 种常规记录 + 2 种伪记录 + 兜底）**：
   - **RFC 1035 基础类型（`rdata/rfc1035/`）**：`A`、`Cname`、`Hinfo`、`Mb`、`Md`、`Mf`、`Mg`、`Minfo`、`Mr`、`Mx`、`Ns`、`Null`、`Ptr`、`Soa`、`Txt`（`TxtBuilder` 支持把任意长切片自动按 255 字节切分为多段 `CharStr`，`Txt::as_flat_slice` 对单段 TXT 提供零拷贝切片直取，`txt.rs:92-109, 228-234`）。
   - **IPv6 与命名扩展**：`Aaaa`（RFC 3596）、`Dname`（RFC 6672）、`Srv`（RFC 2782）、`Naptr`（RFC 3403）、`Rp`（RFC 1183）。
   - **SVCB / HTTPS 服务绑定**：`Svcb`、`Https`（RFC 9460）。
   - **安全、证书与区域完整性**：`Caa`（RFC 8659）、`Tlsa`（RFC 6698）、`Sshfp`（RFC 4255）、`Ipseckey`（RFC 4025）、`Openpgpkey`（RFC 7929）、`Zonemd`（RFC 8976）。
   - **DNSSEC 全家桶（`rdata/dnssec.rs`、`nsec3.rs`、`cds.rs`）**：`Dnskey`（内置 `Dnskey::key_tag(&self) -> u16` RFC 4034 附录 B 计算！`dnssec.rs:155-177`）、`Rrsig`、`Nsec`、`Ds`、`Nsec3`、`Nsec3param`、`Cds`、`Cdnskey`。
   - **伪记录差异**：
     - `ZoneRecordData<O, N>`（`rdata/mod.rs:475`）：仅含上述 29 种区域记录 + `Unknown(UnknownRecordData<O>)`。
     - `AllRecordData<O, N>`（`rdata/mod.rs:537`）：在 29 种之外，**额外包含 `Opt(Opt<O>)` 与 `Tsig(Tsig<O, N>)`** + `Other(UnknownRecordData<O>)`。

2. **RFC 3597 §4 域名压缩规则的编译器级精准落地**：
   在 `src/rdata/macros.rs:130-190` 与 `src/rdata/mod.rs:28-38, 192-463` 中：
   - 所有记录的 **RR Owner Name** 在写入压缩目标（如 `StaticCompressor`）时，均由 `Record::compose`（`src/base/record.rs:215`）自动压缩。
   - 对于 **RDATA 内部包含的域名**：**仅有 RFC 1035 定义的 11 种 well-known 记录**（`Cname`、`Ns`、`Ptr`、`Mx`、`Soa`、`Mb`、`Md`、`Mf`、`Mg`、`Mr`、`Minfo`）重写了 `ComposeRecordData::compose_compressed_rdata` 执行域名压缩；其余所有非 RFC 1035 记录（如 `Https`、`Svcb` 的 `target`、`Srv`、`Dname`、`Rrsig::signer_name`、`Nsec`、`Tsig`）均严格以未压缩形式写出 RDATA 内部域名！因此只要在 `MessageBuilder` 中直接推入强类型 `AllRecordData` / `Cname` / `Https` 并挂载 `StaticCompressor` 或 `HashCompressor`，就能自动获得 **100% 符合 RFC 1035 & RFC 3597 的最优安全压缩**！

---

### 4.2 `domain::rdata::svcb` 深度审计（重点：`Ech` 究竟校验了什么？）

源码位于 `domain-0.13.1/src/rdata/svcb/{mod,rdata,params,value}.rs`：

1. **顶层记录 `SvcbRdata<Octs, Name>`（类型别名 `Svcb` / `Https`，`svcb/rdata.rs:34-360`）**
   - 结构：`{ priority: u16, target: Name, params: SvcParams<Octs> }`。
   - `is_alias(&self)`（`priority == 0`）与 `is_service(&self)`（`priority != 0`）。
   - 注意：`SvcbRdata::parse` **允许 AliasMode（`priority == 0`）携带非空 `params`**（RFC 9460 §2.4.2 规定发送方不应携带、但接收方收到时应忽略 `params`）。

2. **参数容器 `SvcParams<Octs>` 与有序构建器 `SvcParamsBuilder<Octs>`（`svcb/params.rs:64-650`）**
   - `SvcParams::check_slice`（`params.rs:148-174`）：校验 4 字节 `[key: u16, len: u16]` TLV 帧边界，并强制要求 **`key > last_key`（严格递增且无重复 key）**！
   - `SvcParamsBuilder<Octs>`（`params.rs:480-610`）：支持以**任意顺序**调用 `.push(&val)` 或类型化方法（`.mandatory(...)`、`.alpn(...)`、`.no_default_alpn()`、`.port(u16)`、`.ipv4hint(...)`、`.ech(...)`、`.ipv6hint(...)`），其内部维护 `(SvcParamKey, u16 offset, u16 len)` 索引表并在追加时自动按 `SvcParamKey` 插入排序并拦截重复 key（返回 `PushError::DuplicateKey`），最后 `.freeze()` 按升序拼接成合法的 `SvcParams<Octs>`！
   - 已有 `SvcParams` 的过滤/改写：`SvcParams::from_values`（`params.rs:115-134`）可直接接收一个迭代器（如过滤或替换了 `Ech` / `Alpn` 后的参数流）一键生成新的 `SvcParams`！

3. **`AllValues<Octs>` 支持的全部 10 种已知参数与校验粒度逐项核查（`svcb/value.rs`）**

| `SvcParamKey` | `domain::rdata::svcb::value` 类型与行号 | `domain` 内置 `check_slice` / `parse` 实际校验内容 | `domain` **未校验**的 RFC 9460 / 9461 / 9849 约束（当前由 `svcb.rs` / `ech.ts` 补齐） |
| :--- | :--- | :--- | :--- |
| `0` (`mandatory`) | `Mandatory<Octs>` (`L440-630`) | `slice.len() <= 65535 && slice.len() % 2 == 0` (`L472-478`) | 未拒绝空列表；未校验内部 key 严格升序去重；未禁止包含 `0` (`mandatory`) 或 `65535`；未交叉检查所列 key 是否均存在于同一 `SvcParams` 中 |
| `1` (`alpn`) | `Alpn<Octs>` / `AlpnBuilder` (`L655-920`) | 校验每个 `<1-byte len><octets>` 不越界且无尾部残余 (`L688-702`)；`AlpnBuilder::push` 拒绝空协议串与 `>255` (`L869`) | `Alpn::check_slice` **未拒绝**整个 `alpn` 值为空（0 字节）或内部出现 `len == 0` 的空协议串 |
| `2` (`no-default-alpn`) | `NoDefaultAlpn` (`L940-1020`) | 强制 `parser.remaining() == 0`（必须 0 字节，`L961-966`） | 未交叉检查同记录中是否同时存在 `alpn` 参数 |
| `3` (`port`) | `Port(u16)` (`L1030-1125`) | 强制精确 2 字节大端 `u16` (`L1057-1061`) | 完整符合 RFC 9460 |
| **`5` (`ech`)** | **`Ech<Octs>` (`L1130-1260`)** | **仅 `LongSvcParam::check_len(slice.len())`（即 `slice.len() <= 65535`，见 `L1166-1169`）！** | **完全透明字节包装**：① 未拒绝空切片（0 字节）；② 未校验外层 `uint16` `ECHConfigList` 总长前缀（`2 + list_len == slice.len()` 且 `list_len > 0`）；③ 未解析内部 RFC 9849 `0xfe0d` `ECHConfigContents`（KEM/公钥长度/CipherSuites/LDH `public_name`/扩展去重） |
| `4` (`ipv4hint`) | `Ipv4Hint<Octs>` (`L1290-1470`) | `len <= 65535 && len % 4 == 0` (`L1329-1335`) | 未拒绝 0 字节空列表 |
| `6` (`ipv6hint`) | `Ipv6Hint<Octs>` (`L1480-1660`) | `len <= 65535 && len % 16 == 0` (`L1521-1527`) | 未拒绝 0 字节空列表 |
| `7` (`dohpath`) | `DohPath<Octs>` (`L1670-1830`，包装 `octseq::Str`) | UTF-8 合法性 + `len <= 65535` (`L1705-1712`) | 未检查 RFC 6570 URI Template 语法（通常无需深检，UTF-8 已足够） |
| `8` (`ohttp`) | `Ohttp` (`L1840-1920`) | 强制精确 0 字节 (`L1864-1869`) | 完整符合 RFC 9540 |
| `9` (`tls-supported-groups`) | `TlsSupportedGroups<Octs>` (`L1930-2120`) | **`!slice.is_empty() && len <= 65535 && len % 2 == 0`** (`L1963-1971`) | 已校验非空与偶数长度（比 `Mandatory` 更严） |
| 其他未知 Key | `UnknownSvcParam<Octs>` | `len <= 65535` | `SvcParams::check_slice` 未拒绝 `key == 65535` (`SvcParamKey::INVALID`) |

> [!IMPORTANT]
> **源码级验证结论**：`domain-0.13.1/src/rdata/svcb/value.rs:1166-1169` 原文为：
> ```rust
> fn check_slice(slice: &[u8]) -> Result<(), LongSvcParam> {
>     LongSvcParam::check_len(slice.len())
> }
> ```
> 这确证了：① 当前 `packages/dns/rust/src/svcb.rs:115-210` 对 `mandatory`、`alpn`、`ipv4hint`、`ipv6hint`、`ech` 外层长度头及 `key == 65535` 的补充校验**绝非冗余，必须保留**；② 当前 `packages/dns/src/ech.ts:216-397` 在 TypeScript 中手写的完整 RFC 9849 `ECHConfigList` 解析器在 `domain` 中并无现成实现，应当在 `packages/dns/rust/src/svcb.rs`（或新模块 `ech.rs`）中基于 `octseq::Parser` 用约 90 行无拷贝 Rust 代码原生实现。

---

## 第五章：`domain::utils` 与 `base64 = 0.22.1` 源码级对比

### 5.1 `domain::utils::{base16, base32, base64}` 能力边界

源码位于 `domain-0.13.1/src/utils/`，全部支持 `#![no_std]` + `alloc`：

- **`domain::utils::base16`**（`src/utils/base16.rs`）：大小写不敏感 Hex 解码 `decode::<Vec<u8>>(s)`、大写 Hex 编码 `encode_string(bytes)` / 零分配格式化器 `encode_display(bytes)`。可直接用于 `SSHFP`、`TLSA`、`DS`、`ZONEMD` 或调试日志。
- **`domain::utils::base32`**（`src/utils/base32.rs`）：实现 RFC 4648 **Base32hex**（无填充，用于 `NSEC3` Owner Hash）。
- **`domain::utils::base64` 的两大硬伤**（`src/utils/base64.rs:1-420`）：
  1. **不支持 `base64url`**：注释明确说明（`L3-7`）仅实现 DNS zonefile 使用的标准字母表（`+`、`/`、强制 `=` 填充），无法用于 RFC 8484 DoH GET `?dns=` 参数。
  2. **不拒绝非规范尾部残余位（Non-canonical trailing bits）**：查看 `Decoder::push` 源码第 `280-301` 行：
     ```rust
     // domain-0.13.1/src/utils/base64.rs:283-294
     if self.buf[2] == PAD_MARKER {
         // Only one octet encoded.
         self.target.append_slice(&[(self.buf[0] << 2) | (self.buf[1] >> 4)])?;
         self.complete = true;
     } else {
         // Two octets encoded (buf[3] == PAD_MARKER).
         self.target.append_slice(&[
             (self.buf[0] << 2) | (self.buf[1] >> 4),
             (self.buf[1] << 4) | (self.buf[2] >> 2),
         ])?;
         self.complete = true;
     }
     ```
     它完全没有检查 `self.buf[1] & 0x0F == 0` 或 `self.buf[2] & 0x03 == 0`！这意味着像 `"AB=="` 和 `"AA=="` 都会被它解码为 `[0x00]`（可延展性/非唯一编码漏洞），不符合 `packages/dns/src/doh.ts:138-151` 与 `ech.ts:127` 的规范性校验标准。

### 5.2 `base64 = 0.22.1` 精确行为核验

`packages/dns/rust/Cargo.toml:16` 已经引入了 `base64 = { version = "0.22", default-features = false, features = ["alloc"] }`。核查 `base64-0.22.1/src/engine/general_purpose/{mod.rs:257-352, decode_suffix.rs:90-141}`：

- **高速实现**：纯 Rust `no_std + alloc`，编码与解码主循环均采用 32 字节（4 组 `u64`）循环展开查表（`mod.rs:51-123`、`decode.rs:46-88`），吞吐量达 GiB/s 级。
- **默认强制规范尾部零位校验（Canonical Trailing Bits）**：
  `GeneralPurposeConfig::new()` 默认设置 `decode_allow_trailing_bits: false`（`mod.rs:261`）。在 `decode_suffix.rs:133-141` 中：
  ```rust
  let mask = !0_u32 >> (leftover_bytes_to_append * 8);
  if !decode_allow_trailing_bits && (leftover_num & mask) != 0 {
      return Err(DecodeError::InvalidLastSymbol(
          input_index + morsels_in_leftover - 1,
          last_symbol,
      ).into());
  }
  ```
  任何尾部未使用 bit 不为 0 的输入都会精确报 `DecodeError::InvalidLastSymbol`！
- **与仓库两处 TS Base64 逻辑的精确映射**：
  1. **RFC 8484 DoH `?dns=` 参数**（对标 `packages/dns/src/doh.ts:125-211`）：直接使用预定义常量 **`base64::engine::general_purpose::URL_SAFE_NO_PAD`**（`mod.rs:341`），它同时强制 `alphabet::URL_SAFE`、`DecodePaddingMode::RequireNone`（含 `=` 即报 `InvalidPadding`）、拒绝 `len % 4 == 1`（报 `InvalidLength`）、拒绝非零残余 bit（报 `InvalidLastSymbol`），与 `decodeDnsBase64Url` 语义 **100% 字节级一致**！
  2. **ECH 配置输入解析**（对标 `packages/dns/src/ech.ts:111-186` `decodeBase64String`，同时接受 canonical 标准 Base64 或无填充 Base64url，禁止混用字母表与空白符）：在 Rust 中先 trim ASCII 空白，若含 `=` 或 `+`/`/` 则用 `STANDARD` 解码，否则用 `URL_SAFE_NO_PAD`（或 `STANDARD_NO_PAD` 当不含 `-`/`_` 时）解码，5 行代码即可替代 TS 侧 75 行字符扫描与 `atob` 桥接。

---

## 第六章：对照 `packages/dns` 与 `SuperDoH` 现有手写轮子的全量审计与 WASM `wire -> wire` 重构蓝图

### 6.1 当前 Rust WASM 层（`packages/dns/rust/src/*`）自身待修复项

在扩展新接口前，现有 7 个 Rust 源文件存在以下 5 个具体问题应当优先修正：

| 位置 | 现状问题 | 修复方案 |
| :--- | :--- | :--- |
| `packages/dns/rust/src/message.rs:213, 278` | `encode_wire` 使用裸 `Vec<u8>` 且预先将 RDATA 编码为 `UnknownRecordData`，导致**发出的所有报文 0% 域名压缩** | 将 `Target` 换为 `StaticCompressor::new(Vec::with_capacity(est_cap))`（记录数 `> 16` 时可切 `HashCompressor`），并让已知 RFC 1035 类型（`A`/`Aaaa`/`Cname`/`Ns`/`Ptr`/`Mx`/`Soa`/`Txt`/`Https`/`Svcb`）直接推入强类型 `RecordData` 而非先转 `UnknownRecordData` |
| `packages/dns/rust/src/message.rs:215, 407` | `b.set_push_limit(65535)` 因 `domain` 内部 `new_pos >= self.limit` 差一比较，误杀合法的 `65535` 字节报文 | 改为 `b.set_push_limit(65536)`（或依赖 `StreamTarget` / 显式检查 `wire.len() > 65535`） |
| `packages/dns/rust/src/message.rs:95-98` & `validation.rs:50-53` | 分别调用 `msg.question()`、`msg.answer()`、`msg.authority()`、`msg.additional()`、`msg.opt()`，导致变长 Section 被重复遍历 3–5 遍 | 统一改用 `let (questions, answers, authorities, additionals) = msg.sections()?;`，并在遍历 `additionals` 时顺便捕获 `OPT` 记录（单趟完成） |
| `packages/dns/rust/src/edns.rs:161` | 解析 `OPT` 的 `Padding` 选项时强制要求字节全为 `0`（`raw.iter().any(\|&b\| b != 0)`），若上游返回非零随机填充会导致整包 `parseMessage` 失败 | 按 RFC 7830 §3.1 与 `domain::base::opt::Padding::parse` 规范，解析接收侧 `Padding` 时只记录长度，不拒绝非零填充字节 |
| `packages/dns/rust/src/edns.rs:2` & `svcb.rs:8` | 使用已标记 `#[deprecated]` 的 `domain::base::net::{IpAddr, Ipv4Addr, Ipv6Addr}` | 改为 `use core::net::{IpAddr, Ipv4Addr, Ipv6Addr};` |

---

### 6.2 TypeScript 侧手写轮子与跨界开销全量对照表

| TS 文件与行号 | 当前 TS 手写逻辑 / 跨界瓶颈 | 对应的 `domain` / `core::net` / `base64` 原生能力 | 潜在 Bug 或性能损耗 |
| :--- | :--- | :--- | :--- |
| `packages/dns/src/core.ts:293-338` | `normalizeDomainName`：手写反斜杠奇偶计数去尾部 `.` + ASCII 小写转换 | `Name::<Array<255>>::from_str` + `compose_canonical` / 规范文本格式化 | **语义缺陷**：TS 实现未解码 RFC 1035 `\DDD` 十进制转义（如 `\065.example.com` 不会归一为 `a.example.com`），也未校验单 label `<=63` 与总长 `<=255` |
| `packages/dns/src/core.ts:420-438` | `buildResponse`：要求先把查询 wire `parseMessage` 成完整 JS 对象树，克隆 questions 再 `encodeMessage` | `MessageBuilder::start_answer` + 显式 `RA`/`CD` 同步 + `StaticCompressor` | 完整的 `wire -> JSON -> JS Object -> JSON -> wire` 往返 |
| `packages/dns/src/core.ts:807-834` | `padMessage`：先调一次 `encodeMessage` 仅为了测算 `baseLength`，修改 JS OPT 数组后由调用方**再调第二次 `encodeMessage`** | `packages/dns/rust/src/message.rs:368-393` 原本就已支持单趟 `pad_block_size`！或提供纯 `wire -> wire` 的 `pad_message_wire(wire, block_size)` | **200% 重复序列化开销**：两次完整 JSON 序列化 + 两次 WASM 报文构建 |
| `packages/dns/src/core.ts:131-262` & `editor.ts:1-374` | `serializeMessage` / `normalizeBinaryViews` / `DnsEditor`：递归遍历整个 JS 对象树把 `Uint8Array` 转为 `number[]` 再 `JSON.stringify` | 对高频固定操作提供 `wire -> wire` 原生函数；若保留通用对象接口，至少避免在 DoH 热路径实例化 `DnsMessage` | 大量短命 JS 数组与字符串分配，GC 压力显著 |
| `packages/dns/src/doh.ts:125-211` | `encodeDnsBase64Url` / `decodeDnsBase64Url`：85 行正则、`btoa`/`atob`、字符替换、手写 `isCanonicalBase64UrlTail`、逐字节 `charCodeAt` 循环 | `base64 = 0.22.1` 的 `URL_SAFE_NO_PAD` | 多次中间字符串拷贝与逐字符 JS 循环 |
| `packages/dns/src/doh.ts:557-585` & `SuperDoH/src/doh.ts:126-155` | `validateQueryWire`：为了校验客户端查询并读取首个 Question/EDNS 状态，调用完整 `parseMessage(wire)`（解码全包所有 Section 成 JSON）；`buildJsonQueryWire` 后又用 `DataView` 手动回填随机 ID | 轻量级 `inspect_query_wire` 或一步到位的 `prepare_doh_query_wire`（基于 `Message::from_slice` + `sections()`） | 每个入站 DoH 请求无谓执行完整 JSON 序列化与 `JSON.parse` |
| `packages/dns/src/doh.ts:762-815` | `finalizeResponse`：要求响应与原查询都已解析为 JS `DnsMessage`，仅用于对齐 `ID`/`RD`/`CD` 并在 Question 不一致时清空 `AD` 与过滤 `RRSIG` | `finalize_response_wire(resp_wire, query_wire, pad_block_size)`（若无需剥离 `RRSIG` 且无 padding，甚至只需原地修改前 4 字节 Header；需剥离或补齐 OPT padding 时走 `Message::copy_records`） | 将最常见的“仅改 12 字节 Header 中几个 bit”膨胀成了整包 JSON 编解码！ |
| `packages/dns/src/ech.ts:90-397` | 300+ 行手写 Base64/Base64url 规范解码器 + `Cursor` 二进制读取器 + RFC 9849 `0xfe0d` `ECHConfigList` 解析 + LDH `public_name` 校验 | `base64 0.22.1` + `octseq::Parser` 原生 Rust `validate_and_parse_ech_config_list` | 维护两套二进制协议解析器，且在 `setHttpsEch` 时重复跨界验证 |
| `SuperDoH/src/ech.ts:70-92, 237-337` & `SuperDoH/src/profile.ts:252-353` | `applyHttpsEchPolicy` / `injectHttpsEch`：把上游 HTTPS 响应 `parseMessage` 成 JS 对象，对每条 `HTTPS` 记录反复调 `getSvcParam`/`setSvcParam`/`setHttpsEch`（每次都是独立 WASM JSON 调用！），最后再 `encodeResponseJson` | 单一 `wire -> wire` 函数 `apply_https_ech_policy_wire`（`Message::copy_records` + `Https::parse` + `SvcParamsBuilder` + `StaticCompressor`） | **每条 HTTPS 查询触发 5–10 次 WASM/JSON 往返**，且重编码后丢失域名压缩！ |
| `packages/dns/src/tcp.ts:37-169` | `frameTcpMessage` / `unframeTcpMessage` / `createTcpFramer`：手写 2 字节大端长度头拼装与流式拆包 | 发送侧构建直接用 `domain::base::StreamTarget` 零拷贝直出带 2 字节头切片；接收侧流式 `createTcpFramer` **保留在 TS Sans-I/O 层更优**（避免半包跨 WASM 反复拷贝） | `frameTcpMessage` 每次额外分配 `2 + wire.length` `Uint8Array` 并整包 `set` 拷贝 |
| `SuperDoH/src/edns.ts:32-182` | 手写 `parsePublicIpv4`、`parsePublicIpv6`、`formatIpv6Bytes`、`isFirstQuestionClassIn`（手写 `wire[12..]` 域名标签跳过循环） | `core::net::{IpAddr, Ipv4Addr, Ipv6Addr}` + `Message::from_slice` | **现存缺陷**：① `parsePublicIpv6` 拒绝合法的 `::ffff:a.b.c.d` / `64:ff9b::8.8.8.8` 点分内嵌记法；② `formatIpv6Bytes` 输出非 RFC 5952 未压缩十六进制 |
| `SuperDoH/src/edns.ts:184-237` | `prepareQuery`：克隆 JS `ParsedMessage` -> `setEdns` -> `setEcs`（WASM JSON 调用 1） -> `encodeMessage`（WASM JSON 调用 2） | `prepare_query_wire`（`Message::from_slice` + `OptBuilder` + `ClientSubnet::new` + `StaticCompressor`） | 每次转发上游前多次 JSON 序列化与 JS 深拷贝 |
| `SuperDoH/src/edns.ts:239-331` & `SuperDoH/src/cidr.ts:1-351` | `evaluateUpstreamResponse`：先调 `matchResponse`（WASM 扫描第 1 遍 + JSON）-> 再调 `extractIps`（WASM 扫描第 2 遍 + JSON）-> 在 JS 中用 350 行手写 `BigInt` 128-bit 区间二分搜索匹配 CIDR！ | 合并为单遍扫描 + Rust 原生 `CidrSet`（基于 `[u32; 2]` 与 `[u128; 2]` 扁平连续值数组二分查找，零 `BigInt` 堆对象） | 双遍扫描同一响应报文 + V8 `BigInt` 堆分配 |
| `SuperDoH/src/edns.ts:333-423` | `buildServfailWire` / `buildIpResponseWire`：把 `Uint8Array` 原始 IP 字节拼成字符串（`${b[0]}.${b[1]}...`），塞进 JS 对象 `JSON.stringify` 传进 WASM，让 Rust 再把字符串 `FromStr` 解析回 `Ipv4Addr`/`Ipv6Addr`！ | `build_error_response_wire` / `build_ip_response_wire`（直接传 `&[u8]` 4/16 字节切片 + `MessageBuilder::start_answer` + `A::new` / `Aaaa::new` + `ExtendedError` + `StaticCompressor`） | 典型的跨语言序列化反模式（Bytes $\to$ String $\to$ JSON $\to$ String $\to$ IpAddr $\to$ Bytes）且无域名压缩 |

---

### 6.3 推荐在 `packages/dns/rust/src/lib.rs` 暴露的高杠杆原生 WASM API 设计清单

按照对 DoH 数据面延迟、内存分配和代码精简度的收益比，建议分三级（P0 / P1 / P2）在 `packages/dns/rust/src/lib.rs` 暴露以下 `#[wasm_bindgen]` 原生接口（核心原则：**数据面坚持 `wire (&[u8]) -> wire (Vec<u8>)`，彻底将 JSON 移出请求转发热路径**）：

#### P0-1：入站查询一站式校验与上游查询线格式准备 `prepare_doh_query_wire`
- **替代目标**：`SuperDoH/src/doh.ts:126-155` + `packages/dns/src/doh.ts:557-585` + `SuperDoH/src/edns.ts:32-237`。
- **推荐签名**：
  ```rust
  #[wasm_bindgen(js_name = prepareDohQueryWire)]
  pub fn prepare_doh_query_wire(
      query_wire: &[u8],
      upstream_id: u16,
      client_ip: Option<String>, // 例如 CF-Connecting-IP，Rust 内用 core::net 解析并过滤非公网地址
      ecs_v4_prefix: u8,         // 0 表示剥离/禁用 ECS；例如 24
      ecs_v6_prefix: u8,         // 例如 56 或 48
      preserve_client_ecs: bool, // 客户端自带合法 ECS 时是否保留
      udp_payload_size: u16,     // 例如 4096
      dnssec_ok: bool,           // 例如 true
      tcp_framed: bool,          // 若为 true，底层包一层 StreamTarget 直出 TCP 2 字节长度帧！
  ) -> Result<PreparedQueryResult, JsError>
  ```
  其中轻量返回值（或定长元数据 + `Vec<u8>`）包含：`upstream_wire: Vec<u8>`、`original_id: u16`、`qname_normalized: String`、`qtype: u16`、`qclass: u16`、`ecs_applied: bool`。
- **`domain` 内部组合方式**：
  1. `Message::from_slice(query_wire)` $\to$ 校验 `!qr()`、`opcode == Query`、`qdcount >= 1`，单趟 `msg.sections()` 校验所有 Section 格式合法（含 `OPT` 唯一性与已有 `ClientSubnet` 检查）。
  2. 使用 `StaticCompressor::new(...)`（若 `tcp_framed` 则内嵌 `StreamTarget`）创建 `MessageBuilder`，拷贝 Header（替换 `id = upstream_id`）与 Questions，保留非 `OPT` 附加记录，通过 `OptBuilder` 写入 `udp_payload_size`、`dnssec_ok`，按策略保留客户端 ECS 或用 `core::net::IpAddr` + `ClientSubnet::new` 注入掩码后的公网 ECS（剥离客户端 `Padding` / `Cookie` 等逐跳选项）。

#### P0-2：纯线格式 HTTPS / SVCB ECH 策略改写 `apply_https_ech_policy_wire`
- **替代目标**：`SuperDoH/src/ech.ts:70-92, 237-337` + `SuperDoH/src/profile.ts:252-353`。
- **推荐签名**：
  ```rust
  #[wasm_bindgen(js_name = applyHttpsEchPolicyWire)]
  pub fn apply_https_ech_policy_wire(
      response_wire: &[u8],
      ech_config_list: &[u8], // 预校验好的原始 ECHConfigList wire bytes（启动/缓存时解析一次即可！）
      overwrite_existing_ech: bool,
      ensure_h3_alpn: bool,
  ) -> Result<HttpsPolicyWireResult, JsError>
  ```
  返回枚举状态（`Unchanged` / `Rewritten(Vec<u8>)` / `NeedsFallbackQuery` — 例如当 Answer 为 NOERROR 但无有效 ServiceMode HTTPS 记录或被剥离时通知上层回退查询）。
- **`domain` 内部组合方式**：
  1. 先用 `Message::from_slice` + `msg.answer()` 零拷贝快速扫描是否存在需要改写的 `Rtype::HTTPS` 记录；若无需修改，**零拷贝直接返回 `Unchanged`**（完全不重编码原响应！）。
  2. 若需注入/改写 ECH 或补齐 `h3` ALPN：使用 `StaticCompressor::new(Vec::with_capacity(response_wire.len() + ech_config_list.len() + 32))` 创建 `MessageBuilder`，通过 `msg.copy_records(...)` 流式拷贝所有记录，仅在匹配目标 `Https` 记录时用 `SvcParamsBuilder` 重建 `Alpn`（`AlpnBuilder`）与 `Ech::from_slice(ech_config_list)`，最后原样保留响应 `OPT` 记录并启用 RFC 1035 域名压缩写出！**从 5–10 次 JSON 往返降为 1 次纯内存流式拷贝**。

#### P0-3：出站响应收尾、错误响应与合成 IP 响应构建（3 个纯 `wire -> wire` 函数）
- **替代目标**：`packages/dns/src/doh.ts:762-815` (`finalizeResponse`)、`packages/dns/src/core.ts:807-834` (`padMessage`)、`SuperDoH/src/edns.ts:333-423` (`buildServfailWire` / `buildIpResponseWire`)。
- **推荐函数**：
  1. **`finalize_response_wire(response_wire: &[u8], original_query_wire: &[u8], pad_block_size: u16) -> Result<Vec<u8>, JsError>`**：
     - 快速路径：若 `pad_block_size == 0` 且 `response.question() == query.question()`（正常 99.9% 场景），仅拷贝 `response_wire` 并原地对齐前 4 字节中的 `ID`、`RD`、`CD`（若查询未请求 `DO` 且需清理，或按需处理），**耗时亚微秒级，零解析重编码**！
     - 慢速路径（需要按 `pad_block_size` 添加 RFC 8467 块填充，或 Question 不匹配需剥离 `AD` 与 `RRSIG`）：用 `Message::copy_records` 过滤 `Rtype::RRSIG`，在 `OptBuilder` 中单趟计算剩余对齐字节调用 `opt.padding(pad_len)`（彻底消灭 `padMessage` 的双重编码）。
  2. **`build_error_response_wire(query_wire: &[u8], rcode: u16, ede_code: Option<u16>, ede_text: Option<&str>, pad_block_size: u16) -> Result<Vec<u8>, JsError>`**：
     - 内部校验 `rcode <= 0x0FFF` 后使用 `OptRcode::masked_from_int(rcode)`（避开上游 `checked_from_int` Bug！），基于 `StaticCompressor` 构建，拷贝合法 Question，显式设置 `QR=1, RA=1, RD=query.rd(), CD=query.cd()`，若存在扩展 RCODE、EDE 或客户端携带了 `OPT` 则写入 `OptBuilder`（`set_rcode` + `extended_error` + `padding`）。
  3. **`build_ip_response_wire(query_wire: &[u8], ip_bytes: &[u8], ttl: u32, pad_block_size: u16) -> Result<Vec<u8>, JsError>`**：
     - 直接接收 4 字节（`Ipv4Addr::from_octets` $\to$ `A::new`）或 16 字节（`Ipv6Addr::from` $\to$ `Aaaa::new`）二进制切片，配合 `StaticCompressor` 自动将 Answer 记录的 Owner Name 压缩为指向偏移 `0xC00C` 的 2 字节指针！

#### P1-1：原生 `WasmCidrMatcher` 与单遍上游响应评估 `evaluate_upstream_response_wire`
- **替代目标**：`SuperDoH/src/cidr.ts:1-351` + `SuperDoH/src/edns.ts:239-331`。
- **设计方案**：
  - 在 Rust 中定义 `#[wasm_bindgen] pub struct WasmCidrSet`，在构建期使用 `core::net::{Ipv4Addr, Ipv6Addr}` 的 `to_bits()` 将 CIDR 列表编译并合并为两个有序不重叠区间数组：`v4_ranges: Box<[(u32, u32)]>` 与 `v6_ranges: Box<[(u128, u128)]>`（纯连续值内存，零 GC 对象）。
  - 提供单遍扫描函数 `evaluate_upstream_response_wire(resp_wire: &[u8], matcher: Option<&WasmCidrSet>, check_cnames: bool)`：在 **同一次** `msg.sections()` 遍历中同时提取 RCODE、Answer `A`/`AAAA` 字节、CNAME 链与 `OPT` EDE，并直接在 Rust 内调用 `binary_search_by` 命中 `WasmCidrSet`！原本的 `matchResponse` + `extractIps` + JS `BigInt` 三阶段流水线合并为单次无 JSON 调用。

#### P1-2：RFC 9849 `ECHConfigList` 原生校验器与高速 Base64 / Base64url 辅助函数
- **替代目标**：`packages/dns/src/ech.ts:90-397` + `packages/dns/src/doh.ts:125-211`。
- **设计方案**：
  - 在 `packages/dns/rust/src/svcb.rs`（或新模块 `ech.rs`）中利用 `octseq::Parser` 实现完整的 RFC 9849 `parse_ech_config_list(&[u8])`（校验外层 `u16` 长度头、`version == 0xfe0d`、`contents` 子 `Parser`、`kem_id` / X25519 `0x0020` 公钥 `32` 字节约束、非空 4 字节对齐 `cipher_suites`、LDH 非点开头结尾 `public_name`、以及 `extensions` 升序/去重）。同时可将该校验接入 `svcb.rs` 的严格模式！
  - 基于 `base64 = 0.22.1` 暴露 `encode_dns_base64url(&[u8]) -> String` 与 `decode_dns_base64url(&str) -> Result<Vec<u8>, JsError>`。

#### P2：保留在 TypeScript 层的合理边界（不建议强行塞入 WASM 的部分）
- **`packages/dns/src/tcp.ts` 中的流式拆包器 `createTcpFramer`**：TCP `ReadableStream` 分片到达具有异步跨 chunk 状态；在 TS 层维护几百字节的 `Uint8Array` 滑动头并在凑齐完整 `2 + msgLen` 后再把完整报文切片送入 WASM，比每个碎片 chunk 都跨界拷贝进 WASM 线性内存更高效、更符合 Sans-I/O 架构。发送侧只需利用 `domain::base::StreamTarget` 让 WASM 构建函数直接支持 `tcp_framed: bool` 即可消除发送侧二次拷贝。
- **DoH HTTP Header / Cache-Control / 路由调度逻辑**（`SuperDoH/src/{index,upstream,doh}.ts`）：HTTP 状态码映射、`Cache-Control: max-age=<min_ttl>`（其中 `min_ttl` 可由上述 `wire` 函数顺带返回 `u32`）及 `fetch` 超时重试天然属于 Cloudflare Workers JS 运行时职责。

---

## 附录：关键源码索引速查表

| 主题 | 精确文件路径与行号 |
| :--- | :--- |
| `domain 0.13.1` Feature 定义与依赖树 | `domain-0.13.1/Cargo.toml:43-180, 325-435`（`siphasher` 见 `L401-403`） |
| `domain` `#![no_std]` 根配置与 12 模块声明 | `domain-0.13.1/src/lib.rs:184-236` |
| `octseq 0.6.1` `Octets` / `OctetsBuilder` / `Parser` / `Array` | `octseq-0.6.1/src/{octets.rs:32-255, builder.rs:40-350, parse.rs:19-350, array.rs:15-202}` |
| `Message` 零拷贝解析、`sections()`、`canonical_name()`、`copy_records()` | `domain-0.13.1/src/base/message.rs:208-214, 387-403, 428-441, 519-563, 615-655` |
| `MessageBuilder::start_answer` 标志位与 `.flatten()` 陷阱 | `domain-0.13.1/src/base/message_builder.rs:244-262` |
| `MessageBuilder::set_push_limit` `>=` 差一陷阱 | `domain-0.13.1/src/base/message_builder.rs:494-498`（对比仓库 `packages/dns/rust/src/message.rs:215, 407`） |
| `StreamTarget` 原生 TCP 2 字节长度头帧封装 | `domain-0.13.1/src/base/message_builder.rs:1874-2028` |
| `StaticCompressor` / `TreeCompressor` / `HashCompressor` | `domain-0.13.1/src/base/message_builder.rs:2049-2221, 2237-2444, 2460-2719` |
| **上游 Bug**：`OptRcode::checked_from_int` 掩码写反 | `domain-0.13.1/src/base/iana/rcode.rs:511-525, 638-644` |
| EDNS(0) `Opt`、`ClientSubnet`、`ExtendedError`、`Cookie`、`Padding` | `domain-0.13.1/src/base/opt/{mod.rs:89-610, subnet.rs:64-258, exterr.rs:42-310, cookie.rs:126-645, padding.rs:66-72}` |
| `Name`、`ParsedName` 防环压缩解析、`NameBuilder` `\DDD` 转义 | `domain-0.13.1/src/base/name/{absolute.rs, parsed.rs:168-235, builder.rs:285-410, label.rs:435-485}` |
| `ZoneRecordData` / `AllRecordData` 与 RFC 3597 §4 压缩清单 | `domain-0.13.1/src/rdata/mod.rs:28-38, 192-610`、`src/rdata/macros.rs:130-190` |
| `Svcb` / `Https`、`SvcParamsBuilder` 自动排序、`Ech::check_slice` | `domain-0.13.1/src/rdata/svcb/{rdata.rs:34-360, params.rs:148-174, 480-610, value.rs:1166-1169}` |
| `domain::utils::base64` 缺少尾部非零位校验 | `domain-0.13.1/src/utils/base64.rs:3-7, 280-301` |
| `base64 0.22.1` `URL_SAFE_NO_PAD` 与规范尾部零位校验 | `base64-0.22.1/src/engine/general_purpose/{mod.rs:257-352, decode_suffix.rs:90-141}` |
