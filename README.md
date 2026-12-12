# Xray-core 分支指南（jadrens/Xray-core）

本仓库为 [XTLS/Xray-core](https://github.com/XTLS/Xray-core) 的个人增强分支，基于上游 **[v26.11.9](https://github.com/XTLS/Xray-core/releases/tag/v26.11.9)**（commit `676eaf6`）构建，使用 **Go 1.27**（见 [`go.mod`](go.mod)）。

> **设计原则**：本分支所有新增协议与传输特性均默认关闭（**opt-in**）。在未显式配置相应开关时，核心行为与配置格式与上游 Xray-core v26.11.9 保持完全兼容；仅上行边界校验与热路径性能优化默认启用。

---

## 目录

- [特性总览](#特性总览)
- [1. REALITY ECH-Splice（单握手 TCP 直通拼接）](#1-reality-ech-splice单握手-tcp-直通拼接)
- [2. VLESS Vision Seed（可控节奏填充与前缀整形 Scheme）](#2-vless-vision-seed可控节奏填充与前缀整形-scheme)
- [3. Hysteria QUIC 0-RTT 模式](#3-hysteria-quic-0-rtt-模式)
- [4. TCP Fast Open NAT 兼容性拆分写（tfo-mitigation-split-write）](#4-tcp-fast-open-nat-兼容性拆分写tfo-mitigation-split-write)
- [5. DNS-over-TLS 本地直连上游（tls+local://）](#5-dns-over-tls-本地直连上游tlslocal)
- [6. 默认启用的安全加固与热路径性能优化](#6-默认启用的安全加固与热路径性能优化)
- [7. 仓库分支说明](#7-仓库分支说明)
- [8. 编译与测试指南](#8-编译与测试指南)
- [9. 许可协议与致谢](#9-许可协议与致谢)

---

## 特性总览

| 模块 / 特性 | 配置入口 | 默认状态 | 核心作用 |
| --- | --- | --- | --- |
| **REALITY ECH-Splice (Wire v4)** | `realitySettings.enable-ech-splice` + `spliceSecret` | 关闭（opt-in） | 对 TCP 上的 TLS 1.3 流量消除双层 TLS 握手开销，同端口无感兼容标准 REALITY，支持 0-RTT 原地升级与 `splice(2)` 零拷贝 |
| **VLESS Vision Seed** | `settings.visionSeed` / `users[].visionSeed` | 关闭（opt-in） | 对 Vision 初始帧施加可控随机填充、延时节奏或逐包长度整形 `scheme`，单向生效无需对端配合 |
| **Hysteria QUIC 0-RTT** | `hysteriaSettings.enableZeroRtt` + `tlsSettings.enableSessionResumption` | 关闭（opt-in） | 启用 QUIC 0-RTT 建连与早期流发送，内置 `Err0RTTRejected` 自动缓冲重放恢复 |
| **TFO 拆分写缓解** | `sockopt["tfo-mitigation-split-write"]` | 关闭（opt-in） | 开启 TFO 时将 `2–1460` 字节的首包无休眠拆为两次 `Write()`，绕过部分 NAT/防火墙 TFO 状态机缺陷 |
| **DoT 本地直连 DNS** | `dns.servers` 中的 `tls+local://` | 按配置启用 | 直连系统网络发起 RFC 7858 DNS-over-TLS（默认 853 端口，支持 `?serverName=`） |
| **安全加固与热路径优化** | 内置（无需配置） | **默认启用** | REALITY Vision 上行 TLS 1.3 记录边界校验；XUDP/MUX/VLESS 打包合并、反射偏移缓存与 `splice(2)` 优化 |

---

## 1. REALITY ECH-Splice（单握手 TCP 直通拼接）

### 核心原理

在传统 VLESS + REALITY + Vision 代理中，内层应用 TLS 1.3 流量仍需先完成外层 REALITY 握手与会话协商。**ECH-Splice** 面向 TCP 上的 TLS 1.3 流量消除外层 REALITY 握手及额外加解密开销：

1. **客户端探测与封装**：客户端对新建 TCP 流先尝试读取应用首包（超时 `200ms`）。若首包为完整的 TLS 1.3 `ClientHello`，客户端跳过外层 REALITY 握手直接连接服务端 TCP，并将外层 `ClientHello` 的 SNI 改写为伪装域名（`realitySettings.serverName`），把经过认证加密的 Wire v4 目标地址与路由元数据写入 RFC 9849 ECH 扩展（`0xfe0d`）。
2. **服务端同端口分流**：服务端在进入标准 REALITY 握手前由 `SpliceHandler` 嗅探首包；若 ECH-Splice 校验通过，则剥离 ECH 伪装并还原原始 `ClientHello` 直通转发目标；若未命中或解密失败，则通过无损 `PrefixConn` 将已读取字节原样交回标准 REALITY 服务端流程——**无需额外端口**。

### Wire v4 协议特性

- **认证加密**：采用 `AES-128-CTR + HMAC-SHA256[:8]`（Encrypt-then-MAC 8 字节认证标签），结合 X25519 临时密钥与 HKDF-SHA256，密钥派生与认证绑定 `spliceSecret` 及完整外层 `ClientHello` AAD。
- **防重放与时间窗**：使用 3 字节取模时间戳（`ts24`）配合时间窗校验（`spliceMaxTimeDiff`）和 64 分片重放缓存（每分片上限 `8192` 条目）。
- **2 字节用户短 ID 路由**：客户端写入由规范化 VLESS UUID 派生的 16 位短 ID（`DeriveUserShortID`，基于 `"xray-ech-uid-v4:"` 的 SHA-256 前两字节），服务端实现 O(1) 用户查找，完整保留 VLESS 用户的流量统计、访问日志与分级策略。
- **载荷压缩与流量形态对齐**：支持 SNI 去重、443 默认端口省略、128 槽静态域名分词器（`0x80..0xFF`）、Chrome GREASE `origECH` 紧凑编码，以及 `{144, 176, 208, 240}` 字节 GREASE 长度桶对齐（超出 240 字节按 32 字节对齐）。

### 0-RTT 原地 TLS 1.3 + Vision 升级

当服务端向目标站发送还原后的 `ClientHello` 后，若目标站返回 **TLS 1.2** 或 **HelloRetryRequest（HRR）** 导致无法直接进入 TLS 1.3 直通：
- 服务端与客户端不会直接断开重连，而是在**同一条已建立的 TCP 连接上原地执行 0-RTT TLS 1.3 握手**（服务端返回带 `UpgradeTag` 的合成 TLS 1.3 `ServerHello`），并自动套用 Vision 帧封装（关闭 XTLS 直通），避免额外连接重试 RTT。

### 路由集成与零拷贝

- 服务端通过 Xray `Dispatcher` 分发连接，入站标识为 `inbound.Name = "reality-ech-splice"`，完整支持路由规则、流量探测（`sniffing`）、用户流量统计以及 `freedom` 出站默认的私网拦截策略（`defaultBlockPrivateRule`）。
- 在 Linux / Android 平台上，当直通连接确认后，`freedom` 出站可直接使用 `splice(2)`（`ReadFrom`）进行内核态零拷贝转发。

### 自动回退与熔断保护

以下情况会自动、无感地回退至标准 VLESS-REALITY-Vision：
- 客户端未能在 `200ms` 内读到首包（如服务端先发协议）、首包非 TLS、目标为已知明文端口（`21, 22, 23, 25, 80, 110, 143, 587, 3306, 5432, 6379, 11211, 27017`）、或检测到 TLS PSK / EarlyData；
- 目标不支持 TLS 1.3、遇到不可恢复探测异常，或服务端因时钟偏差 / 重放缓存满拒绝连接。

客户端内置双层保护机制：
- **目标缓存**：已知非 TLS 1.3 目标缓存 `10 分钟`（直接走标准 REALITY 并禁用 XTLS）；非 TLS 首包 / 跳过直通目标实行 `30 秒` 至 `10 分钟` 指数退避。
- **ServerHello 后熔断器**：监测 `ServerHello` 之后的致命或加密 TLS Alert 及 `5 秒` 内早期异常断连；若 `30 秒` 内连续失败 `2 次` 即触发熔断（跳过直通走标准 REALITY），熔断时长按 `30 秒` 至 `5 分钟` 指数退避，排查密钥或伪装域名是否一致或存在中间劫持。

### 配置字段（`streamSettings.realitySettings`）

| 字段 | 适用端 | 类型 | 说明 |
| --- | --- | --- | --- |
| `enable-ech-splice` | 服务端 & 客户端 | `bool` | 启用开关，默认 `false`（兼容驼峰别名 `enableEchSplice`）。设为 `false` 时可保留 `spliceSecret` 而不启用功能 |
| `spliceSecret` | 服务端 & 客户端 | `string` | 共享预置密钥。启用时**必填且长度至少 8 个字符**，客户端与服务端必须一致 |
| `spliceMaxTimeDiff` | 服务端（可选） | `uint64` | 允许的最大时间戳偏差（单位毫秒）。未设置时沿用 `maxTimeDiff`，默认 `60000` ms，最小强制 `5000` ms |

> 客户端同时要求在 `realitySettings` 中配置非空域名 `serverName`（不可为 IP 字面量）和有效的 `publicKey`。

### 关键前提与注意事项

1. **传输限制**：仅适用于 **VLESS** + `network: "raw"` / `"tcp"`（不可配置 `rawSettings.header` / `tcpSettings.header`）+ `security: "reality"`、`encryption: "none"` 且非 Reverse 的 TCP 流量。
2. **客户端必须启用 `fakeDns`**：客户端通过 `FakeDNSEngine` 将 FakeIP 还原为真实目标域名；若遇到未映射的 FakeIP 会被直接阻断以防目标泄露。若客户端未启用 `fakeDns`，ECH-Splice 会自动跳过并走标准 VLESS-REALITY。
3. **16 位用户短 ID 冲突校验**：仅当入站启用 `enable-ech-splice: true` 时激活；若同一个入站下存在两个不同 UUID 派生出相同的 16 位短 ID，启动或动态添加用户将被拒绝（更换其中一个 UUID 即可）。
4. **服务端 SSRF 防护**：拒绝目标端口 `0`、未指定地址 / 组播 / IPv4-mapped IPv6 / 带 zone 的 IP、FakeIP 网段以及内部域名 `v1.mux.cool` / `v1.rvs.cool`。

### 配置示例

**服务端（`inbounds`）：**

```json
{
  "inbounds": [
    {
      "listen": "0.0.0.0",
      "port": 443,
      "protocol": "vless",
      "settings": {
        "clients": [
          {
            "id": "11111111-2222-3333-4444-555555555555",
            "flow": "xtls-rprx-vision",
            "email": "user@example.com"
          }
        ],
        "decryption": "none"
      },
      "streamSettings": {
        "network": "raw",
        "security": "reality",
        "realitySettings": {
          "target": "www.example.com:443",
          "serverNames": ["www.example.com"],
          "privateKey": "REPLACE_WITH_SERVER_PRIVATE_KEY",
          "shortIds": ["0123456789abcdef"],
          "enable-ech-splice": true,
          "spliceSecret": "replace-with-strong-shared-secret",
          "spliceMaxTimeDiff": 60000
        }
      },
      "sniffing": {
        "enabled": true,
        "destOverride": ["http", "tls"]
      }
    }
  ]
}
```

**客户端（需包含 `fakeDns`、`dns` 与入站 `fakedns` 嗅探）：**

```json
{
  "fakeDns": [
    {
      "ipPool": "198.18.0.0/15",
      "poolSize": 65535
    }
  ],
  "dns": {
    "servers": [
      "fakedns"
    ]
  },
  "inbounds": [
    {
      "tag": "socks-in",
      "listen": "127.0.0.1",
      "port": 10808,
      "protocol": "socks",
      "settings": {
        "udp": true
      },
      "sniffing": {
        "enabled": true,
        "destOverride": ["http", "tls", "fakedns"]
      }
    }
  ],
  "outbounds": [
    {
      "tag": "proxy",
      "protocol": "vless",
      "settings": {
        "vnext": [
          {
            "address": "203.0.113.10",
            "port": 443,
            "users": [
              {
                "id": "11111111-2222-3333-4444-555555555555",
                "flow": "xtls-rprx-vision",
                "encryption": "none"
              }
            ]
          }
        ]
      },
      "streamSettings": {
        "network": "raw",
        "security": "reality",
        "realitySettings": {
          "fingerprint": "chrome",
          "serverName": "www.example.com",
          "publicKey": "REPLACE_WITH_SERVER_PUBLIC_KEY",
          "shortId": "0123456789abcdef",
          "enable-ech-splice": true,
          "spliceSecret": "replace-with-strong-shared-secret"
        }
      }
    }
  ]
}
```

---

## 2. VLESS Vision Seed（可控节奏填充与前缀整形 Scheme）

### 核心原理

`visionSeed` 用于对 VLESS Vision 连接初期的若干报文施加可编程的填充尺寸、发送节奏延时或逐包前缀长度整形（支持 AnyTLS 风格的 `scheme` 规则）。输出帧完全遵循原生 Vision 协议格式，**对端无需配置或升级即可兼容，支持单向独立生效**。

### 配置位置与优先级

- **全局默认**：放在 VLESS 入站或出站的 `settings.visionSeed` 下。
- **用户覆盖**：放在单个用户对象 `users[].visionSeed` 或 `vnext[].users[].visionSeed` 下（用户级配置会覆盖同级默认值）。

### 字段与校验约束

> **前提要求**：`visionSeed` 仅在 `flow` 为 `"xtls-rprx-vision"` 或 `"xtls-rprx-vision-udp443"` 时合法，否则配置构建阶段会直接报错。

#### 节奏与随机填充参数

| 字段 | 类型 | 合法范围与约束 | 说明 |
| --- | --- | --- | --- |
| `regularMin` / `regularMax` | `uint32` | `0–2048` 字节，且 `regularMin <= regularMax` | 普通帧随机填充字节范围 |
| `longMin` / `longMax` | `uint32` | `0–2048` 字节，且 `longMin <= longMax` | 长填充帧随机填充字节范围 |
| `delayMinMs` / `delayMaxMs` | `uint32` | `0–100` ms，且 `delayMinMs <= delayMaxMs` | 单帧发送随机附加延时 |
| `intervalMs` | `uint32` | `0–100` ms | 连续整形帧之间的最小间隔 |
| `packets` | `uint32` | 未设置 `scheme` 时 `1–64`；设置 `scheme` 时 `0–64` | 参与节奏/填充的初始写帧数量；配合 `scheme` 且为 `0` 时沿用 `stop`（或默认 `8`） |

#### 逐包前缀整形规则（`scheme`）

`scheme` 为字符串数组，每行一条规则，支持以下语法：
- `stop=<N>`：当写计数达到 `N` 时停止整形（`N` 范围 `1–64`；省略且 `packets=0` 时默认 `8`）。
- `0=<min>-<max>`：可选的第 `0` 号前置虚拟 Vision 帧，在下游拨号前立即发送；仅允许单个 `<min>-<max>` 字节范围（`21–4096`），不可包含逗号或 `c`。
- `<idx>=<item1>,<item2>,...`：`idx` 为 `1–63` 的写入序号，每条规则最多包含 `8` 项；每项可为目标帧长范围 `<min>-<max>`（`21–4096` 字节）或检查点 `c`（当待发载荷已经消耗完毕时停止后续纯填充项）。单次写入最多拆分 `4` 段载荷。

### 配置示例

**示例 A：节奏随机填充模式**

```json
{
  "protocol": "vless",
  "settings": {
    "address": "203.0.113.10",
    "port": 443,
    "id": "11111111-2222-3333-4444-555555555555",
    "flow": "xtls-rprx-vision",
    "encryption": "none",
    "visionSeed": {
      "regularMin": 4,
      "regularMax": 16,
      "longMin": 24,
      "longMax": 96,
      "delayMinMs": 1,
      "delayMaxMs": 5,
      "intervalMs": 7,
      "packets": 8
    }
  }
}
```

**示例 B：Scheme 逐包前缀整形模式（兼容用户级覆盖）**

```json
{
  "protocol": "vless",
  "settings": {
    "vnext": [
      {
        "address": "203.0.113.10",
        "port": 443,
        "users": [
          {
            "id": "11111111-2222-3333-4444-555555555555",
            "flow": "xtls-rprx-vision",
            "encryption": "none",
            "visionSeed": {
              "delayMinMs": 0,
              "delayMaxMs": 2,
              "intervalMs": 3,
              "scheme": [
                "stop=6",
                "0=70-95",
                "1=180-320,850-1050,c,70-110"
              ]
            }
          }
        ]
      }
    ]
  }
}
```

---

## 3. Hysteria QUIC 0-RTT 模式

### 配置字段与前置条件

- **开关字段**：`streamSettings.hysteriaSettings.enableZeroRtt`（`bool`，默认 `false`），需客户端与服务端同时开启。
- **TLS Session Ticket 前置条件**：服务端 `tlsSettings` **必须设置 `"enableSessionResumption": true`**（客户端同样建议开启），以允许服务端签发 TLS 会话票据（Session Ticket），否则后续连接无法触发 QUIC 0-RTT 恢复。

### 工作机制与安全加固

- **服务端行为**：启用 `quic.Config.Allow0RTT = true` 与 `tr.ListenEarly` 接收早期流；对在 HTTP/3 鉴权完成前到达的 0-RTT TCP 流实施并发与时间限制（单连接最多 `32` 条待鉴权早期流，等待鉴权超时 `5 秒`）。
- **客户端行为**：使用 `tr.DialEarly` 并发发送 0-RTT HTTP/3 鉴权请求与首条 TCP 流数据；启用 0-RTT 时自动禁用 `ChromeParrot`（避免其零长度 Connection ID 行为与 0-RTT 冲突）。
- **0-RTT 拒绝自动恢复（`Err0RTTRejected`）**：客户端为每条早期 TCP 流缓存最多 `64 KiB` 的首包写入数据；若服务端拒绝 0-RTT，客户端会在 1-RTT 握手及鉴权完成后自动重开新流并重放已缓存的数据（若在握手确认前单流写入超过 `64 KiB` 则安全返回错误）。UDP 会话会等待早期鉴权完成后再收发数据报。

### 配置示例

**服务端 `streamSettings`：**

```json
{
  "network": "hysteria",
  "security": "tls",
  "hysteriaSettings": {
    "version": 2,
    "auth": "your-hysteria-password",
    "udpIdleTimeout": 60,
    "enableZeroRtt": true
  },
  "tlsSettings": {
    "serverName": "example.com",
    "enableSessionResumption": true,
    "certificates": [
      {
        "certificateFile": "/etc/xray/cert.pem",
        "keyFile": "/etc/xray/key.pem"
      }
    ]
  }
}
```

**客户端 `streamSettings`：**

```json
{
  "network": "hysteria",
  "security": "tls",
  "hysteriaSettings": {
    "version": 2,
    "auth": "your-hysteria-password",
    "udpIdleTimeout": 60,
    "enableZeroRtt": true
  },
  "tlsSettings": {
    "serverName": "example.com",
    "enableSessionResumption": true
  }
}
```

---

## 4. TCP Fast Open NAT 兼容性拆分写（`tfo-mitigation-split-write`）

### 原理与适用条件

部分老旧或实现存在缺陷的 NAT / 状态防火墙在客户端通过 TCP Fast Open（TFO）的 SYN 包一次性发送完小型首包且后续没有 SYN 后载荷时，会错误判定连接状态并丢包/断连。

开启 `streamSettings.sockopt["tfo-mitigation-split-write"]: true` 后（仅在 TCP 出站且同时开启 `tcpFastOpen` 时生效）：
- `TFOSplitWriteConn` 会检测首包写入，若首包长度在 **`2–1460` 字节**之间，则在无任何休眠延迟的前提下连续发起两次对半拆分的 `Write()` 调用，在保持 TFO 0-RTT 优势的同时确保存在 SYN 后续报文；
- 首包大于 `1460` 字节或首包完成后的所有后续写入均直接透传，不引入额外系统调用开销。

### 配置示例

```json
{
  "streamSettings": {
    "network": "raw",
    "sockopt": {
      "tcpFastOpen": true,
      "tfo-mitigation-split-write": true
    }
  }
}
```

---

## 5. DNS-over-TLS 本地直连上游（`tls+local://`）

本分支新增原生 RFC 7858 DNS-over-TLS 本地直连模式（不经过代理出站调度），可在 `dns.servers` 中直接使用 `tls+local://` 协议：

- **语法格式**：`tls+local://<host>[:<port>][?serverName=<sni>]`
- **连接规则**：默认端口为 `853`，最低要求 TLS 1.2；当 `<host>` 为 IP 地址时，可通过唯一查询参数 `?serverName=<sni>` 指定 TLS 证书校验域名（不允许携带 userinfo、路径、`#fragment` 或其他查询参数）。

### 配置示例

```json
{
  "dns": {
    "servers": [
      "tls+local://dns.google",
      "tls+local://1.1.1.1:853?serverName=cloudflare-dns.com"
    ]
  }
}
```

---

## 6. 默认启用的安全加固与热路径性能优化

以下改进默认启用，无需用户额外修改配置：

1. **REALITY Vision 上行 TLS 1.3 记录边界校验**（[`proxy/vision_records.go`](proxy/vision_records.go)）
   - 在 REALITY 入站配合 `xtls-rprx-vision` 运行时，持续扫描并校验内层 TLS 1.3 应用密文记录边界；若检测到非法记录头、残留尾字节或在非密文边界请求切换直通复制（Direct Copy），将拒绝切换并保持严格记录完整性检查。
2. **XUDP 与 VLESS 多包合并写入**（[`common/xudp/xudp.go`](common/xudp/xudp.go)、[`proxy/vless/encoding/addons.go`](proxy/vless/encoding/addons.go)）
   - XUDP `PacketWriter` 与 VLESS `MultiLengthPacketWriter` 将相邻小包合并打包至共享缓冲区（上限 `buf.Size - 21`），显著减少小包场景下的堆分配与系统调用次数。
3. **Mux 会话热路径优化**（[`common/mux/server.go`](common/mux/server.go)、[`common/mux/writer.go`](common/mux/writer.go)）
   - 服务端缓存最近活跃的 `lastSession` 避免重复哈希表查找；单块小数据帧直接在头部缓冲区内联拼装，减少 `MultiBuffer` 切片分配。
4. **超时读取器与 TLS 缓冲反射优化**（[`common/buf/io.go`](common/buf/io.go)、[`proxy/vless/vless.go`](proxy/vless/vless.go)）
   - `TimeoutWrapperReader` 优先直通底层 `TimeoutReader` 并以 `time.NewTimer` 替代临时 goroutine 休眠；`AccessTLSBuffers` 通过 `sync.Map` 缓存 TLS 结构体字段偏移，消除每次调用的反射查找开销。
5. **ECH-Splice Linux / Android `splice(2)` 零拷贝**（[`proxy/freedom/freedom.go`](proxy/freedom/freedom.go)）
   - 在 Linux / Android 平台上，`freedom` 出站针对已确认直通的 `reality-ech-splice` TCP 连接自动启用 `targetTCP.ReadFrom(clientRaw)` 与 `clientTCP.ReadFrom(targetRaw)` 零拷贝转发。

---

## 7. 仓库分支说明

| 分支 | 状态 | 说明 |
| --- | --- | --- |
| `main` | **主开发与推荐使用分支** | 基于 `v26.11.9`，集成上述全部新特性、安全加固、性能优化与 CI 修复，日常使用与构建请基于此分支 |
| `feat/reality-ech-splice` | 历史特性分支（已合并） | 早期 ECH-Splice 开发分支，内容已并入 `main` 且落后于当前 `main`，仅保留作历史记录 |
| `devin/1796717159-fix-ci` | 已合并（PR #6） | 修复 Protobuf 头校验与 Release Asset 工作流触发条件 |
| `dependabot/*` | 自动维护分支 | GitHub Dependabot 自动创建的 Go 模块依赖升级分支 |

---

## 8. 编译与测试指南

### 环境要求

- **Go 1.27**（必须与 [`go.mod`](go.mod) 保持一致）

### 一键编译

**Linux / macOS：**

```bash
CGO_ENABLED=0 go build -o xray -trimpath -buildvcs=false -ldflags="-s -w -buildid=" -v ./main
```

**Windows (PowerShell)：**

```powershell
$env:CGO_ENABLED=0
go build -o xray.exe -trimpath -buildvcs=false -ldflags="-s -w -buildid=" -v ./main
```

**可复现发布构建（Reproducible Releases）：**

将 `REPLACE` 替换为 7 位 git commit ID（例如 `6b40aad`）：

```bash
CGO_ENABLED=0 go build -o xray -trimpath -buildvcs=false -gcflags="all=-l=4" -ldflags="-X github.com/xtls/xray-core/core.build=REPLACE -s -w -buildid=" -v ./main
```

**Android：**

```bash
GOOS=android GOARCH=arm64 CGO_ENABLED=1 CC=/path/to/aarch64-linux-android24-clang go build -o xray -trimpath -buildvcs=false -gcflags="all=-l=4" -ldflags="-X github.com/xtls/xray-core/core.build=REPLACE -s -w -buildid= -checklinkname=0 -extldflags=-Wl,--pack-dyn-relocs=android" -v ./main
GOOS=android GOARCH=amd64 CGO_ENABLED=1 CC=/path/to/x86_64-linux-android24-clang go build -o xray -trimpath -buildvcs=false -gcflags="all=-l=4" -ldflags="-X github.com/xtls/xray-core/core.build=REPLACE -s -w -buildid= -checklinkname=0 -extldflags=-Wl,--pack-dyn-relocs=android" -v ./main
```

**32 位 MIPS / MIPSLE：**

```bash
CGO_ENABLED=0 go build -o xray -trimpath -buildvcs=false -gcflags="-l=4" -ldflags="-X github.com/xtls/xray-core/core.build=REPLACE -s -w -buildid=" -v ./main
```

### 运行分支新增特性测试

```bash
go test ./transport/internet/reality/... ./proxy/vless/... ./transport/internet/hysteria/... ./infra/conf/... ./proxy/... ./transport/internet/... ./app/proxyman/inbound/...
```

---

## 9. 许可协议与致谢

- 许可协议：[Mozilla Public License Version 2.0](LICENSE)
- 上游项目：[XTLS/Xray-core](https://github.com/XTLS/Xray-core)、[XTLS/REALITY](https://github.com/XTLS/REALITY)、[Project X 官方文档](https://xtls.github.io)
- 历史根源：[Xray-core v1.0.0](https://github.com/XTLS/Xray-core/releases/tag/v1.0.0) 分叉自 [v2fly-core 9a03cc5](https://github.com/v2fly/v2ray-core/commit/9a03cc5c98d04cc28320fcee26dbc236b3291256)，第三方依赖清单见 [`go.mod`](go.mod)。

### Bundled Third-Party Components Redistribution

**Certain optional features dynamically load third-party components. These optional components are separate works distributed under their own licenses, and are bundled into the ZIP package for ease of use. Users may replace these components under the licenses from these components.**

#### Wintun

This distribution contains unmodified official precompiled and pre-signed Wintun binaries.

- Project: Wintun
- Copyright: Copyright (C) 2018-2021 WireGuard LLC. All Rights Reserved.
- Redistribution License: Prebuilt Binaries License (PBL) bundled with official precompiled and pre-signed binaries from wintun.net
- Component(s): wintun.dll
- Source: https://www.wintun.net/
- Included in:
  - Windows x86 (windows-32, win7-32)
  - Windows x86-64 (windows-64, win7-64)
  - Windows AArch64 (windows-arm64)
- Notes: Wintun is an optional runtime-loaded component only used for TUN inbound functionality on supported Windows platforms.
