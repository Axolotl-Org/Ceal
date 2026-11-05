# CealProxy

本地反向代理：**自建根证书剥离 TLS** + **按 Cealing-Host 规则把域名解析到指定 IP** + **按规则替换上游 SNI**。

交付产物是**单文件 portable 可执行档**：`dist\cealproxy.exe`（约 8 MB，无需安装、无需 .NET/运行时，规则文件已内嵌，删掉旁边的所有文件也能跑）。

```
        浏览器/系统
             │  HTTP / CONNECT
             ▼
    ┌─────────────────────┐
    │  cealproxy.exe      │  ① 用自签根证书伪造目标站证书（TLS 剥离）
    │  127.0.0.1:8899     │  ② 查 Cealing-Host 规则 → 决定 IP 与 SNI
    └─────────────────────┘  ③ 按规则 IP 建连，按规则 SNI 握手
             │  真实 TCP / TLS（SNI 可能已被替换）
             ▼
          目标服务器
```

---

## 快速开始

```powershell
# 1) 生成根证书并安装到「当前用户 → 受信任的根证书颁发机构」
.\dist\cealproxy.exe ca install

# 2) 启动代理（默认 127.0.0.1:8899，自动拉取最新规则）
.\dist\cealproxy.exe run

# 3) 把 HTTP 与 HTTPS 代理都指向 127.0.0.1:8899
#    Windows: 设置 → 网络和 Internet → 代理 → 手动设置代理
#    或用内置开关（退出时自动还原）：
.\dist\cealproxy.exe run --system-proxy
```

浏览器配好代理后即可访问被规则收录的站点，证书链由本地根证书签发，浏览器地址栏显示正常锁标。

---

## 命令一览

| 命令 | 作用 |
| --- | --- |
| `cealproxy run` | 启动代理（前台运行，Ctrl+C 退出并打印统计） |
| `cealproxy ca install` | 生成（若不存在）并安装根证书到当前用户信任库 |
| `cealproxy ca uninstall` | 从信任库移除根证书 |
| `cealproxy ca export [目录]` | 导出 `.crt`（PEM）/`.cer`（DER），可给手机/其它电脑安装 |
| `cealproxy ca info` | 查看根证书路径、有效期、SHA-1 指纹、是否已安装 |
| `cealproxy rules update` | 立即拉取最新规则 |
| `cealproxy rules list [关键词]` | 查看规则（可过滤） |
| `cealproxy rules test <域名>` | 查看某域名在 browser/global 两种模式下命中的规则、SNI、目标 IP |
| `cealproxy check` | 自检：数据目录、证书链、规则条数、匹配样例、上游连通性 |
| `cealproxy version` | 版本信息 |

### `run` 常用选项

| 选项 | 默认 | 说明 |
| --- | --- | --- |
| `-l, --listen` | `127.0.0.1:8899` | 监听地址；改成 `0.0.0.0:8899` 可供局域网共享（注意安全） |
| `-c, --config` | exe 同目录 `cealproxy.json` | 配置文件路径 |
| `--data-dir` | exe 同目录 `cealproxy-data` | 根证书与规则缓存的存放目录 |
| `--rule-mode` | `browser` | `browser` / `global` / `all`，见下文「规则标记」 |
| `--empty-sni` | `keep` | 规则 SNI 为空时的处理：`keep` 保留原域名 / `random` 每次随机 / `strip` 不发 SNI |
| `--no-update` | 关 | 启动时不联网更新规则 |
| `--update-hours` | `6` | 自动更新间隔（小时），`0` 关闭 |
| `--no-mitm` | 关 | 完全关闭 TLS 剥离，只做普通 TCP 转发 |
| `--system-proxy` | 关 | 启动时把 Windows 系统代理指向自己，退出时还原原设置 |
| `--verify-upstream` | 关 | 校验上游证书链。开启后凡是替换过 SNI 的站点几乎都会失败，仅供调试 |
| `--log-level` | `info` | `debug` / `info` / `warn` / `error` |
| `--log-file` | 无 | 日志写入文件而不是标准输出 |

---

## 规则来源与更新

- 默认源：`https://cdn.jsdelivr.net/gh/SpaceTimee/Cealing-Host@main/Cealing-Host.json`
- 同时尝试 jsDelivr 的 `fastly` / `gcore` 镜像；任一成功即写入本地缓存。
- 优先级：**运行中的内存规则 > 数据目录缓存 > exe 同目录的 `Cealing-Host.json` > 二进制内嵌的规则**。
  因此断网、CDN 被墙、规则 JSON 写坏，都不会让代理起不来。
- 更新成功后原子替换缓存文件；更新失败只写一条 warn 日志，继续用旧规则。

### 规则格式（Cealing-Host）

```json
[
  [["cdn.jsdelivr.net"], "", "104.16.89.20"],
  [["images.prismic.io"], "imgix.net", "151.101.78.208"],
  [["*.yahoo.com^*.media.yahoo.com", "s.yimg.com"], "www.yahoo.com", "[2a01:4f8:c2c:123f:64:5:b4de:6dfb]"]
]
```

每条规则三个元素：

1. **域名匹配数组**：`*` 匹配任意长度任意字符（包含点）；`^` 之后是排除项；以 `^` 开头的整条忽略（注释）；以 `#` 开头的仅浏览器模式生效；以 `$` 开头的仅全局模式生效。
2. **SNI**：`""` 表示「按策略处理」（默认保留原域名）；`null` 表示彻底移除 SNI 扩展；其它字符串即替换为该值。
3. **目标 IP 或域名**：IPv6 用方括号；可填域名（启动后自动解析并缓存 5 分钟）；空字符串表示直接用系统 DNS。

### 规则标记与 `--rule-mode`

Cealing-Host 的 `#` / `$` 前缀区分「仅浏览器伪造」和「仅全局伪造」。本代理是浏览器/系统层面的代理，默认按**浏览器模式**处理：

| `--rule-mode` | `#` 规则 | `$` 规则 | 适用场景 |
| --- | --- | --- | --- |
| `browser`（默认） | 生效 | 跳过 | 给浏览器当代理（推荐） |
| `global` | 跳过 | 生效 | 只想要 DNS 重定向、不想要 SNI 欺骗 |
| `all` | 生效 | 生效 | 无视标记，全部生效 |

---

## 工作原理与实现要点

### TLS 剥离（MITM）

1. 客户端发 `CONNECT host:443`，代理回 `200 Connection Established`。
2. 代理用本地根证书现场为该 host 签发叶证书（ECDSA P-256，缓存 397 天有效期），与客户端完成 TLS 握手。
3. 解密后的 HTTP 由代理重新发往上游（HTTP/1.1）。
4. `101 Switching Protocols` 会被双向桥接，WebSocket 可正常使用。

只有 `mitm_ports`（默认 `[443]`）里的端口会被剥离；其它端口走**盲转发**（原样字节流，不做证书替换），仍然按规则决定连接哪个 IP，但**无法替换 SNI**——SNI 在客户端加密握手内部，只有剥离后才能改写。这也是 `--no-mitm` 模式下的行为。

### 目标解析与 SNI 替换

1. `CONNECT` 的 host 在规则表中查找（**先匹配到的规则优先**，与 Cealing-Host 一致）。
2. 目标 IP：用规则第三字段；为空则走系统 DNS；是域名则解析并缓存。
3. 上游 TLS 握手时把 SNI 换成规则第二字段（若规则里写着具体值）。
4. **回退机制**：规则 IP 连不上（例如只有 IPv6 而本机无 IPv6 出口、或该 IP 已失效）时，自动改用被请求域名的真实 DNS，并恢复原始 SNI，同时记一条 warn 日志。可用 `fallback_to_dns: false` 关闭。

### 根证书

- 首次运行自动生成：`cealproxy-data\cealproxy-ca.crt` / `.key`（ECDSA P-256，10 年，CN=`CealProxy Local Root CA`）。
- 私钥只保存在本机数据目录，**不要外传**；泄露等同于该根证书对所有站点失守。
- `cealproxy ca export` 可直接把 `.cer` 拷到手机安装（Android/iOS 需在系统设置里再手动信任一次）。

---

## 配置文件

可选的 `cealproxy.json`（exe 同目录），全部字段都有默认值，缺省即可用：

```json
{
  "listen": "127.0.0.1:8899",
  "rules_url": "https://cdn.jsdelivr.net/gh/SpaceTimee/Cealing-Host@main/Cealing-Host.json",
  "rules_update_hours": 6,
  "rule_mode": "browser",
  "empty_sni": "keep",
  "verify_upstream": false,
  "fallback_to_dns": true,
  "mitm_ports": [443],
  "log_level": "info",
  "dial_timeout_seconds": 15,
  "upstream_idle_seconds": 90,
  "handshake_timeout_seconds": 15
}
```

命令行参数优先级高于配置文件。

---

## 从源码构建

```powershell
# 需要 Go 1.22+。若把 Go 解压到 .toolchain\go，脚本会自动使用这份便携工具链。
.\build.ps1
```

脚本会依次执行 `go vet`、`go test`、`go build -trimpath -ldflags "-s -w"`，产物输出到 `dist\`：

```
dist\
├─ cealproxy.exe            ← 单文件可执行，唯一的必需产物
├─ Cealing-Host.json        ← 可编辑的规则副本（可选，删掉则用内嵌规则）
└─ README.md
```

首次运行 `dist\cealproxy.exe` 会在同目录创建 `cealproxy-data\`（根证书 + 规则缓存）。

### 目录结构

| 文件 | 内容 |
| --- | --- |
| `main.go` | CLI 入口、子命令、自检、横幅与统计 |
| `config.go` | 配置结构与默认值、数据目录选择 |
| `rules.go` | 规则解析（含注释/尾逗号/Base64 容错）、通配符与排除匹配、下载与镜像、DNS 缓存 |
| `ca.go` | 根证书生成/加载/校验、叶证书签发与缓存 |
| `proxy.go` | HTTP/CONNECT 处理、TLS 剥离、上游拨号与 SNI 替换、回退、WebSocket 桥接、盲转发 |
| `trust_windows.go` | 根证书安装/移除/检测（CryptoAPI → certutil → PowerShell 三级降级） |
| `sysproxy_windows.go` | Windows 系统代理读写（注册表 + `reg.exe` 降级）、单实例锁 |
| `*_other.go` | 非 Windows 平台的等价桩实现 |
| `proxy_test.go` | 规则匹配、SNI 替换、SNI 移除、空 SNI、回退、盲转发、WebSocket 测试 |

---

## 常见问题

**浏览器提示证书错误 / `NET::ERR_CERT_AUTHORITY_INVALID`**
根证书没装好。执行 `cealproxy ca install`，然后确认 `cealproxy ca info` 里「已安装 : true」。
Chrome/Edge 使用 Windows 信任库，装完立即生效；Firefox 若启用了独立证书库，需在 `about:preferences#privacy` → 查看证书 → 证书颁发机构 中手动导入 `cealproxy-ca.crt`。

**`ca install` 报「权限或安全策略限制」**
三种接口都被系统拒绝，通常是安全软件或受限账户策略所致。此时手工导入即可：双击 `cealproxy-data\cealproxy-ca.crt` → 安装证书 → 当前用户 → 放入「受信任的根证书颁发机构」。

**某些站点 502**
看日志里的 `上游请求失败`：
- `规则目标不可达，已回退到真实 DNS` —— 该规则的 IP 已失效，回退后一般仍能访问；
- 若回退也失败，属于原生网络不可达，与代理无关。
用 `cealproxy rules test <域名>` 可确认命中哪条规则。

**想看上游到底发了什么 SNI**
`cealproxy run --log-level debug`，替换成功时会打印 `SNI 替换` 相关计数；测试里也有一台会回显 ClientHello SNI 的探针服务器（`proxy_test.go`）。

**能不能给局域网/手机用**
`--listen 0.0.0.0:8899`，然后在手机 WiFi 里把代理指向本机 IP，并从 `cealproxy ca export` 导出的 `.cer` 安装根证书。
注意：这等于把一个能解密 HTTPS 的入口暴露在局域网里，请只在可信网络内使用。

---

## 安全说明

本工具会解密 HTTPS 流量，请仅用于**自己可控的设备与网络**，并遵守当地法律法规。规则库作者亦声明该规则仅用于测试 SNI 伪造效果。
