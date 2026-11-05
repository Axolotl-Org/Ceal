# CealProxy

本地反向代理：**自建根证书剥离 TLS** + **按 Cealing-Host 规则把域名解析到指定 IP** + **按规则替换上游 SNI**。

两种前端共用同一套内核，均为**单文件 portable 可执行档**：

| 产物 | 说明 |
| --- | --- |
| `dist\cealproxy.exe` | 命令行版，约 8.0 MB，无任何运行时依赖 |
| `dist\cealproxy-gui.exe` | 图形界面版，约 8.4 MB，WebView2 原生窗口；运行时缺失时自动降级为浏览器界面 |

两者都不需要安装、不需要 .NET/Java/VC++ 运行时，规则库已内嵌（删掉同目录其它文件也能跑）。

```
        浏览器/系统
             │  HTTP / CONNECT
             ▼
    ┌─────────────────────┐
    │  代理内核            │  ① 用自签根证书伪造目标站证书（TLS 剥离）
    │  127.0.0.1:8899     │  ② 查 Cealing-Host 规则 → 决定 IP 与 SNI
    └─────────────────────┘  ③ 按规则 IP 建连，按规则 SNI 握手
             │  真实 TCP / TLS（SNI 可能已被替换）
             ▼
          目标服务器
```

---

## 快速开始

### 图形界面（推荐）

```powershell
.\dist\cealproxy-gui.exe
```

窗口里依次：**启动代理 → 安装到信任库 → 打开系统代理**。

若双击后没有任何窗口（缺少 WebView2 运行时、受限账户、远程会话等），程序会自动改用浏览器界面，也可显式指定：

```powershell
.\dist\cealproxy-gui.exe serve
```

### 命令行

```powershell
.\dist\cealproxy.exe ca install        # 生成根证书并装进当前用户信任库
.\dist\cealproxy.exe run               # 启动代理（默认 127.0.0.1:8899）
.\dist\cealproxy.exe run --system-proxy # 顺带接管 Windows 系统代理（退出还原）
```

浏览器/系统的 HTTP 与 HTTPS 代理都填 `127.0.0.1:8899`。

---

## 命令一览（CLI）

| 命令 | 作用 |
| --- | --- |
| `cealproxy run` | 启动代理（前台运行，Ctrl+C 退出并打印统计） |
| `cealproxy ca install` | 生成（若不存在）并安装根证书到当前用户信任库 |
| `cealproxy ca uninstall` | 从信任库移除根证书 |
| `cealproxy ca export [目录]` | 导出 `.crt`（PEM）/`.cer`（DER），可给手机/其它电脑安装 |
| `cealproxy ca info` | 查看根证书路径、有效期、SHA-256/SHA-1 指纹、是否已安装 |
| `cealproxy rules update` | 立即拉取最新规则 |
| `cealproxy rules list [关键词]` | 查看规则（可过滤） |
| `cealproxy rules test <域名>` | 查看某域名在 browser/global 两种模式下命中的规则、SNI、目标 IP |
| `cealproxy log [-f]` | 查看/实时跟踪日志，支持级别、关键字、时间过滤与导出（见「日志与排障」） |
| `cealproxy check` | 自检：数据目录、日志文件、证书链、规则条数、匹配样例、上游连通性 |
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
| `--log-file` | `<数据目录>\cealproxy.log` | 日志文件路径（自动轮转） |
| `--no-log-file` | 关 | 不写日志文件，只输出到终端 |

---

## 日志与排障

日志是这个项目的主要调试手段：**默认就写文件**，出问题时不用重跑复现。

### 日志去哪了

| 位置 | 内容 |
| --- | --- |
| `<数据目录>\cealproxy.log` | 完整日志，自动轮转：单文件 8 MiB，保留 `.1`~`.3` |
| 终端 | CLI 前台运行时同步输出 |
| GUI「日志」页 | 内存环形缓冲（2000 条），可筛选、暂停、导出 |

CLI 和 GUI 写的是同一个文件，用 GUI 跑、用 CLI 查也没问题。

### 一行看懂一次请求

每个请求/连接都有递增的 `id`，相关日志都带它，`grep "id=1 "` 就能拉出完整链路：

```
level=info  msg="CONNECT 建立隧道"   id=1 host=www.google.com mode=mitm client=127.0.0.1:55386 mitm=true
level=debug msg=已签发叶证书          id=1 host=www.google.com cn=www.google.com not_after=2027-12-07 dns=[www.google.com]
level=debug msg="客户端 TLS 握手完成" id=1 version=TLS1.3 cipher=TLS_AES_128_GCM_SHA256 alpn=http/1.1 sni=www.google.com
level=debug msg=转发请求              id=1 method=GET url=https://www.google.com:443/ proto=HTTP/1.1
level=debug msg=规则决定上游参数      host=www.google.com target=google.spacetime.cc.cd sni=g.cn empty_sni_policy=keep
level=debug msg=解析规则目标          target=google.spacetime.cc.cd ips=66.102.1.117,66.102.1.200
level=debug msg=尝试连接上游          host=www.google.com try=1 of=12 addr=66.102.1.117:443 sni=g.cn tls=true
level=debug msg="上游 TLS 握手完成"   host=www.google.com addr=66.102.1.117:443 sni=g.cn version=TLS1.3 peer_cn=*.google.cn
level=info  msg=已替换上游 SNI        host=www.google.com sni=g.cn addr=66.102.1.117:443
level=info  msg=请求完成              id=1 method=GET path=/ status=200 bytes=86603 elapsed=554ms upstream=66.102.1.17:443 rule=#*google*
```

最有价值的是最后那行 **`请求完成`**：状态码、响应字节数、耗时、真实上游 IP、命中的规则，一条齐全。

`debug` 级别还会记录：叶证书序列号与有效期、TLS 版本/套件/ALPN、规则命中的原始条目、DNS 解析结果、每个候选地址的尝试顺序与失败原因、`net/http` 内部的协议错误，以及连接 goroutine 里的 panic（带调用栈，不会带崩进程）。

### `cealproxy log` 命令

```powershell
cealproxy log                        # 最近 80 行
cealproxy log -f                     # 实时跟踪（相当于 tail -f）
cealproxy log --level debug -f       # 只看 debug 及以上
cealproxy log --grep x.com -n 50     # 只看包含 x.com 的行
cealproxy log --since 10m            # 只看最近 10 分钟
cealproxy log --json                 # JSON 行，便于脚本解析
cealproxy log --export report.txt    # 导出带时间头的报告
cealproxy log --clear                # 清空日志文件
```

`-f` 会处理轮转：文件被重命名或截断后自动重新打开，不会停在旧文件上。

### 典型排障流程

1. **站点打不开**：`cealproxy log --grep <域名> -n 100`
   - 没有 `CONNECT 建立隧道` → 浏览器/系统代理没指向本机
   - 有 `签发证书失败` → 根证书私钥损坏，删掉数据目录重建
   - 有 `客户端 TLS 握手失败` → 根证书没装进信任库（`ca info` 看「已安装」）
   - 有 `TCP 连接失败` + `规则目标不可达，已回退到真实 DNS` → 规则里的 IP 失效，属正常降级
   - `请求完成 status=502` → 上游拒绝，属站点/网络问题
2. **SNI 是否真的被替换**：搜 `已替换上游 SNI`，会打印实际的 `host` 与 `sni`；`debug` 下还能看到上游证书的 `peer_cn` 佐证。
3. **某站点特别慢**：`--grep "请求完成"` 看 `elapsed`，再对照同 `id` 的 `尝试连接上游` / `上游 TLS 握手完成` 的 `elapsed`，能区分是 DNS、TCP、握手还是下游慢。
4. **崩溃/异常**：直接看日志文件末尾，panic 会带完整栈。

---

## 图形界面

四个页签：

- **概览**：代理地址、根证书状态（一键安装/导出）、规则数量与更新时间、系统代理开关、实时计数器、运行日志。
- **规则**：155 条规则表格，支持关键字即时过滤。
- **日志**：切级别（立即生效，不用重启）、按级别筛选、关键字搜索、暂停滚动、清空缓冲、导出到文件；顶部显示缓冲条数、丢弃条数、当前级别与日志文件路径。
- **诊断**：域名匹配测试（查看会命中哪条规则、替换成什么 SNI/IP）+ 实际连通性探测 + 一键自检。
- **设置**：监听地址、规则模式、空 SNI 策略、DNS 回退开关；保存后自动重启代理生效。


界面本身是一张内嵌 HTML，通过两种传输方式驱动 Go 内核：

1. **WebView2 原生窗口**（默认，Windows）：Go 用 `Bind` 暴露 `fn_*` 函数，页面同步调用。
2. **HTTP API**（自动降级 / `serve` 子命令 / 非 Windows）：界面服务监听 `127.0.0.1` 随机端口，页面走 `/api/*`。

两条路径调用的是同一个 `Controller`，因此功能与行为完全一致——这也是它能在没有 WebView2 的环境（含 Linux/macOS 的 CLI 版）继续可用的原因。

> WebView2 运行时：Windows 10/11 通常已随 Edge 预装。若缺失，从微软官网安装 "Evergreen WebView2 Runtime" 即可；不装也能用浏览器模式。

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
3. **目标 IP 或域名**：IPv6 用方括号；可填域名（自动解析并缓存 5 分钟）；空字符串表示直接用系统 DNS。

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

- 首次运行自动生成：`cealproxy-data\cealproxy-ca.pem`（ECDSA P-256，10 年，CN=`CealProxy Local Root CA`）。
- CA 采用**单文件布局**：证书块在前、私钥块在后，权限 0600。旧版本的 `cealproxy-ca.crt`/`cealproxy-ca.key` 证书对会在下次启动时自动合并为 `.pem`，旧文件保留为 `*.bak-<时间戳>` 备份。
- 导出/分发只用 `ca export` 产生的**无私钥**证书文件（`cealproxy-ca.crt` / `.cer`）；`.pem` 含私钥，**不要外传**，泄露等同于该根证书对所有站点失守。
- 信任安装只写「当前用户」的 Root 存储（CryptoAPI 直写，失败再退 certutil / PowerShell），全程无需管理员；重复安装幂等（`CERT_STORE_ADD_REPLACE_EXISTING`）。
- `ca export` 可直接把 `.cer` 拷到手机安装（Android/iOS 需在系统设置里再手动信任一次）；`ca info` 会显示 SHA-256 指纹，导入到其他设备前请核对。

---

## 源码结构

```
src/
├─ cmd/
│  ├─ cealproxy/                命令行入口
│  │  ├─ main.go                子命令分发（run/ca/rules/log/check/version）
│  │  ├─ cmdlog.go              `log` 子命令：tail / follow / 级别与关键字过滤 / 导出
│  │  └─ ctl.go                 配置加载 + 命令行覆盖 + 运行时工厂
│  └─ cealproxy-gui/            图形界面入口（窗口化构建，失败自动降级）
│
└─ internal/
   ├─ app/                      编排层：把 config/cert/rules/proxy 组装成 Runtime
   │  └─ app.go                 Runtime: Start/Close/Diagnose/ProbeUpstream/系统代理/级别切换
   ├─ config/                   配置结构、默认值、命令行无关的目录解析
   ├─ logging/                  slog 构建：运行时级别切换、轮转文件、fanout、内存环形缓冲
   ├─ rules/
   │  ├─ rules.go               Rule/RuleSet、通配与排除匹配、JSON 解析（含注释/尾逗号/Base64 容错）
   │  ├─ store.go               规则源下载、镜像、原子落盘、自动更新、内嵌规则
   │  ├─ resolver.go            DNS 解析缓存（含 IPv4 优先与测试用 override）
   │  └─ Cealing-Host.json      内嵌规则快照（go:embed）
   ├─ cert/                     根证书生成/加载/校验、叶证书签发与缓存
   ├─ proxy/
   │  ├─ server.go              CONNECT 处理、TLS 剥离、请求转发、统计计数器
   │  ├─ dial.go                上游候选地址、SNI 替换、DNS 回退、盲转发
   │  ├─ trace.go               连接/请求 trace：id 贯穿、结构化字段、panic 兜底
   │  ├─ logutil.go             TLS 版本名、URL 截断、net/http 内部日志接入 slog
   │  └─ conn.go                CONNECT 目标解析、WebSocket 桥接、单连接 listener
   ├─ platform/                 平台隔离：信任库、系统代理、单实例锁
   │  ├─ platform_windows.go    CryptoAPI → certutil → PowerShell 三级降级 + 注册表
   │  ├─ platform_other.go      非 Windows 的等价桩（明确的手动指引）
   │  └─ lock_unix.go           Linux/macOS 的 flock 单实例锁
   └─ gui/
      ├─ controller.go          UI 状态机：Start/Stop/InstallCA/UpdateRules/ListRules/Match/Check/Apply
      ├─ serve.go               HTTP 传输（浏览器模式与自动降级）
      ├─ run_windows.go         WebView2 宿主 + fn_* 绑定
      ├─ run_other.go           非 Windows 的提示
      ├─ browser.go             浏览器模式启动流程
      ├─ msgbox_windows.go      窗口化构建的错误弹窗
      ├─ json.go                统一结果封包
      └─ index.html             界面（内嵌，双传输共用）
```

分层约定：

- `internal/*` 之间**单向依赖**：`cmd → app → {proxy, cert, rules, config, platform, logging}`，
  `gui → app`，`proxy → {cert, rules, config}`。底层不反向依赖 UI。
- 平台差异全部收敛在 `platform/`，业务代码不出现 `runtime.GOOS` 分支。
- UI 的所有能力都通过 `gui.Controller` 暴露，因此可脱离窗口单测（见 `gui_test.go`）。

### 从源码构建

```powershell
# 需要 Go 1.22+。若把 Go 解压到 .toolchain\go，脚本会自动使用这份便携工具链。
.\build.ps1
```

脚本依次执行 `go vet ./src/...`、`go test ./src/...`，然后产出两个可执行档：

```
dist\
├─ cealproxy.exe            CLI（必需的产物之一）
├─ cealproxy-gui.exe        GUI（必需的产物之二）
├─ Cealing-Host.json        可编辑的规则副本（可选）
├─ cealproxy.example.json   配置样例
└─ README.md
```

> GUI 依赖 `github.com/jchv/go-webview2`（纯 Go，无 CGO，WebView2Loader 内存加载，不需要附带 DLL），
> 因此 `CGO_ENABLED=0` 依然可以编译出单个 exe。

### 测试

```powershell
.\toolchain\go\bin\go.exe test ./src/...
```

| 包 | 覆盖内容 |
| --- | --- |
| `rules` | 通配/排除/`#`·`$` 标记/首条优先、真实规则解析、宽松 JSON、镜像展开、坏缓存回退内嵌 |
| `cert` | 根证书生成与复用、损坏自动重建、叶证书链校验、397 天限制、IP SAN、缓存、TLS 握手、导出 |
| `config` | 默认值、非法值收敛、`mitm_ports` 语义、文件合并、坏 JSON 报错、数据目录可写 |
| `proxy` | SNI 替换（探针服务器读取 ClientHello 实测）、`null` 移除 SNI、空 SNI 策略、DNS 回退开关、盲转发、WebSocket 升级、请求分流 |
| `logging` | 级别解析、环形缓冲淘汰与序号、运行时切级别、轮转文件、文本格式、属性引号、`WithFile` 幂等、nil 安全 |
| `cmd/cealproxy` | 日志级别/关键字/时间过滤、`--since` 时间解析、tail 保留末 N 行、缺失文件容错、JSON 输出、导出 |
| `gui` | 控制器生命周期、启动幂等、规则筛选、配置热重启、HTTP API 端点、日志筛选/增量/清空/导出、级别切换不死锁 |

---

## 常见问题

**浏览器提示证书错误 / `NET::ERR_CERT_AUTHORITY_INVALID`**
根证书没装好。GUI 点「安装到信任库」，或执行 `cealproxy ca install`，再确认 `ca info` 里「已安装 : true」。
Chrome/Edge 使用 Windows 信任库，装完立即生效；Firefox 若启用了独立证书库，需在 `about:preferences#privacy` → 查看证书 → 证书颁发机构 中手动导入 `cealproxy-ca.crt`（无私钥的导出文件）。

**`ca install` 报「权限或安全策略限制」**
CryptoAPI、certutil、PowerShell 三条路径都被系统拒绝，通常是安全软件或受限账户策略所致。此时手工导入即可：双击 `cealproxy-data\cealproxy-ca.crt` → 安装证书 → 当前用户 → 放入「受信任的根证书颁发机构」，或执行 `certutil -addstore -user Root cealproxy-data\cealproxy-ca.crt`。

**GUI 双击没反应 / 没有窗口**
程序会自动降级到浏览器界面并打印地址；若浏览器也没弹出，用 `cealproxy-gui.exe serve` 手动打开提示的 URL。根因一般是 WebView2 运行时缺失或当前会话不允许创建窗口（RDP/服务会话）。

**某些站点 502**
看日志里的 `上游请求失败`：
- `规则目标不可达，已回退到真实 DNS` —— 该规则的 IP 已失效，回退后一般仍能访问；
- 若回退也失败，属于原生网络不可达，与代理无关。
GUI 的「诊断 → 域名匹配测试」可确认命中哪条规则。

**能不能给局域网/手机用**
`--listen 0.0.0.0:8899`（或 GUI 设置里改监听地址），然后在手机 WiFi 里把代理指向本机 IP，并从 `ca export` 导出的 `.cer` 安装根证书。
注意：这等于把一个能解密 HTTPS 的入口暴露在局域网里，请只在可信网络内使用。

---

## 安全说明

本工具会解密 HTTPS 流量，请仅用于**自己可控的设备与网络**，并遵守当地法律法规。规则库作者亦声明该规则仅用于测试 SNI 伪造效果。
