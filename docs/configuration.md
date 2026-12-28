# 配置文件参考（router.yaml）

配置文件默认路径 `conf/router.yaml`（可用 `-c` 指定）。查找顺序：当前工作目录 `conf/` → 程序目录 `conf/` → 源码目录 `conf/`。

启用 `watcher: true` 后，`default`、`hosts` 等支持热加载的设置会自动更新。修改监听地址需要重启。

配置必须是单个 YAML 文档。顶层和 hosts 的 allowIP 等访问策略校验失败、目标策略无效或包含多个文档时拒绝加载。普通未知字段可能被忽略；部分非策略字段类型错误只记录错误数量，其余设置仍会生效。热加载失败时保留上一份有效配置。空 IP 白名单仅放行本机(loopback)来源，放行所有来源需写 `0.0.0.0/0`（IPv6 源再加 `::/0`），receive.allow 为空表示不接受任何对端。详见[热加载](hot-reload.md)。

HTTP 请求在进入普通转发或 WebSocket 转发之前均执行来源白名单。订阅端本地代理按自身配置复核最终目的地；直连只拨已检查的数字地址。如果将 DNS 或出站连接交给外部代理，需在该代理的出口配置目标 ACL。

本页按配置段逐项说明。路由语义（`target`/`proxy`/`match`/`dns` 等）的细节见 [routing.md](routing.md)；TUN/bypass/loopGuard 见 [tun-features.md](tun-features.md) 与 [multi-instance-loop.md](multi-instance-loop.md)。

## 顶层

| 字段 | 类型 | 默认 | 说明 |
|------|------|------|------|
| `listen` | string | `127.0.0.1:3000` | 监听地址端口，优先级低于 `-l`。默认只绑本机回环（代理入口无鉴权，不对局域网/公网裸奔）；要外部访问需显式配置并同时配 `allowIP`。可用逗号分隔写多个完整地址（每个都要带端口，如 `192.168.1.5:3000,10.0.0.5:3000`），同时绑定多个内网网段的具体 IP，不必监听 `0.0.0.0`、也不受限于只能绑一个 IP。设为 `off`（或 `none`/`-`）**关闭代理监听**，仅跑 websocket/tun 等后台服务（纯内网穿透场景，不需要本机代理端口）。关闭后 websocket 的「HTTP 头订阅」路径失效（它依赖本机代理），「裸 TCP 转发」不受影响 |
| `network` | string | `tcp` | 监听协议：`tcp`(v4+v6) / `tcp4` / `tcp6` |
| `watcher` | bool | false | 是否监听配置文件变化并热加载 `default`/`hosts` |
| `token` | string | — | 与 tunneld 通信的加密密钥，长度不限，两端一致即可（内部会自动归一化成 16 位 AES key） |
| `allowIP` | []string | 空=仅放行本机(loopback) | 允许访问的客户端 IP，支持 CIDR；要局域网/公网访问必须显式列出。放行所有来源写 `0.0.0.0/0`（IPv6 源再加 `::/0`）；只写单个 `0.0.0.0` 是单 IP 精确匹配，等于全部拒绝 |
| `mode` | string | `proxy` | 运行模式（互斥）：`proxy` / `tunnel` / `tun` / `bypass`（仅 Linux）/ `tcpcopy`，优先级低于 `-mode`。websocket 内网穿透不是 mode 取值，独立开关、与任一 mode 共存 |

## log

| 字段 | 默认 | 说明 |
|------|------|------|
| `log.dir` | `./logs/` | 日志目录 |

## firstLine（HTTP 首行域名处理）

非 CONNECT 的 HTTP 请求，当首行域名与 Host 头相同时是否删首行域名。一般 vue 本地项目要把域名配成 `off`。

| 字段 | 默认 | 说明 |
|------|------|------|
| `firstLine.host` | `on` | 是否带 Host：`on` 带 / `off` 不带 |
| `firstLine.custom` | — | 按域名覆盖：`on`/`off`，其它用默认。**注意**：域名与端口间的冒号改为点，如 `localhost:5173` 写成 `localhost.5173` |

```yaml
firstLine:
  host: on
  custom:
    localhost.5173: off
```

## tcpcopy（端口转发模式）

用 `mode: tcpcopy` 开启（是运行模式之一，与 proxy/tunnel/tun/bypass 互斥）。开启后 **hosts 域名代理规则不再生效**，`allowIP` 仍有效。详见 [modes.md](modes.md#tcpcopy-端口转发)。

| 字段 | 默认 | 说明 |
|------|------|------|
| `mode` | `proxy` | 设为 `tcpcopy` 开启端口转发 |
| `tcpcopy.ip` | — | 转发目标 IP |
| `tcpcopy.port` | — | 转发目标端口 |
| `tcpcopy.enable` | false | **已废弃**，改用 `mode: tcpcopy`；为 true 时向后兼容（等价 `mode: tcpcopy`） |

```yaml
mode: tcpcopy
tcpcopy:
  ip: 10.0.0.2
  port: 3306
```

## geo（geoip/geosite 数据集）

顶层 `geoip:` / `geosite:` 各是一个**文件列表**，配了才启用 `hosts` 的 `geoip:xx` / `geosite:xx` 匹配。文件按扩展名区分：`.dat`（protobuf 数据集，一个文件多类别，`cats` 留空=全部）或纯文本列表（整文件即一个类别，`cats` 须恰好一个）。**同一类别可由多个文件合并取并集**（如 `geosite.dat` 的 `cn` + `direct-list.txt` 的 `cn`，`geosite:cn` 命中两者内容之和；重复去重、按列表顺序合并、类名大小写不敏感）。详见 [geo.md](geo.md)。

| 字段 | 类型 | 说明 |
|------|------|------|
| `geoip[].file` | string | geoip 数据文件（`.dat` 或 CIDR 文本列表） |
| `geoip[].cats` | []类别 | 从该文件加载的类别；`.dat` 留空=全部，文本列表须恰好一个 |
| `geosite[].file` | string | geosite 数据文件（`.dat` 或域名文本列表，如 `direct-list.txt`） |
| `geosite[].cats` | []类别 | 同上 |

```yaml
geoip:
  - file: ./geoip.dat         # .dat 一个文件多类别, 只解析一次
    cats: [cn]                # 留空则加载该 .dat 内全部类别
geosite:
  - file: ./direct-list.txt   # 文本域名列表, 整文件即一个类别
    cats: [cn]
hosts:
  - name: geoip:cn
    target: local        # 国内 IP 直连
  - name: geosite:cn
    target: local        # 国内域名直连
```

## default（默认路由，可热加载）

未命中任何 `hosts` 条目时使用。

| 字段 | 默认 | 说明 |
|------|------|------|
| `default.target` | `auto` | HTTP 默认出口：`local`/`remote`/`deny`/`auto` |
| `default.tcpTarget` | `remote` | TCP 默认出口：`auto`/`local`/`remote`/`deny`/`localport` |
| `default.localPort` | 空(默认 21/22) | `tcpTarget=localport` 时走本地直连的端口列表；**一旦配置则完全以此为准（覆盖而非追加）** |
| `default.dns` | `local` | DNS 服务器：`local` 当前环境 / `remote` 远程（仅 `target=remote` 有效） |
| `default.match` | `equal` | 默认域名比对方式：`contain`/`equal`（仅 `name` 无星号且未显式配 `match` 时生效） |
| `default.proxy` | 空 | 全局代理服务器，优先级低于 `-p`；支持多代理与 `local`/`deny` 后缀，见 [routing.md](routing.md#proxy-字段) |
| `default.blackholeIP` | `192.0.0.0` | 黑洞哨兵 IP：把域名(系统 hosts 或本配置)指向它，达成「无代理时本地不可达=拦截、有代理时强制走代理并远程解析」。命中该 IP 的连接强制 `target=remote`+`dns=remote`；Windows WinDivert 下强制拦截进引擎(不受 `bypassPrivate` 影响)。设 `off`/`none`/`disable` 关闭。专题详见 [blackhole-sentinel.md](blackhole-sentinel.md) |

## hosts（域名规则列表，可热加载）

按顺序逐条比对，命中即用该条。字段含义详见 [routing.md](routing.md)。

| 字段 | 说明 |
|------|------|
| `name` | 域名关键字；首/尾 `*` 通配（`*X` 后缀 / `X*` 前缀 / `*X*` 包含 / 无星号精确），详见 [routing.md](routing.md) |
| `match` | 可选，显式指定比对方式：`contain` 包含 / `equal` 完全相等（配了则 `name` 原样不解析星号，兼容旧配置） |
| `target` | `local`/`remote`/`deny`/`auto`（同 default.target） |
| `dns` | `local`/`remote`，仅 `target=remote` 有效 |
| `ip` | 本地解析 IP：命中则强制目标 IP 为该值（换 IP） |
| `port` | 目标端口转换列表，元素为 `{from, to}` |
| `proxy` | 指定代理服务器，支持多值与 `local`/`deny` 后缀，见 [routing.md](routing.md#proxy-字段) |
| `allowIP` | 允许访问该域名的客户端 IP 列表 |

```yaml
hosts:
  - name: github
    match: contain
    target: remote
    dns: remote
    proxy: http://127.0.0.1:8888, http://127.0.0.1:7777 local
  - name: dev.example.com
    ip: 127.0.0.1
    port:
      - from: 80
        to: 88
    allowIP:
      - 172.17.0.12
```

## tun（mode=tun 时生效）

Windows 与 Linux/macOS 底层是两套引擎（Windows=WinDivert 重定向、无虚拟网卡；Linux/macOS=gVisor 虚拟网卡），所以字段的生效范围不同。**推荐按系统分块写**：在 `tun.linux` / `tun.darwin` / `tun.windows` 下各只填该系统用得到的字段，程序按当前系统取对应块（整块覆盖顶层扁平字段）。

```yaml
tun:
  linux:
    addr: 10.9.0.1/24
    autoRoute: true
    bypassIPs: [192.168.199.1]
  darwin:
    addr: 10.9.0.1/24
    inboundPorts: [22]        # 外网 SSH 回包放行(pf)
    bypassIPs: [192.168.199.1]
  windows:
    excludeProcs: [openvpn.exe]  # 逃同机 OpenVPN 死循环
    bypassIPs: [203.0.113.10]
```

> **兼容**：旧的扁平写法（直接在 `tun:` 下写 `name/addr/...`，三平台通用）仍有效；配了对应系统块则以系统块为准。

### 字段与生效平台

| 字段 | 默认 | 生效平台 | 说明 |
|------|------|----------|------|
| `enable` | false | — | **已废弃**，改用顶层 `mode: tun` |
| `name` | 平台默认 | Linux/macOS | 网卡名（Linux `anytun0` / macOS `utunN`）；Windows 无网卡，忽略 |
| `addr` | `10.9.0.1/24` | Linux/macOS | 接口地址 CIDR；Windows 忽略 |
| `mtu` | 1500 | Linux/macOS | MTU；Windows 忽略 |
| `autoRoute` | **true** | Linux/macOS | 自动加/清理路由；`false` 只打印命令；Windows 忽略 |
| `bypassIPs` | 空 | 三平台 | 这些目标直连（Linux/macOS 加 `/32` 路由；Windows 排除捕获）。**以 IP 指定的上级代理（`-p`/`default.proxy`/`hosts[].proxy`）会自动并入，无需手动填**；只有域名指定的代理或 VPN 服务器 IP 等才需要在此手动列出 |
| `blockQUIC` | **true** | 三平台 | drop 命中 hosts(配 ip) 域名的 UDP443，逼 QUIC 回退 TCP |
| `bypassPrivate` | **true** | **仅 Windows** | 私网/LAN/链路本地（含虚拟机/VM 网段、`10/8`、`172.16/12`、`192.168/16`、`169.254/16`）一律直连、不进引擎。显式 `false` 才让私网 80/443 进引擎按 router 规则走；`loopback` 始终直连。Linux/macOS 直连子网靠路由天然直连，无需此项 |
| `excludeProcs` | 空 | **仅 Windows** | 这些进程(exe 名)出向不重定向，逃同机隧道(如 `openvpn.exe`)死循环 |
| `inboundPorts` | 空 | **仅 macOS** | pf reply-to 放行入站服务回包(如外网 SSH 22)。Linux 自动、Windows 无需 |
| `windivertDir` | 空(exe 同目录) | **仅 Windows** | `WinDivert.dll`+`WinDivert64.sys` 所在目录。可把驱动放到无空格/中文的干净路径(如 `C:\wd`)，exe 原地不动，绕开中文/空格路径导致的驱动加载失败 |

详见 [tun-features.md](tun-features.md)、VPN 共存见 [tun-dns-vpn-coexist.md](tun-dns-vpn-coexist.md)。

## tun.linux（mode=bypass 时生效，仅 Linux）

`mode=bypass`（物理网卡绕行）复用 `tun.linux` 下的两个字段，与 `mode=bypass` 配套。

| 字段 | 默认 | 说明 |
|------|------|------|
| `tun.linux.device` | 空(自动探测) | 手动指定绑定的物理网卡名（如 `eth0`） |
| `tun.linux.excludeNics` | 平台默认 TUN 名 | 采集直连子网时排除的网卡名（通常填另一实例的 TUN 网卡名） |

macOS/Windows 已移除 bypass 模式：macOS 入站回包用 `tun.inboundPorts`；Windows 逃逸靠
`tun.windows.excludeProcs`/`bypassIPs`。详见 [multi-instance-loop.md](multi-instance-loop.md)。

## loopGuard（死循环兜底熔断器）

同机 A(tun)+B(bypass, 仅Linux) 场景下，bypass 失效时的最后防线。默认开启。

| 字段 | 默认 | 说明 |
|------|------|------|
| `loopGuard.minActive` | 1000 | 全局在传连接数达到此值才启用占比检查；`0`=默认1000；`<0`=关闭。需 `ulimit -n` 远大于其 2 倍 |
| `loopGuard.ratio` | 80 | 单目标占全局在传连接的百分比阈值；`<=0` 用默认 80 |

详见 [multi-instance-loop.md](multi-instance-loop.md#第二层兜底loopguard-熔断器)。

## websocket（内网穿透）

配置按角色分 `server`（服务端）/ `client`（客户端）两块。服务端需配 `server.listen`/`users`；客户端需配 `client.connect`/`user`/`email`（缺一不发起连接）。详见 [modes.md](modes.md#websocket-内网穿透)。

| 字段 | 说明 |
|------|------|
| `websocket.server.listen` | 服务端监听地址端口 |
| `websocket.server.users` | 鉴权账号数组，每条 `{user, pass, disable}`，校验接入的订阅端；`disable: true` 可临时停用某个账号。pass 已弃用，推荐 key（`anyproxy -genkey`），字段详见 [websocket.md](websocket.md#多用户鉴权) |
| `websocket.server.allowIP` | 可接入的客户端 IP 白名单（CIDR/单 IP），留空=仅放行本机(loopback)，外部订阅方会被拒绝；按真实 TCP 来源判定。放行所有来源写 `0.0.0.0/0`（IPv6 源再加 `::/0`）；只写单个 `0.0.0.0` 是单 IP 精确匹配，等于全部拒绝 |
| `websocket.server.forward` | 服务端裸TCP转发入口列表，元素为 `{listen, email, tag}`；`tag` 与订阅端 `client.forward[].tag` 配对，决定连接落到对方哪条转发规则 |
| `websocket.client.connect` | 客户端连接的地址端口 |
| `websocket.client.host` | connect 的域名 |
| `websocket.client.proxy` | 订阅端**经上游 HTTP/SOCKS5 代理**回连服务端 B，格式 `scheme://host:port`：`socks5://`（走 SOCKS5）/ `http://`、`https://`（走 HTTP CONNECT）；其它 scheme 直接报错、不静默退化为直连。用于 `connect` 是内网/回环地址、本机不能直连的场景——先连这台可达代理，由它转到 `connect`。不配则直连（原行为）。与 `connect`/`forward` 一样**只在启动/每次重连时取一次，不参与热加载** |
| `websocket.client.user` / `.pass` | 客户端认证用户名 / 密码（发给服务端） |
| `websocket.client.email` | 用于定位用户，不鉴权 |
| `websocket.client.subscribe` | 订阅头部信息列表，元素为 `{key, val}` |
| `websocket.client.forward` | 订阅端裸TCP转发目标列表，元素为 `{tag, target}`；`tag` 需与服务端 `server.forward[].tag` 一致才配对，未匹配到的一律拒绝 |
| `websocket.client.uuid` | 本订阅端身份凭证，仅文件传输收发双方使用；**不在配置里写**，启动时自动生成并持久化到同名隐藏文件 `.router.uuid`，重启不变 | — |
| `websocket.client.direct.accept` | `true` 时起 QUIC 监听并把端点通告服务端，允许通过本机 `receive.allow` UUID 证明的订阅方直连自己（路径 C） | — |
| `websocket.client.direct.rules` | 本机入口规则 `{listen, forward: {email, tag}, via, allowIP}`。`allowIP` 留空=只放行回环直连（同 `websocket.server.allowIP`），全放行写 `["0.0.0.0/0", "::/0"]`。`via` 留空走 QUIC 直连，填 VPS 的 email 走该 VPS 的 QUIC 盲中继，保留值 `relay` 走服务端 WebSocket TCP（不回落到 QUIC/UDP）。`listen` 可用 `tcp://`（默认）、`udp://` 或 `both://`；`via: relay` 拒绝后两种。`forward.tag` 选择目标订阅方的 `forward[]` 规则，不是端口号 | — |
| `websocket.client.direct.encrypt` | `true` 时打洞控制包额外 AES-256-GCM 加密，防运营商按明文特征丢包；默认 `false`，对 `direct.rules[]` 与 `-send`/`-recv` 同时生效 | — |
| `websocket.client.direct.portmap` | `true` 时直连候选收集尝试 UPnP/PCP/NAT-PMP 端口映射；默认 `false` | — |
| `websocket.client.direct.punchFirst` | `true` 声明本机在受限 CGNAT 后、主动直连时须先发首包（让对端接受方推迟打洞）；家宽连公网/云主机不通时设 | — |
| `websocket.client.direct.relay` | `true` 时本机(公网 VPS)允许作为 A↔C 盲转发中继；无需为每对配 `forward`/`direct`，目标由发起方 `direct.rules[].via` 指定 | — |
| `websocket.client.direct.relayEmail` | 收紧 `direct.relay`：只放行这些来源 email 用本机中继；留空=不限制。精确匹配、大小写敏感；需服务端 B 为同版本 | — |
| `websocket.client.direct.relayPublic` | 可选公网中继地址数组；全部只写 IP 时每个 binding 使用随机端口并在全部 IP 上通告，全部写 `IP:port` 时使用固定端口；两种形态不能混写 | — |
| `websocket.client.direct.plainUdp` | 覆盖命令行 `-direct-plain-udp` 对本条连接的默认值，三态：不配跟随全局值，显式 `true`/`false` 只影响这一条 | `-direct-plain-udp` |
| `websocket.client.direct.lanAddrs` | 手工填本机局域网/内网 IP 数组（不带端口），额外参与打洞/QUIC 拨号竞速候选 | — |
| `websocket.client.receive` | 接收文件传输配置 `{dir, allow[], readonly}`；`allow` 每条 `{email, uuid, wol, dir}`，`readonly: true` 只出不进，`wol: true` 才允许这个 email 用 `-wol` 让本机代为广播（默认 `false`），`dir` 非空则覆盖该 email 上传时的落地目录（默认落到共享 `dir`） | — |
| `websocket.client.sendRecvOnly` | `true` 时强制这条配置只给 `-send`/`-recv` 取凭证，常驻进程不为它发起连接 | — |

> `websocket.client` 的直连/中继/文件传输字段（上表 `direct*` / `receive` / `sendRecvOnly`）完整语义、鉴权与示例见 [websocket.md](websocket.md#文件传输-send--recv--receive)；`-genkey` 生成 `key` 亦见该页。
