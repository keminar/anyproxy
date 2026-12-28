# 配置示例（router.yaml）

按场景给出可直接改用的 `conf/router.yaml` 片段。字段含义见 [configuration.md](configuration.md)，路由规则见 [routing.md](routing.md)。

> 约定：示例里 `<上级代理IP>`、`<VPN服务器IP>`、`en0`/`eth0` 等尖括号/网卡名按你的环境替换。TUN 相关配置按系统分块写（`tun.linux` / `tun.darwin` / `tun.windows`），程序按当前系统取对应块。

---

## 1. 最简：本机全局代理，转发到上级代理

本机所有 TCP 流量经 TUN 接管，转发到一个上级 socks5（或 tunnel/http）。三平台通用骨架：

```yaml
listen: 127.0.0.1:3000
log:
  dir: ./logs/

# 全局默认出口：走上级代理
default:
  target: remote
  tcpTarget: remote
  proxy: socks5://127.0.0.1:10000      # 上级代理，也可用 -p 传参

# 开 TUN 全局代理
mode: tun
tun:
  linux:
    addr: 10.9.0.1/24
    autoRoute: true
    bypassIPs: [<上级代理IP>]           # 上级代理必须直连，否则环路断网
  darwin:
    addr: 10.9.0.1/24
    autoRoute: true
    bypassIPs: [<上级代理IP>]
  windows:
    bypassIPs: [<上级代理IP>]           # Windows 上 bypassIPs = 排除捕获(直连)
```

> 以 **IP** 指定的上级代理（`-p`/`default.proxy`/`hosts[].proxy`）**会自动并入 `bypassIPs`**，上面示例里手动写 `bypassIPs: [<上级代理IP>]` 只是为了直观，可省略。若上级代理是**域名**，程序无法在此确定其 IP，仍需手动把 IP 填进 `bypassIPs`（或改用 IP 指定代理）。

---

## 2. 按域名分流

大部分直连、少数域名走代理、个别禁止。不开 TUN 时用系统代理/浏览器指向 `:3000`；开 TUN 时同样生效。

```yaml
listen: 127.0.0.1:3000
default:
  target: auto          # 默认：本地能连就本地，不能连转远程
  tcpTarget: remote
  dns: local

hosts:
  # 后缀通配：*.google.com 全走上级 tunnel 代理，远程 DNS
  - name: "*google.com"
    target: remote
    dns: remote
    proxy: tunnel://<上级IP>:3001

  # 指定走本地 8888(如 Charles)，连不通则本地直连
  - name: "*github.com"
    target: remote
    proxy: http://127.0.0.1:8888 local

  # 直接禁止
  - name: "*doubleclick.net"
    target: deny

  # 换 IP + 换端口，仅允许某客户端访问
  - name: dev.example.com
    ip: 127.0.0.1
    port:
      - from: 80
        to: 8080
    allowIP:
      - 172.17.0.12
```

`name` 通配：`*x` 后缀、`x*` 前缀、`*x*` 包含、无星号精确；详见 [routing.md](routing.md)。

---

## 3. Windows：同机跑 OpenVPN（防死循环）

Windows 用 WinDivert，若同机 OpenVPN 走 TCP 传输会被捕获→死循环。把 OpenVPN 进程排除即可：

```yaml
mode: tun
tun:
  windows:
    excludeProcs:
      - openvpn.exe          # 首选：按进程逃逸，与服务器 IP 无关
    bypassIPs:
      - <VPN服务器IP>        # 可选叠加：按 IP 排除捕获
    blockQUIC: true
```

原理与排查见 [tun-dns-vpn-coexist.md](tun-dns-vpn-coexist.md)。

### 3.1 Windows：访问虚拟机 / 内网主机

Windows 上 `tun.windows.bypassPrivate` **不配默认 `true`**：私网/LAN/链路本地（含 VirtualBox/VMware/Hyper-V/WSL2 网段）一律直连、不进引擎，所以访问虚拟机/内网主机**默认就直连**，通常无需额外配置。

只有两种情况才需要动它：

```yaml
mode: tun
tun:
  windows:
    # 想让某个私网目标改按 router 规则走代理时，关掉一刀切直连：
    bypassPrivate: false
    # 再用 bypassIPs 精确放行仍要直连的网段（其余私网则进引擎按规则）：
    bypassIPs:
      - 192.168.56.0/24      # 例：VirtualBox host-only 网段直连
```

- 默认（`bypassPrivate: true`）：整段私网直连，最省心；
- 想**代理某个私网目标**：`bypassPrivate: false`（私网 80/443 进引擎按规则）；
- 想**只精确放行某几段**、其余私网仍按规则：`bypassPrivate: false` + `bypassIPs` 列出要直连的网段。

判定细节见 [windows-windivert-redirect.md](windows-windivert-redirect.md) 的「两条连接与直连判定」。

---

## 4. macOS：这台 Mac 要能被外网 SSH 登录

macOS 无源策略路由，用 pf 放行入站服务端口的回包（需 root）：

```yaml
mode: tun
tun:
  darwin:
    addr: 10.9.0.1/24
    autoRoute: true
    inboundPorts:
      - 22                   # 外网 SSH
      - 443                  # 若这台 Mac 还对外提供 https
    bypassIPs: [<上级代理IP>]
```

> Linux 上入站回包由内置的 `ip rule` 源策略路由**自动**放行，无需配置。Windows(WinDivert) 也无需。

---

## 5. Linux 服务器：iptables 透明全局代理（不用 TUN）

用 iptables 把本机流量重定向到 anyproxy，比 TUN 更适合服务器：

```yaml
listen: 127.0.0.1:3000
default:
  target: auto
  tcpTarget: remote
  proxy: tunnel://<上级IP>:3001
# 不配 mode，靠 iptables 引流
```

配套 iptables（见 [deployment.md](deployment.md)）：

```bash
sudo useradd -M -s /sbin/nologin anyproxy
sudo iptables -t nat -A OUTPUT -p tcp -m owner --uid-owner anyproxy -j RETURN
sudo -u anyproxy ./anyproxy -daemon
sudo iptables -t nat -A OUTPUT -p tcp -m multiport --dport 80,443 -j REDIRECT --to-port 3000
```

---

## 6. tunneld 服务端

部署在出口服务器，接收 anyproxy 的请求。用 `-mode tunnel` 启动。

```yaml
listen: :3001
token: anyproxyproxyany       # 长度不限，两端一致即可（内部会自动归一化成 16 位 AES key）
allowIP:                      # 可选：限制来源
  - 203.0.113.0/24
default:
  target: auto
  tcpTarget: remote
```

启动：`./anyproxy -mode tunnel -c conf/tunneld.yaml`。客户端用 `proxy: tunnel://<本机IP>:3001` 指向它。

---

## 7. tcpcopy：端口转发（如连容器内 mysql）

开启后 hosts 规则失效，`allowIP` 仍有效。

```yaml
watcher: true
listen: 192.168.1.2:3306
allowIP:
  - 192.168.1.2
mode: tcpcopy
tcpcopy:
  ip: 10.0.0.2                # 目标(容器内)
  port: 3306
```

启动：`./anyproxy -c conf/tcpcopy.yaml`。（旧写法 `tcpcopy.enable: true` 仍兼容）

---

## 8. websocket 内网穿透

服务端（公网侧）监听，订阅端（内网侧）**主动回连**。可与代理同进程。有两条转发路径，原理与字段详解见 [websocket.md](websocket.md)。

> 服务端 `users[].user`/`pass` 要与订阅端 `client.user`/`pass` **对应一致**（`pass` 参与 token 校验，订阅端漏配会鉴权失败）；`email` 用于辨别/定位订阅端，本身不参与 token。

### 8.1 HTTP 头订阅转发（按请求头把公网请求送进内网）

公网侧带 `Anyproxy-Action: websocket` 头、且头部命中某订阅端 `subscribe` 的 HTTP 请求，被转发给该订阅端；订阅端用**本机代理**再向内网发起。

```yaml
# 服务端（公网）
listen: "0.0.0.0:3000"         # HTTP 头转发入口需显式对外监听
allowIP: ["203.0.113.30/32"]   # 替换为 HTTP 请求方出口 IP/CIDR
websocket:
  server:
    listen: :3002
    allowIP: ["198.51.100.20/32"] # 替换为订阅端出口 IP/CIDR
    users:
      - user: someuser
        pass: SomePass1234567890
```

```yaml
# 订阅端（内网另一台/另一进程）
websocket:
  client:
    connect: <服务端IP>:3002
    host: ws.example.com
    user: someuser
    pass: SomePass1234567890              # 与服务端一致（算 token，必填；至少 18 位、英文字母和数字都要有）
    email: user@example.com     # 定位订阅端
    subscribe:
      - key: X-Env              # 公网请求头命中 key=val 才转发给本端
        val: test
```

### 8.2 裸 TCP 端口转发（内网穿透 / 暴露内网 TCP 服务）

服务端起裸 TCP 监听端口，按 `email` 桥接到订阅端，订阅端 dial 写死的内网目标。

```yaml
# 服务端（公网）
listen: off                   # 纯穿透不需要本机代理监听，可关掉（不写则默认 127.0.0.1:3000，只绑本机回环）
websocket:
  server:
    listen: :3002
    allowIP:                   # 同时约束 WebSocket 订阅接入和裸 TCP/UDP 转发入口
      - "198.51.100.20/32"     # 替换为内网订阅端的出口 IP/CIDR
      - "203.0.113.30/32"      # 替换为 SSH 访问者的出口 IP/CIDR
    users:
      - user: someuser
        pass: SomePass1234567890
    forward:
      - listen: :2222         # 公网入口端口（裸TCP监听）
        email: home@example.com # 转发给此 email 的订阅端
        tag: ssh               # 与订阅端 forward[].tag 配对；改 listen 不用跟着改这个
```

```yaml
# 订阅端（内网，email 与服务端 forward.email 对应）
listen: off                   # 订阅端做纯裸TCP转发时也不需要本机代理监听
websocket:
  client:
    connect: <服务端IP>:3002
    host: ws.example.com
    user: someuser
    pass: SomePass1234567890
    email: home@example.com
    forward:
      - tag: ssh              # 必须与服务端该条 forward[].tag 字符串相等，不是端口号
        target: 127.0.0.1:22  # 收到该 tag 的连接就 dial 内网真实目标（本机 sshd）
    # 纯裸TCP转发无需 subscribe：email 命中 forward 规则即允许空订阅
```

用法：`ssh -p 2222 youruser@<服务端IP>` → 打到内网机器的 22。订阅端只会 dial 自己 `forward` 列出 `tag` 对应的 `target`，未列的 tag 拒绝（天然白名单）。多目标就加多条 `forward`，不同内网机器用不同 `email`/`tag` 区分。

> `listen: off`（或 `-l off`）关闭本机代理监听，只跑 websocket 后台，适合纯穿透。**注意**：只有「裸 TCP 转发」能这么用；websocket 的「HTTP 头订阅」路径（8.1）依赖本机代理端口，关掉后不生效。

### 8.3 订阅端同时连多台服务端

订阅端一个进程可同时回连多台 server，各自独立账号/转发表，用复数的 `clients` 数组（每项就是一个完整的 8.1/8.2 里 `websocket.client` 块）：

```yaml
# 订阅端：同时穿透两台不同的服务端，tag 可以重复(各自独立转发表, 不会冲突)
listen: off
websocket:
  clients:
    - connect: <服务端A IP>:3002
      host: ws-a.example.com   # 可选, 走 TLS 网关时用
      user: someuser
      pass: SomePass1234567890
      email: home@example.com
      forward:
        - tag: ssh
          target: 127.0.0.1:22
    - connect: <服务端B IP>:3002
      user: anotheruser
      pass: AnotherPass123456789
      email: office@example.com
      subscribe:                # 可选, 该台如果还要走 HTTP 头订阅路径(8.1)就配, 纯裸TCP转发(本例)不需要
        - key: X-Env
          val: office
      forward:
        - tag: rdp
          target: 192.168.1.10:3389
```

`clients` 每一项都是完整独立的 `websocket.client` 块，`host`/`subscribe`/`forward` 等字段和单块写法（8.1/8.2）用法完全一样，按各自订阅端的需要配，不用每项都写全。不配 `clients` 时行为不变（仍读单个 `client` 块），字段/常见坑详见 [websocket.md](websocket.md#同时订阅多台-server)。

### 8.4 服务端多用户鉴权 + 停用某个账号

`websocket.server.users` 本身就是数组，一台服务端可以接受多个订阅端、各用各的账号；给某条加 `disable: true` 就能不删配置、不改密码地临时停掉某个订阅端：

```yaml
# 服务端（公网）：接受两个订阅端，账号各不相同；office 临时停用
websocket:
  server:
    listen: :3002
    users:
      - user: home
        pass: HomePass1234567890
      - user: office
        pass: OfficePass1234567890
        disable: true          # 临时停用, 该账号的订阅端连不上, 服务端日志会打 user office is disabled
    forward:
      - listen: :2222
        email: home@example.com
      - listen: :2223
        email: office@example.com
```

配合 8.3 的写法，两个订阅端各自在自己的 `websocket.client.user`/`pass`（8.1/8.2 的写法）或 `clients[].user`/`pass`（8.3 的写法）里填对应账号即可；不影响 `email`（`email` 仍是独立字段，用于服务端 `forward.email` 定位订阅端，不参与鉴权）。`disable` 热加载生效，字段详见 [websocket.md](websocket.md#多用户鉴权)。

### 8.5 QUIC 直连（打洞，数据不经服务端）

前面几例数据都经服务端转发。这条路径把入口挪到订阅端自己机器上，两个订阅端直接打洞建 QUIC 连接，服务端只转交信令：

```yaml
# 服务端（公网，只转信令，不转数据）
websocket:
  server:
    listen: :3002
    users:
      - user: office
        pass: OfficePass1234567890
      - user: home
        pass: HomePass1234567890
```

```yaml
# C（被连的一方，内网 RDP 所在机器）
listen: off
websocket:
  client:
    connect: <服务端IP>:3002
    user: home
    pass: HomePass1234567890
    email: home@example.com
    direct:
      accept: true              # 允许别人直连自己；监听按需起、空闲释放，平时不占端口
    forward:
      - tag: rdp                # 复用同一张白名单：未映射的 tag 一律拒绝
        target: 192.168.1.10:3389
    receive:
      allow:
        - email: office@example.com
          uuid: "<initiator UUID>"
```

```yaml
# A（发起的一方，入口在自己机器上）
listen: off
websocket:
  client:
    connect: <服务端IP>:3002
    user: office
    pass: OfficePass1234567890
    email: office@example.com
    direct:
      rules:
        - listen: "both://127.0.0.1:13389" # 本机入口，mstsc 连这里；协议前缀 tcp://(默认,可不写)/udp://both://，RDP 8+ 用 both://
          forward:
            email: home@example.com # 直连到这个 email 的订阅端
            tag: rdp                # 选对方 forward[] 里的哪条规则(白名单选号)，不是内网目标端口；对方没配这个 tag 就拒绝
```

用法：`mstsc` 连 `127.0.0.1:13389`，实际字节走 A↔C 的 QUIC 直连，不经服务端。打洞失败就直接失败（连接被关掉，日志写明每条候选卡在哪），**没有中继回落**——要经中继就照 8.2 配 `server.forward`，两条路径互不兜底。字段与打洞机制详见 [websocket.md](websocket.md#配置字段)。

**运营商按明文特征丢打洞包时**：给 A 这台机器加 `direct.encrypt: true`（按 client 一次性开关，不是按每条规则单独配；两端要都开或都不开；不依赖 `uuid`/`receive.allow`），详见 [websocket.md](websocket.md#打洞控制包加密directencrypt)：

```yaml
    direct:
      encrypt: true
      rules:
        - listen: "both://127.0.0.1:13389"
          forward:
            email: home@example.com
            tag: rdp
```

**两台机器其实在同一局域网**时，可以用 `websocket.client.direct.lanAddrs` 手工把本机内网 IP 加为候选（不做网卡自动扫描），让直连优先走内网而不是绕公网，详见 [websocket.md](websocket.md#多条路同时打谁通用谁)。

### 8.6 直连收发文件（不依赖对端装 sshd/rsync）

复用 8.5 的直连通道收发文件。对端只需一个目录，跨 Windows 也不用装任何服务：

```yaml
# C（放文件的一方，接着 8.5 的 C 配置加一段）
websocket:
  client:
    direct:
      accept: true
    receive:
      dir: D:/incoming          # 收到的文件落这里，也是允许被取走的根目录；不配 dir 则收发都拒绝
      allow:                    # 一条一个 {email, uuid}; 留空=谁都不接受
        - email: office@example.com
          uuid: 3fa85f64-5717-4562-b3fc-2c963f66afa6   # 从 A 的 UUID 状态文件安全读取, 见下
```

`email` 只是备注/查找用，真正的凭证是 `uuid`——这份配置的身份，不能在 A 的配置文件里手动配：A 第一次启动时会自动生成，不会输出到日志（同时持久化到配置文件同目录、同名的隐藏文件，比如 `office.yaml` 对应 `.office.uuid`，重启不变），把这个值抄过来填在这里（`receive.allow[].uuid` 是可以手动配的字段）即可。注意是"按配置文件"而不是"按机器"：同一台机器上用 `-c` 指向不同配置文件会各自生成独立的 uuid，不会共用。

**`allow` 是双向的**：填在这里的人既能往 `dir` 发文件，也能取走 `dir` 下的东西。所以 `dir` 要指一个专门用来交换文件的目录，别随手指向什么重要位置。

两个方向都不用常驻进程，一条命令跑完就退出：

```bash
# 推给对方（人在 A 上操作，把 A 的文件送到 C）
anyproxy -c conf/office.yaml -send D:/photos -to home@example.com

# 从对方取（人也在 A 上操作，C 那边不需要有人；路径相对 C 的 receive.dir）
anyproxy -c conf/office.yaml -recv home@example.com:photos -to D:/pulled
anyproxy -c conf/office.yaml -recv home@example.com:photos/2024.zip -to D:/pulled
```

打洞不成功就报错、一个字节都不传（退出码非零），脚本里 `anyproxy -send ... && echo ok` 直接可用。设计细节（分块校验、断点占位、重名不覆盖等）详见 [websocket.md](websocket.md#配置字段)。

**打洞走不通时**（双方都在严格 NAT/CGNAT 后面，比如同一个运营商大内网互相看不见），不用改任何配置——C 不需要开 `direct.accept`，`receive` 原样复用——只在命令上加一个参数，两个方向都认：

```bash
anyproxy -c conf/office.yaml -send D:/photos -to home@example.com -via relay
anyproxy -c conf/office.yaml -recv home@example.com:photos -to D:/pulled -via relay
```

数据经过 B 转发，但同样是端到端加密的：`receive.allow` 里配的 `uuid` 被直接当作这次传输的加密密钥的派生来源，B 转发的是密文，看不到文件内容；换来的是不依赖打洞——只要 A、C 都连着同一个 B 就能传，代价是吞吐受 B 带宽限制。详见 [websocket.md](websocket.md#配置字段)。

注意 `-recv -via relay`（经中继**取**文件）要求服务端 B 也升级到本版本，否则会明确报错；`-recv -via direct` 不受影响，B 一行都不用动。

---

## 9. 同机双实例：A 开 TUN + B 作出口（防死循环，Linux）

A 做全局代理并转给同机 B，B 普通模式出口。**B 必须 `mode=bypass` 逃出 A 的 TUN**，否则死循环。
bypass 模式仅 Linux 支持（macOS/Windows 已移除）。

```yaml
# A: conf/a.yaml —— 全局代理，转发给同机 B
mode: tun
tun:
  linux: { addr: 10.9.0.1/24, autoRoute: true, bypassIPs: [127.0.0.1] }
default:
  target: remote
  proxy: socks5://127.0.0.1:11000    # B 的监听
```

```yaml
# B: conf/b.yaml —— 出口，绑物理网卡逃出 A 的 TUN（仅 Linux）
listen: :11000
mode: bypass
tun:
  linux:
    device: eth0                      # 留空则自动探测默认路由网卡
loopGuard:
  minActive: 1000                     # 兜底熔断器，默认已开
  ratio: 80
```

详见 [multi-instance-loop.md](multi-instance-loop.md)。

---

## 附：命令行覆盖

`listen`/`proxy`/`mode` 等可用命令行覆盖配置（命令行优先），便于同一份配置跑不同实例：

```bash
./anyproxy -c conf/router.yaml -l :3001 -p 'socks5://127.0.0.1:10000'
./anyproxy -c conf/router.yaml -mode tun
```

完整参数见 [cli.md](cli.md)。
