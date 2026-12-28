package conf

import (
	"bytes"
	"errors"
	"fmt"
	"io"
	"log"
	"net"
	"os"
	"path/filepath"
	"runtime"
	"strings"

	"github.com/keminar/anyproxy/utils/geo"
	"gopkg.in/yaml.v2"
)

type PortMap struct {
	From uint16 `yaml:"from"` //原目标地址
	To   uint16 `yaml:"to"`   //新目标地址
}

// Host 域名
// name 支持首/尾 * 通配, 无需再配 match(去掉星号后的部分记为 X):
//
//	name: google.com     精确匹配      → 仅 google.com
//	name: "*google.com"  末尾一致(后缀) → www.google.com 命中, www.google.com.hk 不命中
//	name: "google.com*"  开头一致(前缀) → google.com/google.com.hk 命中, www.google.com 不命中
//	name: "*google.com*" 子串包含       → 含 google.com 的任意位置都命中
//
// 也支持按 geo 数据集匹配(需配 geo.ip / geo.site 加载 .dat):
//
//	name: geoip:cn       目标 IP 命中 geoip 类别 cn
//	name: geosite:cn     目标域名命中 geosite 类别 cn
//
// 显式配置 match 时以 match 为准(向后兼容 contain/equal, name 原样不解析星号)。
type Host struct {
	Name    string    `yaml:"name"`    //域名关键字, 首/尾 * 通配(见上)
	Match   string    `yaml:"match"`   //可选, 显式指定: contain 包含, equal 完全相等
	Target  string    `yaml:"target"`  //local 当前环境, remote 远程, deny 禁止, auto根据dial选择
	DNS     string    `yaml:"dns"`     //local 当前环境, remote 远程, 仅当target使用remote有效
	IP      string    `yaml:"ip"`      //本地解析ip
	Port    []PortMap `yaml:"port"`    //目标端口转换
	Proxy   string    `yaml:"proxy"`   //指定代理服务器
	AllowIP []string  `yaml:"allowIP"` //可以访问的客户端IP
}

// Matched 判断 target(域名或IP) 是否命中本 host 规则。
// 优先级: 显式 Match(旧语义, name 原样) > name 首/尾 * 通配 > defaultMatch > equal。
func (h Host) Matched(target, defaultMatch string) bool {
	name := h.Name
	// geo 数据集匹配: geoip:xx 按 target(IP) 匹, geosite:xx 按 target(域名) 匹。
	// findHost 会分别用域名和 IP 各调一次, 传错类型时 geo.MatchIP/MatchSite 自然返回 false。
	if cat, ok := strings.CutPrefix(name, "geoip:"); ok {
		return geo.MatchIP(cat, target)
	}
	if cat, ok := strings.CutPrefix(name, "geosite:"); ok {
		return geo.MatchSite(cat, target)
	}
	// 显式配置 match 时按旧语义处理, 保证向后兼容
	if h.Match != "" {
		switch h.Match {
		case "equal":
			return name == target
		case "contain":
			return strings.Contains(target, name)
		default:
			return false //未支持的比对方式, 不匹配
		}
	}
	// 未显式配 match: 解析 name 首/尾 * 通配
	hasPre := strings.HasPrefix(name, "*")
	hasSuf := strings.HasSuffix(name, "*")
	if hasPre || hasSuf {
		core := strings.Trim(name, "*")
		switch {
		case hasPre && hasSuf:
			return strings.Contains(target, core)
		case hasPre:
			return strings.HasSuffix(target, core)
		default: // 仅尾部 *
			return strings.HasPrefix(target, core)
		}
	}
	// 无 * : 走 default.match, 兜底 equal
	switch defaultMatch {
	case "contain":
		return strings.Contains(target, name)
	case "equal", "":
		return name == target
	default:
		return false //未支持的比对方式, 与显式 match 保持一致
	}
}

// Log 日志
type Log struct {
	Dir string `yaml:"dir"`
}

// Subscribe 订阅标志
type Subscribe struct {
	Key string `yaml:"key"` //Header的key
	Val string `yaml:"val"` //Header的val
}

// ServerForward 服务端(tunnel侧)裸TCP端口转发入口(内网穿透)。
// 在 Listen 端口起裸TCP监听, 每个连接经websocket转发给该 Email 的订阅方。
//
// Listen 可以带协议前缀, 形如 "both://:2222"(等价的还有 "tcp://"/"udp://", 不写
// 前缀按 tcp): 协议直接写在监听地址前面, 一眼就能看出"这个监听口子是什么协议",
// 不需要跳到另一个字段才能拼出完整含义——之前 Protocol 是与 Listen 分开的独立字段,
// 两者的关系只能靠读代码/文档才知道。方法 Protocol()/Addr() 从 Listen 里解出这两半,
// Addr() 是真正喂给 net.Listen/net.ResolveUDPAddr 的那部分(前缀已经剥掉)。
//
// 两种协议在这条中继路径上**各走各的**, 不共用一条通道: TCP 仍旧经 websocket
// 转发, UDP 另起一条 UDP 中继(见 nat/relay_udp.go)。绝不能把 UDP 塞进 websocket
// —— 那是 TCP, 会给每个数据报强加重传与保序, 把 RDP 的 UDP 通道特意要绕开的
// 队头阻塞又请回来, 只会更卡。
//
// both 用于 RDP: mstsc 的主通道是 TCP 3389, RDP 8+ 的图形通道另用同号 UDP 3389,
// 只转发 TCP 等于把后者堵死。入口两个监听同号, 客户端不用改配置。
type ServerForward struct {
	Listen string `yaml:"listen"` //监听地址, 可带协议前缀, 如 ":2222"、"both://:2222"
	Email  string `yaml:"email"`  //转发给此email的订阅方

	// Tag 与订阅方 client.forward[].tag 配对的标识, 决定这条入口的连接落到订阅方
	// 哪条转发规则。与 Listen 的物理监听端口彻底解耦: 改 Listen 不需要跟着改订阅方
	// 配置, 也不必再靠"端口数值凑巧相等"这种隐式约定去配对。
	Tag string `yaml:"tag"`
}

// Protocol 从 Listen 的协议前缀解出协议名; 没写前缀返回空串(WantTCP 按 tcp 处理)。
func (f ServerForward) Protocol() string { proto, _ := splitListenScheme(f.Listen); return proto }

// Addr 去掉协议前缀后的监听地址, 真正喂给 net.Listen/net.ResolveUDPAddr 用。
func (f ServerForward) Addr() string { _, addr := splitListenScheme(f.Listen); return addr }

// WantTCP 是否要起 TCP 入口(经 websocket 中继)。留空按 tcp 处理, 与旧配置一致。
func (f ServerForward) WantTCP() bool { return protoWantTCP(f.Protocol()) }

// WantUDP 是否要起 UDP 中继入口。
func (f ServerForward) WantUDP() bool { return protoWantUDP(f.Protocol()) }

// ValidProtocol 配置里写了不认识的前缀时要能报出来, 而不是静默退化成 tcp。
func (f ServerForward) ValidProtocol() bool { return protoValid(f.Protocol()) }

// ClientForward 订阅方(proxy侧)裸TCP端口转发目标。
// 收到服务端某条 Tag 一致的入口来的连接时, dial 写死的 Target(内网真实目标)。
// Tag 未在本地命中则拒绝(天然白名单)。
type ClientForward struct {
	Tag    string `yaml:"tag"`    //对应服务端入口的 forward[].tag
	Target string `yaml:"target"` //写死的dial目标, 如 "127.0.0.1:22"

	// AllowRelay 这条tag是否允许经服务端B的中转(websocket裸TCP转发、UDP relay)触发。
	// 留空(nil)按true处理, 与改动前的行为一致。
	//
	// 同一张 forward 表被两条路径共用: A 走 QUIC 直连(direct_accept.go/direct_udp.go),
	// 连接建立本身要过身份比对那一关; B 走 websocket/UDP 中转(nat/forward.go、
	// relay_udp_client.go), 只要是这条连接的对端(即B自己)敢发 CREATE/OPEN 带上某个
	// tag, C 就会直接 dial, 没有任何"这个 tag 该不该让 B 碰"的判断——B 对具体触发哪个
	// tag 拥有的权力其实等同于"C 配过的任意内网目标都能被它点名转发", 而部分 forward
	// 条目的本意只是开给认证过的 A 直连, 不想连 B 都能代为触发。
	//
	// 显式配 allowRelay: false 即可把这条 tag 从 B 可见的白名单里摘掉(见
	// nat/forward.go buildRelayForward), A 的直连路径不受影响, 仍用全量表。
	AllowRelay *bool `yaml:"allowRelay"`
}

// RelayRequestAllowed 这条tag是否允许经服务端B的中转路径触发。AllowRelay 留空按true处理。
func (f ClientForward) RelayRequestAllowed() bool {
	if f.AllowRelay != nil {
		return *f.AllowRelay
	}
	return true
}

// ClientDirect 订阅方(A侧)的直连入口规则: 在本机 Listen 起裸TCP监听, 进来的连接不再经
// 服务端中转, 而是用 QUIC 直接连到 Forward.Email 对应的另一个订阅方(C), 由对方按
// Forward.Tag 查它自己的 client.forward[tag] 决定 dial 哪个内网目标。
//
// 与 ServerForward 的区别: ServerForward 的入口在服务端(B)上、数据经 websocket 由 B 转发;
// 这里的入口在订阅方(A)自己机器上、数据走 A<->C 直连, B 只参与交换地址的信令。
//
// Listen 可以带协议前缀, 形如 "both://:13389"(等价的还有 "tcp://"/"udp://", 不写
// 前缀按 tcp): 协议与要监听的地址写在一起, 一眼就能看出这个监听口子是什么协议——
// 之前 Protocol 是与 Listen 分开的独立字段, 两者的关系只能靠读代码/文档才知道。
//
// 两种协议在 QUIC 上的承载不同, 语义才对得上: TCP 走 stream(可靠有序), UDP 走
// datagram(不可靠无序, RFC 9221)。不能拿 stream 扛 UDP —— 那会给 UDP 强加重传与
// 保序, 把队头阻塞又请回来。
//
// both 常用于 RDP: mstsc 的主通道走 TCP 3389, 而 RDP 8+ 的 Enhanced RDP 会用
// UDP 3389 走图形通道专门对抗卡顿, 只转发 TCP 等于把它堵死。
//
// DirectForwardTarget 直连规则"要去连谁、连他哪条转发规则"这两件事收在一起: 语义上
// 本就是一体的(单独一个 Email 没法定位到具体转发目标, 单独一个 Tag 也不知道是谁的
// forward 表), 分开平铺反而让人误以为二者互相独立。
type DirectForwardTarget struct {
	Email string `yaml:"email"` //目标订阅方的 email(须与本条 server 连接下同一个 B 上的另一订阅方一致)

	// Tag 不是"拨到内网目标的端口"、也不是这条 Listen 自己的端口——这个字段以前叫
	// forwardPort, 容易被当成端口号看待, 实际上它选的是 C 自己 client.forward[] 表里
	// 的哪一条规则(按 tag 配对), 真正 dial 哪个内网 target 由 C 的配置决定, A 这边填
	// 错/乱填只会被 C 拒绝。这是故意设计成白名单: 没有它, A 只凭 Email 就能让 C 转发到
	// C 配过的**任意**内网目标, 相当于把 C 的全部转发表都开放给对面; 有了它, C 只认
	// 自己在 forward 里列出的 tag, A 连不认识的目标都摸不到。
	Tag string `yaml:"tag"`
}

// ClientDirect 订阅方(A侧)的直连入口规则。
//
// 与 ServerForward 的区别: ServerForward 的入口在服务端(B)上、数据经 websocket 由 B 转发;
// The subscriber (A) owns the entry listener; Via selects the data path.
//
// Listen 可以带协议前缀, 形如 "both://:13389"(等价的还有 "tcp://"/"udp://", 不写
// 前缀按 tcp): 协议与要监听的地址写在一起, 一眼就能看出这个监听口子是什么协议——
// 之前 Protocol 是与 Listen 分开的独立字段, 两者的关系只能靠读代码/文档才知道。
//
// 两种协议在 QUIC 上的承载不同, 语义才对得上: TCP 走 stream(可靠有序), UDP 走
// datagram(不可靠无序, RFC 9221)。不能拿 stream 扛 UDP —— 那会给 UDP 强加重传与
// 保序, 把队头阻塞又请回来。
//
// both 常用于 RDP: mstsc 的主通道走 TCP 3389, 而 RDP 8+ 的 Enhanced RDP 会用
// UDP 3389 走图形通道专门对抗卡顿, 只转发 TCP 等于把它堵死。
type ClientDirect struct {
	Listen  string              `yaml:"listen"`  //本机入口监听地址, 可带协议前缀, 如 ":13389"、"both://:13389"
	Forward DirectForwardTarget `yaml:"forward"` //连去哪个订阅方、用它的哪条 forward 规则(见 DirectForwardTarget)

	// AllowIP 限制访问本机入口的 TCP/UDP 源 IP，支持 IPv4、IPv6 和 CIDR；空列表不限制。
	AllowIP []string `yaml:"allowIP,omitempty"`

	// Via is empty for direct QUIC. The exact value "relay" selects the broker's
	// WebSocket TCP relay without fallback. Other values identify a public VPS
	// with direct.relay enabled for blind UDP forwarding of end-to-end QUIC/TLS.
	//
	// 适用 A、C 都在受限 CGNAT 后、彼此直连打不通、但各自能连通公网 VPS 的场景。VPS 无需为每对
	// A-C 配 forward/direct/receive.allow, 只需一个 direct.relay 总开关。详见
	// docs/direct-relay-design.md。
	Via string `yaml:"via"`
}

// UsesWebSocketRelay reports whether this entry explicitly selects broker TCP relay.
// The reserved value is exact and case-sensitive; other nonempty values are VPS emails.
func (d ClientDirect) UsesWebSocketRelay() bool { return d.Via == "relay" }

// Protocol 从 Listen 的协议前缀解出协议名; 没写前缀返回空串(WantTCP 按 tcp 处理)。
func (d ClientDirect) Protocol() string { proto, _ := splitListenScheme(d.Listen); return proto }

// Addr 去掉协议前缀后的监听地址, 真正喂给 net.Listen/net.ResolveUDPAddr 用。
func (d ClientDirect) Addr() string { _, addr := splitListenScheme(d.Listen); return addr }

// WantTCP 是否要起 TCP 入口。留空按 tcp 处理, 保持与旧配置一致。
func (d ClientDirect) WantTCP() bool { return protoWantTCP(d.Protocol()) }

// WantUDP 是否要起 UDP 入口。
func (d ClientDirect) WantUDP() bool { return protoWantUDP(d.Protocol()) }

// ValidProtocol 配置里写了不认识的前缀时要能报出来, 而不是静默退化成 tcp。
func (d ClientDirect) ValidProtocol() bool { return protoValid(d.Protocol()) }

// 入口支持的协议取值。直连入口(ClientDirect)与中继入口(ServerForward)共用。
const (
	ProtoTCP  = "tcp"
	ProtoUDP  = "udp"
	ProtoBoth = "both"
)

// splitListenScheme 从 "scheme://addr" 里拆出协议前缀和真正的监听地址。没写
// scheme(不含 "://")时协议按空串处理(WantTCP 等就地当 tcp), addr 就是原始整串。
// 前缀本身合不合法(是不是 tcp/udp/both 之一)不在这里判断, 交给 protoValid ——
// 拆分和校验分开, 写错前缀时调用方才能把原始值如实打进错误日志。
func splitListenScheme(raw string) (proto, addr string) {
	if i := strings.Index(raw, "://"); i >= 0 {
		return raw[:i], raw[i+3:]
	}
	return "", raw
}

func protoWantTCP(p string) bool { return p == "" || p == ProtoTCP || p == ProtoBoth }
func protoWantUDP(p string) bool { return p == ProtoUDP || p == ProtoBoth }
func protoValid(p string) bool {
	switch p {
	case "", ProtoTCP, ProtoUDP, ProtoBoth:
		return true
	}
	return false
}

// DirectSettings QUIC 直连(A<->C 不经服务端转发数据)相关的全部配置, 挂在
// websocket.client.direct 一个块下。把原来十来个平铺的 directXxx 字段(directAccept、
// directEncrypt、directPortmap、directPunchFirst、directRelay、directRelayAllow(今
// relayEmail)、directRelayPublic、directLanAddrs、directPlainUdp)和入口规则数组(原来平铺的
// direct: [...])合到一起, 字段名去掉 direct 前缀(前缀已经在外层 direct: 这个 key 上
// 体现了, 块内重复没有意义)。
//
// 这是破坏性改动(v0.x 阶段直接切, 不留旧平铺字段的兼容层): 旧配置文件要把这些字段
// 从 websocket.client 顶层挪进 direct: 块、原来的 direct: [...] 改名成 direct.rules。
type DirectSettings struct {
	// Accept 为 true 时起 QUIC 监听并把端点通告给服务端, 允许其它订阅方直连自己
	// (原 directAccept)。与 Rules 互相独立: 只想被别人直连就单开 Accept, 只想主动
	// 直连别人就单配 Rules。
	Accept bool `yaml:"accept"`

	// Rules 本机直连入口规则(见 ClientDirect), 原来平铺的 direct: [...]。
	Rules []ClientDirect `yaml:"rules"`

	// Encrypt 为 true 时, 本机作为打洞发起方(A)时发出的打洞控制包(PUNCH/PONG)都会
	// 加密, 防止运营商设备按明文里 "ANYPROXY-DIRECT-PUNCH" 这类可见 ASCII 特征串
	// 识别并丢弃(原 directEncrypt)。
	//
	// 密钥从本次会话的一次性 token 派生(见 nat/direct_crypto.go 的 deriveDirectSessionKeys),
	// **不依赖 uuid/receive.allow**:打洞包加密的唯一目的是防 DPI、不承担鉴权(鉴权在别处),
	// 密钥只需"两边都有、DPI 中间盒没有"——token 由 A 生成、经服务端 B 的信令发给对端, 正好
	// 满足。这个开关不改变 QUIC 的 UUID 证明要求。
	//
	// 按 client 一次性开关, 不是每条 rules[] 规则单独配: 对 rules[] 端口转发与 -send/-recv
	// 文件传输同时生效。纯 opt-in: 默认 false 时协议与之前完全一样(明文), 零行为变化。
	// 两端都要开(或都不开)才对得上——一端加密另一端不认识, 打洞包会被丢。
	Encrypt bool `yaml:"encrypt"`

	// Portmap 为 true 时, 直连候选收集(nat/direct_reflect.go 的 gatherCandidates)
	// 才会去尝试 UPnP/PCP/NAT-PMP 端口映射; 默认 false 不试(原 directPortmap)。
	//
	// 默认关掉的原因: 这三种协议对家用路由器的命中率很低(多数默认关闭或路由器压根
	// 不支持), 探测本身还要等三个协议各自的超时(实测能占掉 gatherCandidates 一两秒),
	// 大多数情况下只是让日志多刷三行失败原因、让直连多等一会, 却几乎从没真正提供过
	// 一条候选。它唯一能救的场景是对称 NAT(反射器探到的端口对第三方没用, 只能靠路由器
	// 直接开洞), 救不了 CGNAT(见 docs/websocket.md「端口映射能救什么、不能救什么」)——
	// 用得上的人不多, 不该让多数用户都为它多等这一两秒。确认自己路由器支持、且怀疑自己
	// 是对称 NAT 时再打开。
	Portmap bool `yaml:"portmap"`

	// PunchFirst 为 true 时声明"本机在受限的运营商级 CGNAT 后面, 主动发起直连时
	// 必须由本机先发出第一个打洞包"(原 directPunchFirst)。设了它, 本机作为发起方去
	// 连对端时, 会让对端(接受方)**推迟**自己的打洞, 好让本机先打。
	//
	// 为什么需要: 这类 CGNAT 有个特性——如果它在自己发出第一个包之前先收到了对端的包,
	// 它对这个目的地的映射就被"毒化"(之后用的外网端口不再是通告出去的那个), 双向全灭。
	// 而 anyproxy 默认是"接受方先打", 当本机(CGNAT)作为发起方去连一个公网/云主机时, 对端
	// (接受方)先打 -> 本机被毒化 -> 连不上。设成 true 就翻转这一跳的打洞顺序。详细的机制、
	// 证据和排查见 docs/direct-punch-order.md。
	//
	// 按机器设(不是按每条 rules 规则), 因为"本机在不在 CGNAT 后"是这台机器的属性; 对
	// rules[] 端口转发与 -send/-recv 文件传输同时生效。只有主动发起方是 CGNAT 侧时才需要
	// 设(比如家宽机器);公网/云主机作为发起方去连家宽时保持默认(接受方=家宽先打)即可,
	// 不要设。两端都是 CGNAT 的直连本就极难打通, 这个开关不覆盖那种场景。
	PunchFirst bool `yaml:"punchFirst"`

	// Relay 为 true 时, 本机(一台公网 VPS)允许作为 A<->C 之间的**盲转发中继**(原
	// directRelay): 收到服务端(B)转来的中继请求, 就为这一对开一个专用 UDP socket、
	// 探到自己的公网端点、让 A 和 C 都朝它打洞, 之后在两个来源地址之间盲转发不透明
	// UDP 包。QUIC/TLS 端到端在 A<->C, 本机全程看不到明文, 也不解 QUIC。
	//
	// 关键: 本机**不需要**为每对 A-C 配 forward/rules/receive.allow, 只要这一个开关。
	// 目标 C 由 A 在请求里用 rules[].via 指定。数据不经服务端 B。详见 docs/direct-relay-design.md。
	//
	// 默认 false: 不开就完全不参与中继(收到中继请求直接回错)。开了即对 B 内所有已鉴权订阅方
	// 开放中继; 用 RelayEmail 可收紧到指定来源 email。
	Relay bool `yaml:"relay"`

	// RelayEmail 收紧 Relay: 只有这里列出的来源 email(即发起中继的 A 的、经 B
	// 认证过的 email)才能用本机中继。留空(且 Relay 为 true)= 不限制, B 内任何已鉴权
	// 订阅方都能用。仅 email 白名单, 不涉及 uuid——中继本身不做身份鉴权(那在 A<->C 的 e2e
	// QUIC 层, 见 docs/direct-relay-design.md), 这里只是"谁能占用本机中继资源"的准入。
	//
	// 按字符串精确匹配, **大小写敏感**, 与 ClientReceive.LookupSender 对 allow[].email
	// 的口径一致。
	//
	// 注意与 ClientForward.AllowRelay 不是一回事: 那个是"某条 forward tag 允不允许经 B
	// 中转触发"的布尔开关, 两者名字接近但作用域和类型都不同。
	//
	// 生效前提: 发起方的 email 由服务端 B 盖章后经 DirectRelayOpen 送到本机(见
	// nat/direct_msg.go 的 DirectRelayOpen.Email), 老版本 B 不带这个字段。配了本名单
	// 却收到空 email 时本机会**拒绝**中继而不是放行——准入名单不能因为对端版本旧就
	// 静默失效(见 nat/direct_relay.go onRelayOpen)。
	// (原 relayAllow, 只声明未落地)
	RelayEmail []string `yaml:"relayEmail"`

	// RelayPublic 显式指定本机(中继 VPS)的公网中继地址, 支持两种互斥形态:
	//   - 只写 IP(如 "203.0.113.10" / "2001:db8::1"): 每个 binding 仍使用随机端口，并把
	//     同一个端口与全部 IP 组合成候选。适合按目标选择不同公网源 IP 的多出口 VPS。
	//   - 写 IP:port(如 "203.0.113.10:40000" / "[2001:db8::1]:40000"): 保持固定端口语义。
	//
	// 两种形态不能混写。任一形态都会跳过反射器探测。
	//
	// 为什么需要: 中继要求 VPS 在一个**稳定、可入站**的端点上收包。默认靠反射器探本机出口
	// 映射, 这在 1:1 公网 IP 或端点无关(EIM/锥形)NAT 下没问题; 但如果 VPS 挂在**出口 IP/端口
	// 逐流随机(对称型)的 NAT 网关**后, 反射器探到的出口 ≠ A/C 发包时对应的入向映射, 中继就废
	// 了(和对称 NAT 打不了洞同理)。这时应改用一条**固定 DNAT 入站规则**(公网 IP:端口 -> 本机
	// 同一 UDP 端口), 并在这里把那个公网端点填进来: 入站恒开、与出口随不随机无关。
	//
	// 端口即插槽: 一个固定端口上只能有一个 socket, 所以**能配几个不同端口, 就最多支持几对并发
	// 中继**(每对 open 时挑一个当前空闲的配置端口绑定; 都被占用则该次中继失败)。要更多并发就
	// 多配几条(不同端口, 并各配好 DNAT/安全组放行)。同端口的多条(v4+v6)算同一个 socket 的
	// 多个候选。假定 DNAT 端口保留(公网端口==本机端口); 直接公网 IP 无 NAT 时同样适用, 放行该
	// 端口即可。留空则维持默认的反射器探测。详见 docs/direct-relay-design.md。
	RelayPublic []string `yaml:"relayPublic"`

	// LanAddrs 手工配置本机的局域网/内网 IP(不带端口), 让直连候选收集
	// (nat/direct_reflect.go 的 gatherCandidates)额外把 "这个 IP + 本机当前 QUIC
	// 端口" 拼成一条候选, 跟反射器观测到的公网候选一起参与打洞/QUIC 拨号竞速。
	// (原 directLanAddrs)
	//
	// 只填 IP、不填端口: 端口是当场探测/按需起监听决定的, 会随连接生命周期变化
	// (见 directPeer 的 ensureAccept/stopAccept), 用户填了也会作废, 干脆不让填。
	//
	// 故意不做网卡扫描去自动发现: 一台机器常有多张网卡(物理网卡、容器桥接、VPN
	// 虚拟网卡等), 自动枚举出来的地址里大多数对对端毫无意义, 徒增候选噪音和打洞
	// 次数; 而真正有用的那一个(两台机器实际共享的局域网段), 用户自己一眼就知道,
	// 不如让用户显式指定。不可达的地址不会造成任何问题——跟其它候选一样, 打洞/
	// 拨号超时静默落选, 不影响其它候选(见 nat/direct_candidate.go 的择优逻辑)。
	LanAddrs []string `yaml:"lanAddrs"`

	// PlainUDP 覆盖命令行 -direct-plain-udp 对这一条连接的默认值(见
	// config.DirectPlainUDP 的注释——为什么会有人想主动关掉 quic-go 的 UDP 快速
	// 路径, 原 directPlainUdp)。三态: 不配(nil)时跟随 -direct-plain-udp 的全局值;
	// 显式 true/false 时以这条为准, 不管全局开没开。
	//
	// 需要覆盖的场景: 一台机器上配了多条 websocket.client(clients 数组), 分别走不同
	// 的本机网卡/网络路径——快速路径的问题(如果有)通常是某张网卡驱动的锅, 不是所有
	// 路径都会撞上, 不该为了绕开一条路径上的问题而牺牲其它路径本来正常的批量收发
	// 优化。
	PlainUDP *bool `yaml:"plainUdp"`
}

// RelayEmailAllowed 该来源 email 是否获准使用本机中继(见 RelayEmail)。名单留空 =
// 不限制, 与"没配这个字段的老部署行为不变"是同一件事。
//
// 精确匹配、大小写敏感, 与 ClientReceive.LookupSender 的口径一致: email 在这里是一
// 个配置里照抄的标识符, 不做规范化——擅自折叠大小写会让"名单里写的"和"日志里打的"
// 对不上, 排查时更费劲。
//
// 只回答"在不在名单里"。空 email 的处置(配了名单却拿不到身份)由调用方决定, 见
// nat/direct_relay.go 的 onRelayOpen——那里按 fail-closed 拒绝。
func (d DirectSettings) RelayEmailAllowed(email string) bool {
	if len(d.RelayEmail) == 0 {
		return true
	}
	for _, e := range d.RelayEmail {
		if e == email {
			return true
		}
	}
	return false
}

// ClientReceive 订阅方与别人交换文件的目录。不配 Dir 就收发一律拒绝。
//
// 与 ClientForward 的区别: forward 是把流量转给本机某个**已有的服务**(sshd、RDP 等),
// 这里则是 anyproxy 自己读写文件 —— 对端机器上不需要装 sshd/rsync 之类的东西, 这正是
// 它存在的理由(跨 Windows 时那些服务往往没有)。
type ClientReceive struct {
	// Dir 两个方向共用的目录: 别人 -send 过来的文件落在这儿, 别人 -recv 时也只能从
	// 这儿取。为空表示两个方向都不参与。
	Dir string `yaml:"dir"`

	// ReadOnly 为 true 时 Dir 只能被取走, 不接受任何人写入: 别人 -send 过来一律拒收,
	// -recv 照常。
	//
	// 用来分开"交换文件"和"对外提供文件"这两种用法。后者(放一份装机包、一份备份让
	// 几台机器自己来拿)不需要、也不该让取文件的人有写权限——但 Allow 是一份名单、
	// 两个方向同时给, 没有这个开关就只能连写一起给出去。
	//
	// 拒收发生在协议层(对端会收到一句明确的拒绝), 不依赖文件系统权限: 目录本身在
	// 操作系统层面是不是只读, anyproxy 管不着也不该假设。
	ReadOnly bool `yaml:"readonly"`

	// Allow 谁能跟这个目录打交道, 一条一个 {email, uuid}。email 只是备注/查找用(标明
	// 这个 uuid 是谁的机器), 不是安全边界——服务端(B)从不校验它, 任何一个合法账号都能
	// 自称任意 email; 真正的凭证是 uuid: 对端必须自带与这里配置一致的
	// websocket.client.uuid, 才能通过直连的身份比对、或算出中继加密用的那把密钥
	// (见 nat/file.go、nat/file_pull.go、nat/file_relay.go)。
	//
	// 这份名单是**双向**的: 列在这里的人既能往 Dir 里发文件(anyproxy -send), 也能取走
	// Dir 下的任何东西(anyproxy -recv), 没法只开其中一个方向。这是有意的——两个动作是
	// 对称的、面向的是同一批人(往往就是自己的另外几台机器), 不值得为此维护两份几乎
	// 一样的名单; 代价是配一个人进来就等于同时把这个目录的读和写都交给了他, 所以 Dir
	// 应该是一个专门用来交换文件的目录, 而不是随手指向什么重要位置。
	//
	// 为空表示谁都不接受(不像旧版语义那样"为空=不限制")——UUID 缺失时既没法做身份
	// 比对也没法派生密钥, 没有"不限制"这个选项, 必须显式配对方。
	Allow []AllowedSender `yaml:"allow"`
}

// AllowedSender receive.allow 的一条: 谁(email, 仅备注)可以用哪个 uuid(真正的凭证)发文件。
type AllowedSender struct {
	Email string `yaml:"email"`
	UUID  string `yaml:"uuid"`

	// Wol 默认 false, 为 true 时这个 email 才能用 -wol 让本机代为广播网络唤醒包
	// (见 nat/wol_action.go)。收发文件与网络唤醒共用同一份名单起步是为了不用为
	// 同一批人再维护一份名单, 但唤醒不是读写这台机器上的文件, 而是让它去骚扰
	// 局域网、唤醒别的设备, 性质不同, 所以单独加一道开关, 默认关闭, 需要显式打开
	// (对称于 ReadOnly 只挡写入方向: 这里是收发文件的名单里再单独放行一个更陌生
	// 的动作)。
	Wol bool `yaml:"wol"`

	// Dir 这个 email 上传(-send 过来)时的落地目录, 非空时覆盖同名 ClientReceive.Dir。
	// 只影响写入方向——取件(-recv)仍然只能看到共享 Dir 下的内容, 不因发送者不同
	// 而变, 否则"谁能看到别人传上来的东西"会变得难以推理。留空则跟其它人一样落到
	// 共享 Dir。仍然要求共享 Dir 非空(见 ClientReceive.Dir 的整体开关语义)才会
	// 生效——每个发送者可以有自己的子目录, 但收发文件这整个功能是否开启, 只由
	// 共享 Dir 一处决定, 不希望配了这里就绕过那个总开关。
	Dir string `yaml:"dir"`
}

// LookupSender 按发起方自报的 email(仅作为查找提示, 不是安全判断本身)取它完整的
// 一条 allow 配置(uuid、能不能唤醒、落地目录覆盖)。ok=false 表示这个 email 不在
// 列表里或没配 uuid, 调用方应直接拒绝, 不必再做任何后续验证。
func (r ClientReceive) LookupSender(email string) (AllowedSender, bool) {
	if email == "" {
		return AllowedSender{}, false
	}
	for _, a := range r.Allow {
		if a.Email == email {
			return a, a.UUID != ""
		}
	}
	return AllowedSender{}, false
}

// Lookup 是 LookupSender 只要 uuid 的简化版, 供只关心身份比对、用不上 Wol/Dir 的
// 调用点用(见 nat/direct_relay_auth.go)。
func (r ClientReceive) Lookup(email string) (uuid string, ok bool) {
	a, ok := r.LookupSender(email)
	return a.UUID, ok
}

// ServerUser 服务端多用户鉴权的一条 {user, pass}, 见 WsServer.Users。
type ServerUser struct {
	User string `yaml:"user"` //认证用户
	Pass string `yaml:"pass"` //密码(已弃用, 与 key 二选一、都配时用 key; 推荐 -genkey 密钥鉴权)
	// Key 为该账号的 Ed25519 公钥(base64), 与 Pass 二选一; 两者都配时优先用 Key。
	// 用 anyproxy -genkey 生成密钥对: 私钥配在订阅方 client.key, 公钥配在这里。
	//
	// 相比密码的两个好处: 鉴权走挑战-应答, 不依赖两端时钟同步(密码方案的 token 带
	// 时间戳, 时差超限即连不上); 服务端只存公钥, 配置泄露也无法用于登录。
	Key string `yaml:"key"`
	// Keys 是同一账号可用的**多把** Ed25519 公钥(base64)。它只由程序注入
	// (cloudme-broker 从库里取"这个用户登记过的全部钥匙"), 不从 yaml 读: 配置
	// 文件表达的是"这个文件里写死的一把", 而动态鉴权模式下钥匙是活的, 随时
	// 可能在控制台被加一把或删一把。
	//
	// 与 Key 的关系: Keys 非空时优先用它(逐把验签, 任意一把匹配即通过), Key 只
	// 为静态 yaml 配置和旧调用方保留。两者都空则这个账号没有可用凭据。
	Keys    []string `yaml:"-"`
	Disable bool     `yaml:"disable"` //true 时该账号停用: 鉴权直接拒绝, 不用删配置/改密码就能临时停掉某个订阅端
}

// WsServer 服务端(tunnel侧)websocket配置。配了 server.listen 才起服务。
type WsServer struct {
	Listen  string       `yaml:"listen"`  //websocket 监听地址
	Users   []ServerUser `yaml:"users"`   //鉴权账号数组, 每条 {user, pass, disable}, 不同订阅方各用各的账号
	AllowIP []string     `yaml:"allowIP"` //可接入来源IP(CIDR/单IP), 为空不限制; 同时约束 WebSocket 订阅方与裸 TCP 转发入口(forward.listen)
	// 可信反向代理(CIDR/单IP): server 挂在 nginx 等代理后面时配置它, 此时客户端 IP
	// 取代理覆盖写入的 X-Real-IP 头(nginx: proxy_set_header X-Real-IP $remote_addr;),
	// allowIP 白名单与 Client.RemoteIP 都以该 IP 为准。启用白名单时，可信代理必须
	// 提供单个有效 IP，否则拒绝请求。未识别为可信代理时按 TCP 对端判定；
	// forward 裸 TCP 转发也始终按 TCP 对端判定。
	TrustedProxies []string `yaml:"trustedProxies"`
	// 网关密钥: 请求头 X-Gateway-Secret 与它一致(constant-time 比较)时同样视为
	// "经过可信代理"而信任 X-Real-IP, 与 trustedProxies 是"或"的关系。适合代理
	// IP 不可控(云 LB/容器)的场景; 启用时必须保证后端端口只有代理可达(loopback/
	// 防火墙), 否则直连者可以自带 secret 和 X-Real-IP 两个头伪造。留空不启用。
	TrustedProxySecret string          `yaml:"trustedProxySecret"`
	Forward            []ServerForward `yaml:"forward"` //裸TCP端口转发入口(见 ServerForward)
}

// LookupUser 按订阅方发来的 user 查 users 里的账号。found=false 表示查无此人;
// found=true 时调用方还要看返回的 ServerUser.Disable 决定是否放行(停用的账号查得到但不该通过鉴权)。
func (s WsServer) LookupUser(user string) (ServerUser, bool) {
	if user == "" {
		return ServerUser{}, false
	}
	for _, u := range s.Users {
		if u.User == user {
			return u, true
		}
	}
	return ServerUser{}, false
}

// WsClient 客户端(proxy侧)websocket配置。未配 connect / user / email 则不发起连接。
type WsClient struct {
	Connect string `yaml:"connect"` //连接的 ip:端口
	Host    string `yaml:"host"`    //connect 的域名(Host头)

	// Proxy 经由的上游 HTTP/SOCKS5 代理, 格式 scheme://host:port(scheme 为 socks5 或
	// http)。用于 Connect 是内网/回环地址、不直接可达的场景: 让本机先连 B 已经暴露的
	// 代理端口, 由那个代理 CONNECT/SOCKS5 到 B 本机的 Connect 地址(通常是绑在
	// 127.0.0.1 的 websocket.server.listen), B 从而只需要暴露一个代理端口, 不用再
	// 单独开 ws 端口。不配则保持原来的直连行为(bypassDial)。
	// 和 Connect 一样只在启动/每次重连时取一次, 不参与热加载(见 liveAuthCfg)。
	Proxy string `yaml:"proxy"`

	User  string `yaml:"user"`  //认证用户(发给服务端)
	Pass  string `yaml:"pass"`  //密码(已弃用, 与 key 二选一、都配时用 key; 推荐 -genkey 密钥鉴权)
	Key   string `yaml:"key"`   //Ed25519 私钥(base64), 与 pass 二选一; 两者都配时优先用 key。见 ServerUser.Key
	Email string `yaml:"email"` //Email用于定位用户, 不鉴权

	// UUID 这份配置的身份凭证, 只在 A、C 两端之间使用, B 完全不感知(既不存也不转发,
	// 见 nat/file.go、nat/file_relay.go)。对端要收自己发的文件, 得把这个值连同 Email
	// 一起配进对方的 websocket.client.receive.allow。
	//
	// 故意不带 yaml 标签(不可在配置文件里配): 启动时自动生成一个并持久化到配置文件
	// 同目录、同名的隐藏文件(如 router.yaml 对应 .router.uuid), 重启不会变, 不需要
	// 也不允许手动配置; 生成后会打印在启动日志里, 方便复制去对端配置。身份按**配置
	// 文件**分, 不是按物理机器: 同一份配置文件下的所有 client 块共用这一个; 但 -c
	// 指向不同配置文件(哪怕在同一目录下)会各自独立生成, 不会共用。
	UUID      string          `yaml:"-"`
	Subscribe []Subscribe     `yaml:"subscribe"` //订阅头部信息
	Forward   []ClientForward `yaml:"forward"`   //裸TCP端口转发目标(见 ClientForward)

	// Direct 是 QUIC 直连/中继相关的全部配置, 见 DirectSettings。
	Direct DirectSettings `yaml:"direct"`

	Receive ClientReceive `yaml:"receive"` //接收传来的文件(见 ClientReceive); 打洞直连(-via direct)要同时开 direct.accept, 走服务端中继(-via relay)则不需要

	// SendRecvOnly true 时强制这条 client 配置只用来给 -send/-recv 命令行取凭证
	// (以及生成/持久化上面的 UUID), 常驻的 anyproxy 进程不会为它发起 websocket 连接
	// ——哪怕下面 subscribe/forward/direct.rules/direct.accept/direct.relay/receive.dir
	// 配了其中几项也照样跳过。
	//
	// 这是个显式的强制开关, 不是必须品: subscribe/forward/direct.rules/direct.accept/
	// direct.relay/receive.dir 全都没配的常见情况(这条 client 块本来就只是给
	// -send/-recv 用)不需要手动开它——常驻进程会自动判断出"这条配置没什么可连的"而
	// 跳过, 见 WantsPersistentConnect。
	// 留着这个字段是为了那种"配了其中一项、但仍然只想给 -send/-recv 用"的少见场景
	// (比如先写好 forward 打算以后再启用)。
	SendRecvOnly bool `yaml:"sendRecvOnly"`
}

// Websocket 会话订阅通信, 按角色分 server(服务端)/ client(客户端)两块配置。
type Websocket struct {
	Server  WsServer   `yaml:"server"`  //服务端(tunnel侧)
	Client  WsClient   `yaml:"client"`  //客户端(proxy侧), 兼容单 server 的旧写法
	Clients []WsClient `yaml:"clients"` //客户端(proxy侧), 同时订阅多台 server 时每台一个独立配置块
}

// ClientList 汇总要连接的 server 列表。配了 clients 用 clients; 否则退化为
// Client 包装成的单元素列表(Client.Connect 为空则不发起连接, 返回 nil)。
func (w Websocket) ClientList() []WsClient {
	if len(w.Clients) > 0 {
		return w.Clients
	}
	if w.Client.Connect == "" {
		return nil
	}
	return []WsClient{w.Client}
}

// WantsPersistentConnect 判断这条 client 配置值不值得让常驻进程为它保持一条
// websocket 连接。
//
// 与服务端 emptySubscribeAllowed(nat/conn.go) 呼应: 服务端只在 subscribe/forward/
// direct(accept/relay/rules)/receive.dir 这种"确实有事可干"的情况下才放行空订阅,
// 这些都没配的连接连上去也只会被以"subscribe is empty"反复拒绝、断开、重连——不如
// 干脆不发起, 省得常驻进程空转、服务端日志跟着刷屏。Forward 列表本身不是判断依据
// (客户端的 forward 只是自己想落地的目标, 服务端是否真把它当 forward 放行由服务端
// 决定, 见 isForwardEmail), 但配置了 forward 仍视为"有事可干"以避免误跳过。这里看
// 的是客户端自己能决定的几项: subscribe / forward / direct.rules / direct.accept /
// direct.relay / receive.dir。
//
// SendRecvOnly 是显式的强制开关: 即便配了下面任意一项(比如同时想留一份 subscribe
// 供以后用), 只要开着它就总是跳过——用于"这条配置现在只想给 -send/-recv 用"的场景,
// 见该字段注释。
func (w WsClient) WantsPersistentConnect() bool {
	if w.SendRecvOnly {
		return false
	}
	return len(w.Subscribe) > 0 || len(w.Forward) > 0 || len(w.Direct.Rules) > 0 ||
		w.Direct.Accept || w.Direct.Relay || w.Receive.Dir != ""
}

// Default 域名
type Default struct {
	Match     string `yaml:"match"`     //默认域名比对
	Target    string `yaml:"target"`    //http默认访问策略
	DNS       string `yaml:"dns"`       //默认的DNS服务器
	Proxy     string `yaml:"proxy"`     //全局代理服务器
	TCPTarget string `yaml:"tcpTarget"` //tcp默认访问策略: auto/local/remote/deny/localport
	//黑洞哨兵IP: 系统hosts或本配置里把域名指向它(如 192.0.0.0 example.com), 达成"无代理时本地不可达(拦截)、
	//有代理时强制走代理并由下级远程DNS解析"。不配默认 192.0.0.0; 设为 off/none/disable 关闭。命中该IP的连接
	//强制按 target=remote + dns=remote 处理(见 proto/tunnel.go handshake), 并在 windows WinDivert 捕获阶段
	//强制拦截进引擎(不受 bypassPrivate 影响)。
	BlackholeIP string `yaml:"blackholeIP"`
	//tcpTarget=localport 时，这些端口走本地直连、其余走代理。
	//不配置则默认 21(ftp)/22(ssh)；一旦配置则完全以此为准(覆盖默认)。
	LocalPort []int `yaml:"localPort"`
}

// TcpCopy 端口转发模式: 每个连接改投到固定 ip:port(见 proto/request.go)，与 proxy/
// tunnel/tun/bypass 互斥。推荐用顶层 mode: tcpcopy 开启; enable 为旧写法, 仍兼容。
type TcpCopy struct {
	Enable bool   `yaml:"enable"` //已废弃，改用顶层 mode: tcpcopy；为true时向后兼容(等价 mode: tcpcopy)
	IP     string `yaml:"ip"`     //转发目标ip
	Port   uint16 `yaml:"port"`   //转发目标端口
}

// TunOS 是一套 tun 参数。既可写在 tun 顶层(扁平, 三平台通用)，也可写在按系统
// 分块的 tun.linux / tun.darwin / tun.windows 下(只填该系统用得到的字段)。
//
// 各字段生效平台(不生效即忽略):
//
//	name/addr/mtu/autoRoute  仅 linux/darwin(gVisor 虚拟网卡)；windows(WinDivert 无网卡)忽略
//	bypassIPs                三平台: linux/darwin 加 /32 直连路由；windows 排除捕获(直连)
//	blockQUIC                三平台
//	excludeProcs             仅 windows(WinDivert 按进程名排除, 逃 OpenVPN 等同机隧道)
//	redirectPorts            仅 windows(WinDivert 捕获的出站TCP目标端口, 不配默认[80,443])
//	inboundPorts             仅 darwin(pf reply-to 放行入站服务回包; linux 自动, windows 无需)
//	excludeNics/device       仅 linux 且 mode=bypass(物理网卡绕行, 见 Tun 注释)
type TunOS struct {
	Name          string   `yaml:"name"`          //网卡名, linux默认anytun0, darwin默认utunN
	Addr          string   `yaml:"addr"`          //接口地址CIDR, 如 10.9.0.1/24
	MTU           uint32   `yaml:"mtu"`           //MTU, 默认1500
	AutoRoute     *bool    `yaml:"autoRoute"`     //不配置默认true自动加路由; 显式false只打印命令
	BypassIPs     []string `yaml:"bypassIPs"`     //这些目标直连(不代理): linux/darwin加/32路由; windows排除捕获
	BypassPrivate *bool    `yaml:"bypassPrivate"` //仅windows: 不配默认true=私网/LAN/链路本地(含虚拟机/VM网段)一律直连不进引擎; 显式false则私网80/443进引擎按router规则。loopback始终直连
	BlockQUIC     *bool    `yaml:"blockQUIC"`     //不配置默认true: drop命中hosts(配ip/deny)域名的UDP443, 逼QUIC回退TCP
	ExcludeProcs  []string `yaml:"excludeProcs"`  //仅windows: 这些进程(exe名, 如openvpn.exe)的出向不重定向
	RedirectPorts []int    `yaml:"redirectPorts"` //仅windows: WinDivert捕获的出站TCP目标端口; 不配默认[80,443]; 一旦配置则完全覆盖(需要的话把80,443也写进去)。目的地是loopback(127.0.0.1/::1)的连接不受此项影响, 始终直连不会被捕获
	InboundPorts  []int    `yaml:"inboundPorts"`  //仅darwin: 需pf放行回包的入站TCP端口(如22)
	WindivertDir  string   `yaml:"windivertDir"`  //仅windows: WinDivert.dll+WinDivert64.sys 所在目录, 空=exe同目录(可用它把驱动放到无空格/中文的干净路径)
	ExcludeNics   []string `yaml:"excludeNics"`   //仅linux且mode=bypass: 采集直连子网时排除的网卡名(通常填另一进程的TUN网卡名)
	Device        string   `yaml:"device"`        //仅linux且mode=bypass: 手动指定用于绑定的物理网卡名, 为空则回退defaultRoute自动探测
}

// Tun 虚拟网卡全局代理。
//
// 两种写法(可混用, 系统块优先):
//  1. 扁平(旧写法, 三平台通用): 直接在 tun 下写 name/addr/... 字段。
//  2. 按系统分块(推荐): 在 tun.linux / tun.darwin / tun.windows 下各写该系统的字段,
//     程序按当前系统取对应块整体覆盖扁平字段(见 applyOS)。这样每个系统块里只出现
//     该系统用得到的字段, 避免"某字段在本平台无效"的困惑。
//
// mode=bypass(物理网卡绕行, 不建TUN网卡, 仅Linux) 也复用本块的 tun.linux.excludeNics /
// tun.linux.device: 本机已有另一个 anyproxy TUN 进程时, 让本进程出向连接绑定物理网卡,
// 逃出对方 TUN 的 0/1 路由, 避免 target=local 请求被再次劫持成死循环。与 tun 模式互斥。
type Tun struct {
	TunOS `yaml:",inline"` //扁平字段(三平台通用, 未配对应系统块时用)

	Linux   *TunOS `yaml:"linux"`   //仅在 linux 上生效的一组配置
	Darwin  *TunOS `yaml:"darwin"`  //仅在 darwin(macOS) 上生效的一组配置
	Windows *TunOS `yaml:"windows"` //仅在 windows 上生效的一组配置
}

// applyOS 把当前系统对应的分块(若配置了)整体压平进扁平字段, 使所有消费者
// (anyproxy.go / dnsutil 等)无需感知分块即可拿到本系统的值。整块覆盖: 配了对应
// 系统块就以块为准, 块内未设的字段各自走默认(与旧扁平配置行为一致)。
func (t *Tun) applyOS(goos string) {
	var b *TunOS
	switch goos {
	case "linux":
		b = t.Linux
	case "darwin":
		b = t.Darwin
	case "windows":
		b = t.Windows
	}
	if b != nil {
		t.TunOS = *b
	}
}

// GeoFile 一个 geoip/geosite 数据文件及要加载的类别(顶层 geoip:/geosite: 用)。
// 配了才启用 hosts 的 geoip:/geosite: 匹配。文件按扩展名区分:
//   - .dat : protobuf 数据集(一个文件多类别)。cats 列出要用的类别; cats 留空=加载文件内全部类别。
//   - 其它 : 纯文本列表(整个文件即一个类别), cats 必须恰好给一个类别名。
//     geoip 每行 CIDR/IP; geosite 每行域名, 支持 full:/domain:/keyword:/regexp: 前缀
//     (无前缀默认 domain 后缀), # 注释, keyword/regexp 丢弃当国外。
type GeoFile struct {
	File string   `yaml:"file"` //数据文件路径(.dat 或文本列表)
	Cats []string `yaml:"cats"` //要加载的类别; .dat 留空=全部类别; 文本列表须恰好一个
}

// LoopGuard 死循环兜底熔断器。
// 同机 A(mode=tun)+B(mode=bypass, 仅Linux) 部署时, 正常应由 bypass 从路由层根治环路;
// 若 bypass 未生效, 句柄会堆积且都指向同一目标(环路特征)。
// 判定: 全局在传连接数达到 minActive(闸门)后, 若某个 host:port 占用的在传连接
// 超过 total*ratio%, 判为环路并拒绝其新连接。这是最后防线, 非主方案。
type LoopGuard struct {
	MinActive int `yaml:"minActive"` //全局在传连接数达到此值才启用占比检查; 0=用内置默认(1000,默认开启); <0=关闭。需 ulimit -n 远大于其2倍(每连接约2个fd)
	Ratio     int `yaml:"ratio"`     //单目标占全局在传连接的百分比阈值(如80=80%); <=0 用默认80
}

// http首行请求格式，一般vue本地项目要把域名配置为off
// 注意：custom配置域名和端口中间的冒号改为点，如localhost:5173配置为localhost.5173
type FirstLine struct {
	Host   string            `yaml:"host"`   //是否带Host, on带，off不带，默认带
	Custom map[string]string `yaml:"custom"` //按域名配带Host，on带，off不带,其他用默认
}

// Router 配置文件模型
type Router struct {
	ProxyLabels map[string]string `yaml:"proxyLabels,omitempty"` // Display names for diagnostic output only.
	Listen      string            `yaml:"listen"`                //监听端口, 留空默认 127.0.0.1:3000(仅本机可用); 要局域网/公网访问需显式配置并同时配 allowIP
	Network     string            `yaml:"network"`               //监听协议
	Log         Log               `yaml:"log"`                   //日志目录
	Watcher     bool              `yaml:"watcher"`               //是否监听配置文件变化
	Token       string            `yaml:"token"`                 //加密值, 和tunnel通信密钥, 两端保持一致即可, 长度不限(内部会自动归一化成16位AES key)
	TcpCopy     TcpCopy           `yaml:"tcpcopy"`               //进行tcp转发模式
	Mode        string            `yaml:"mode"`                  //运行模式: proxy=客户端(默认); tunnel=服务端tunneld; tun=建TUN网卡全局代理; bypass=仅绑物理网卡绕行; tcpcopy=端口转发。命令行 -mode 优先
	Tun         Tun               `yaml:"tun"`                   //TUN虚拟网卡全局代理(mode=tun); mode=bypass 复用 tun.linux.excludeNics/device
	LoopGuard   LoopGuard         `yaml:"loopGuard"`             //死循环兜底熔断器
	GeoIP       []GeoFile         `yaml:"geoip"`                 //geoip 数据文件列表(一个文件可多类别; cats 空=全部)
	GeoSite     []GeoFile         `yaml:"geosite"`               //geosite 数据文件列表
	Default     Default           `yaml:"default"`               //默认配置
	Hosts       []Host            `yaml:"hosts"`                 //域名列表
	AllowIP     []string          `yaml:"allowIP"`               //可以访问的客户端IP
	FirstLine   FirstLine         `yaml:"firstLine"`             //http请求首行域名和头部域名相同时删除首行域名
	Websocket   Websocket         `yaml:"websocket"`             //会话订阅请求信息
}

// LoadRouterConfig 加载配置
func LoadRouterConfig(configPath string) (cnf Router, err error) {
	data, err := os.ReadFile(configPath)
	if err != nil {
		return
	}
	decoder := yaml.NewDecoder(bytes.NewReader(data))
	var parsed *Router
	decodeErr := decoder.Decode(&parsed)
	typeErr, partial := decodeErr.(*yaml.TypeError)
	if parsed == nil || (decodeErr != nil && !partial) {
		// yaml.v2 can include raw scalar values (such as credentials) in errors.
		return Router{}, errors.New("invalid router YAML: expected a single mapping")
	}
	var extra any
	if err = decoder.Decode(&extra); err != io.EOF {
		return Router{}, errors.New("invalid router YAML: expected exactly one document")
	}
	cnf = *parsed
	if err = validateRouterPolicyShape(data); err != nil {
		return Router{}, err
	}
	if err = cnf.validateACLs(); err != nil {
		return Router{}, err
	}
	if partial {
		log.Printf("config file %s: ignored %d field type error(s); remaining settings still apply", configPath, len(typeErr.Errors))
	}
	// Flatten OS-specific settings and normalize the legacy tcpcopy mode.
	cnf.Tun.applyOS(runtime.GOOS)
	if cnf.Mode == "tcpcopy" {
		cnf.TcpCopy.Enable = true
	}
	if err = ensureClientUUID(configPath, &cnf.Websocket); err != nil {
		return Router{}, err
	}
	// Weak server passwords disable the affected accounts; they never grant access.
	validateServerUsers(configPath, &cnf.Websocket)
	warnSendRecvOnlyReceive(configPath, &cnf.Websocket)
	return cnf, nil
}

// Skip values outside the access-policy projection, even when they contain
// mappings. They are interpreted exclusively by the normal, permissive decoder.
type ignoredPolicyValue struct{}

func (*ignoredPolicyValue) UnmarshalYAML(func(any) error) error { return nil }

// Audit rules that can otherwise silently become unrestricted or fall back to a
// different route after yaml.v2 drops an invalid field from the main config.
func validateRouterPolicyShape(data []byte) error {
	type fields = map[string]ignoredPolicyValue
	type hostPolicy struct {
		Name    string   `yaml:"name"`
		Match   string   `yaml:"match"`
		Target  string   `yaml:"target"`
		AllowIP []string `yaml:"allowIP"`
		Extra   fields   `yaml:",inline"`
	}
	type entryPolicy struct {
		AllowIP []string `yaml:"allowIP"`
		Extra   fields   `yaml:",inline"`
	}
	type directPolicy struct {
		Rules []entryPolicy `yaml:"rules"`
		Extra fields        `yaml:",inline"`
	}
	type clientPolicy struct {
		Direct directPolicy `yaml:"direct"`
		Extra  fields       `yaml:",inline"`
	}
	var policy struct {
		AllowIP []string     `yaml:"allowIP"`
		Hosts   []hostPolicy `yaml:"hosts"`
		Default struct {
			Match     string `yaml:"match"`
			Target    string `yaml:"target"`
			TCPTarget string `yaml:"tcpTarget"`
			Extra     fields `yaml:",inline"`
		} `yaml:"default"`
		Websocket struct {
			Client  clientPolicy   `yaml:"client"`
			Clients []clientPolicy `yaml:"clients"`
			Server  struct {
				AllowIP        []string `yaml:"allowIP"`
				TrustedProxies []string `yaml:"trustedProxies"`
				Extra          fields   `yaml:",inline"`
			} `yaml:"server"`
			Extra fields `yaml:",inline"`
		} `yaml:"websocket"`
		Extra fields `yaml:",inline"`
	}
	if err := yaml.UnmarshalStrict(data, &policy); err != nil {
		return errors.New("invalid router YAML: malformed or duplicate access-policy field")
	}
	checkCase := func(extra fields, path string, keys ...string) error {
		for actual := range extra {
			for _, key := range keys {
				if strings.EqualFold(actual, key) {
					return fmt.Errorf("invalid router YAML: expected access-policy key %s%s (case-sensitive)", path, key)
				}
			}
		}
		return nil
	}
	if err := checkCase(policy.Extra, "", "allowIP", "hosts", "default", "websocket"); err != nil {
		return err
	}
	if err := checkCase(policy.Default.Extra, "default.", "match", "target", "tcpTarget"); err != nil {
		return err
	}
	if err := checkCase(policy.Websocket.Extra, "websocket.", "server", "client", "clients"); err != nil {
		return err
	}
	clients := append([]clientPolicy{policy.Websocket.Client}, policy.Websocket.Clients...)
	for i, client := range clients {
		path := "websocket.client."
		if i > 0 {
			path = fmt.Sprintf("websocket.clients[%d].", i-1)
		}
		if err := checkCase(client.Extra, path, "direct"); err != nil {
			return err
		}
		if err := checkCase(client.Direct.Extra, path+"direct.", "rules"); err != nil {
			return err
		}
		for j, rule := range client.Direct.Rules {
			if err := checkCase(rule.Extra, fmt.Sprintf("%sdirect.rules[%d].", path, j), "allowIP"); err != nil {
				return err
			}
		}
	}
	if err := checkCase(policy.Websocket.Server.Extra, "websocket.server.", "allowIP", "trustedProxies"); err != nil {
		return err
	}
	for i, host := range policy.Hosts {
		if err := checkCase(host.Extra, fmt.Sprintf("hosts[%d].", i), "name", "match", "target", "allowIP"); err != nil {
			return err
		}
	}
	return nil
}

// Empty lists remain an explicit opt-in to the existing unrestricted behavior.
func (r *Router) validateACLs() error {
	validateIPs := func(field string, values []string) error {
		for i, value := range values {
			value = strings.TrimSpace(value)
			if _, _, err := net.ParseCIDR(value); err != nil && net.ParseIP(value) == nil {
				return fmt.Errorf("%s[%d]: expected an IP address or CIDR", field, i)
			}
			values[i] = value
		}
		return nil
	}
	if err := validateIPs("allowIP", r.AllowIP); err != nil {
		return err
	}
	if err := validateIPs("websocket.server.allowIP", r.Websocket.Server.AllowIP); err != nil {
		return err
	}
	if err := validateIPs("websocket.server.trustedProxies", r.Websocket.Server.TrustedProxies); err != nil {
		return err
	}
	clients := append([]WsClient{r.Websocket.Client}, r.Websocket.Clients...)
	for i, client := range clients {
		path := "websocket.client"
		if i > 0 {
			path = fmt.Sprintf("websocket.clients[%d]", i-1)
		}
		for j, rule := range client.Direct.Rules {
			if err := validateIPs(fmt.Sprintf("%s.direct.rules[%d].allowIP", path, j), rule.AllowIP); err != nil {
				return err
			}
		}
	}
	validMatch := func(match string) bool {
		return match == "" || match == "equal" || match == "contain"
	}
	validTarget := func(target string) bool {
		switch target {
		case "", "auto", "local", "remote", "deny", "localport":
			return true
		}
		return false
	}
	if !validMatch(r.Default.Match) {
		return errors.New("default.match: unsupported matching mode")
	}
	if !validTarget(r.Default.Target) || !validTarget(r.Default.TCPTarget) {
		return errors.New("default.target or default.tcpTarget: unsupported routing policy")
	}
	for i, host := range r.Hosts {
		if err := validateIPs(fmt.Sprintf("hosts[%d].allowIP", i), host.AllowIP); err != nil {
			return err
		}
		if !validMatch(host.Match) || !validTarget(host.Target) {
			return fmt.Errorf("hosts[%d].match or .target: unsupported matching mode or routing policy", i)
		}
	}
	return nil
}

// 获取文件路径
func GetPath(filename string) (string, error) {
	// 当前登录用户所在目录
	workPath, err := os.Getwd()
	if err != nil {
		panic(err)
	}
	// 优先程序所在目录(真实路径, 非软链), 再退回当前所在目录
	configPath := filepath.Join(AppPath, "conf", filename)
	if !fileExists(configPath) {
		configPath = filepath.Join(workPath, "conf", filename)
		if !fileExists(configPath) {
			configPath = filepath.Join(AppSrcPath, "conf", filename)
			if !fileExists(configPath) {
				log.Println("workPath:", workPath)
				log.Println("appPath:", AppPath)
				return "", errors.New("conf/" + filename + " not found")
			}
		}
	}
	return configPath, nil
}

// fileExists reports whether the named file or directory exists.
func fileExists(name string) bool {
	if _, err := os.Stat(name); err != nil {
		if os.IsNotExist(err) {
			return false
		}
	}
	return true
}
