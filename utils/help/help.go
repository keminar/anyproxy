package help

import (
	"fmt"
	"os"
	"strconv"
	"strings"
	"time"
)

var (
	version   string
	gitHash   string
	goVersion string
)

// Usage 帮助
func Usage() {
	fmt.Fprintf(os.Stdout, "%s\n\n", versionString("anyproxy"))
	fmt.Fprintf(os.Stdout, "Usage: %s -l listenaddress -p proxies \n", os.Args[0])
	fmt.Fprintf(os.Stdout, "       Proxies any tcp port transparently\n\n")
	fmt.Fprintf(os.Stdout, "Mandatory\n")
	fmt.Fprintf(os.Stdout, "  -l=ADDRPORT      Address and port to listen on (e.g., :3000 or 127.0.0.1:3000)\n")
	fmt.Fprintf(os.Stdout, "  -p=PROXIES       Address and ports of upstream proxy servers to use\n")
	fmt.Fprintf(os.Stdout, "                   (e.g., 10.1.1.1:80 will use http proxy, socks5://10.2.2.2:3128 use socks5 proxy,\n")
	fmt.Fprintf(os.Stdout, "                   tunnel://10.2.2.2:3001 use tunnel proxy)\n")
	fmt.Fprintf(os.Stdout, "  -c=FILEPATH      Config file path, default is router.yaml\n")
	fmt.Fprintf(os.Stdout, "Optional\n")
	fmt.Fprintf(os.Stdout, "  -ws-listen       Websocket address and port to listen on\n")
	fmt.Fprintf(os.Stdout, "  -daemon          Run as a Unix daemon\n")
	fmt.Fprintf(os.Stdout, "  -mode            Run mode: proxy (default) | tunnel | tun (build TUN NIC, needs admin/root) | bypass (bind physical NIC only, escape another process's TUN) | tcpcopy (forward every connection to tcpcopy.ip:port)\n")
	fmt.Fprintf(os.Stdout, "  -debug           Debug mode (0, 1, 2, 3)\n")
	fmt.Fprintf(os.Stdout, "  -pprof           Pprof port, disable if empty\n")
	fmt.Fprintf(os.Stdout, "  -geo-extract     Extract categories from a geoip.dat/geosite.dat and exit\n")
	fmt.Fprintf(os.Stdout, "                   (with -geo-in <src.dat> -geo-cat cn,google -geo-out <small.dat>)\n")
	fmt.Fprintf(os.Stdout, "  -genconf         Write a commented config template and exit (for a fresh machine with no config yet)\n")
	fmt.Fprintf(os.Stdout, "                   (tailored to -mode: proxy|tunnel|tun|bypass|tcpcopy, default proxy; -c sets the output\n")
	fmt.Fprintf(os.Stdout, "                   path, default <program dir>/conf/router.yaml, \"-\" writes to stdout; never overwrites)\n")
	fmt.Fprintf(os.Stdout, "  -genkey          Generate a websocket auth key pair and exit\n")
	fmt.Fprintf(os.Stdout, "                   (private key -> websocket.client.key, public key -> websocket.server.users[].key)\n")
	fmt.Fprintf(os.Stdout, "  -wol MAC[,MAC2,...] Send Wake-on-LAN magic packets and exit\n")
	fmt.Fprintf(os.Stdout, "                   (reuses -to/-via: -to ADDR[:PORT] is the broadcast target, default\n")
	fmt.Fprintf(os.Stdout, "                   255.255.255.255:9 limited broadcast; sending succeeded does not guarantee the target\n")
	fmt.Fprintf(os.Stdout, "                   woke up. Without -via, broadcasts from this machine; with -via <email>, asks that\n")
	fmt.Fprintf(os.Stdout, "                   subscriber -- who must be on the target machine's own LAN, since the target itself\n")
	fmt.Fprintf(os.Stdout, "                   is powered off and cannot run this command -- to broadcast instead. That subscriber\n")
	fmt.Fprintf(os.Stdout, "                   must list this email under its own websocket.client.receive.allow AND set wol: true\n")
	fmt.Fprintf(os.Stdout, "                   on that entry (default false; being allowed to send/receive files there does not by\n")
	fmt.Fprintf(os.Stdout, "                   itself permit this). Always relayed through the server B, no NAT punching, so -via\n")
	fmt.Fprintf(os.Stdout, "                   must be an email here, not \"direct\"/\"relay\")\n")
	fmt.Fprintf(os.Stdout, "  -send PATH       Send a file/dir to another subscriber and exit (extra paths may follow as arguments)\n")
	fmt.Fprintf(os.Stdout, "                   (with -to <email> -via direct|relay|<VPS email>; all end-to-end encrypted and require\n")
	fmt.Fprintf(os.Stdout, "                   the receiver's websocket.client.receive.allow to list this machine's uuid; direct\n")
	fmt.Fprintf(os.Stdout, "                   punches through NAT, relay goes through the server B (no punching needed), and a VPS\n")
	fmt.Fprintf(os.Stdout, "                   email blindly relays the NAT punch through that public VPS (needs direct.relay enabled\n")
	fmt.Fprintf(os.Stdout, "                   there) instead of punching straight to the peer -- for when both sides are behind\n")
	fmt.Fprintf(os.Stdout, "                   CGNAT and cannot punch to each other directly but can each reach that VPS, with\n")
	fmt.Fprintf(os.Stdout, "                   QUIC/TLS still ending end-to-end between the two peers; default direct)\n")
	fmt.Fprintf(os.Stdout, "  -recv EMAIL:PATH Fetch a file/dir from another subscriber and exit (the reverse of -send: nobody\n")
	fmt.Fprintf(os.Stdout, "                   has to run anything on that machine). PATH is relative to that peer's\n")
	fmt.Fprintf(os.Stdout, "                   websocket.client.receive.dir, and this machine's uuid must be listed in its\n")
	fmt.Fprintf(os.Stdout, "                   receive.allow (the same list that lets it accept files from you)\n")
	fmt.Fprintf(os.Stdout, "                   (with -to <local dir>, default the current directory; -via direct|relay|<VPS email>,\n")
	fmt.Fprintf(os.Stdout, "                   same meanings as -send's; default direct; relay also needs the server B upgraded to\n")
	fmt.Fprintf(os.Stdout, "                   this version)\n")
	fmt.Fprintf(os.Stdout, "  -parallel N      -send/-recv: split each large file into up to N chunks and transfer them over\n")
	fmt.Fprintf(os.Stdout, "                   N concurrent connections (default 1, single-connection behavior); small files\n")
	fmt.Fprintf(os.Stdout, "                   are never split\n")
	fmt.Fprintf(os.Stdout, "  -conflict MODE   -send/-recv: what to do about a same-name file or a leftover .part from an\n")
	fmt.Fprintf(os.Stdout, "                   interrupted transfer. MODE is one of:\n")
	fmt.Fprintf(os.Stdout, "                     ask       ask interactively, see below (default on a terminal)\n")
	fmt.Fprintf(os.Stdout, "                     rename    save the incoming file under a new name, no probing (default\n")
	fmt.Fprintf(os.Stdout, "                               when stdin is not a terminal); the existing file is untouched\n")
	fmt.Fprintf(os.Stdout, "                     overwrite replace the existing same-name file (also resumes a matching .part if found)\n")
	fmt.Fprintf(os.Stdout, "                     skip      leave the existing file/.part alone, transfer nothing\n")
	fmt.Fprintf(os.Stdout, "                     resume    continue a matching .part automatically; if the name already holds\n")
	fmt.Fprintf(os.Stdout, "                               an identical file, skip; if it differs, save under a new name\n")
	fmt.Fprintf(os.Stdout, "                   MODE=ask additionally prompts at the terminal, comparing contents (SHA-256) first --\n")
	fmt.Fprintf(os.Stdout, "                   these single letters are answers to that prompt, not values for -conflict itself:\n")
	fmt.Fprintf(os.Stdout, "                     name already exists      -> [r]ename / [o]verwrite (offered whether or not contents match) /\n")
	fmt.Fprintf(os.Stdout, "                                                 [s]kip (default)\n")
	fmt.Fprintf(os.Stdout, "                     a .part matches the file -> [c]ontinue / [r]estart from scratch /\n")
	fmt.Fprintf(os.Stdout, "                                                 [s]kip (default)\n")
	fmt.Fprintf(os.Stdout, "  -direct-plain-udp Direct (NAT punch) connections: skip quic-go's batched/ECN fast path for the\n")
	fmt.Fprintf(os.Stdout, "                   UDP socket, always using plain per-packet I/O. Try this if a direct transfer\n")
	fmt.Fprintf(os.Stdout, "                   shows high loss and a stuck congestion window on an otherwise healthy link (seen\n")
	fmt.Fprintf(os.Stdout, "                   on Windows, likely a NIC driver/virtual adapter quirk). Global default; a\n")
	fmt.Fprintf(os.Stdout, "                   websocket.client's own directPlainUdp overrides it for that connection\n")
	fmt.Fprintf(os.Stdout, "  -check           Check system tuning (sysctl/ulimit) vs recommendations and exit (Linux)\n")
	fmt.Fprintf(os.Stdout, "  -check-fix       Apply recommended sysctl tuning (needs root) and exit (Linux)\n")
	fmt.Fprintf(os.Stdout, "  -v               Show build version\n\n")
	fmt.Fprintf(os.Stdout, "  -h               This usage message\n\n")

	fmt.Fprintf(os.Stdout, "Before starting anyproxy, be sure to change the number of available file handles to at least 65535\n")
	fmt.Fprintf(os.Stdout, "with \"ulimit -n 65535\"\n") //重要
	fmt.Fprintf(os.Stdout, "For the rest of the recommended Linux kernel/network tuning (sysctl), run \"anyproxy -check\" to see\n")
	fmt.Fprintf(os.Stdout, "what's below recommendation, or \"anyproxy -check-fix\" (needs root) to apply it automatically.\n\n")

	fmt.Fprintf(os.Stdout, "Report bugs to https://github.com/keminar/anyproxy or <linuxphp@126.com>.\n")
	fmt.Fprintf(os.Stdout, "Thanks to https://github.com/ryanchapman/go-any-proxy.git\n")
}

// 版本
func ShowVersion() {
	fmt.Fprintf(os.Stdout, "%s\n\n", versionString("anyproxy"))
}

func versionString(name string) (v string) {
	now := time.Now().Unix()
	buildNum := strings.ToUpper(strconv.FormatInt(now, 36))
	buildDate := time.Unix(now, 0).Format(time.UnixDate)
	v = fmt.Sprintf("%s %s (build %v, %v)", name, version, buildNum, buildDate)
	v += fmt.Sprintf("\nGit Commit Hash: %s", gitHash)
	v += fmt.Sprintf("\nGoLang Version: %s", goVersion)
	return
}
