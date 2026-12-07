package proto

import (
	"bytes"
	"encoding/base64"
	"fmt"
	"log"
	"net/url"
	"strconv"
	"strings"

	"github.com/keminar/anyproxy/config"
	"github.com/keminar/anyproxy/crypto"
	"github.com/keminar/anyproxy/nat"
	"github.com/keminar/anyproxy/proto/http"
	"github.com/keminar/anyproxy/proto/text"
	"github.com/keminar/anyproxy/utils/conf"
	"github.com/keminar/anyproxy/utils/trace"
)

// badRequestError is a literal string (used by in the server in HTML,
// unescaped) to tell the user why their request was bad. It should
// be plain text without user info or other embedded errors.
type badRequestError string

func (e badRequestError) Error() string { return "Bad Request: " + string(e) }

type httpStream struct {
	req          *Request
	Method       string      // http请求方法
	RequestURI   string      //读求原值，非解密值
	URL          *url.URL    //http请求地址信息
	Proto        string      //形如 http/1.0 或 http/1.1
	Host         string      //域名含端口
	Header       http.Header //http请求头部
	FirstLine    string      //第一行字串
	BodyBuf      []byte
	clientUnRead int
	tp           *text.Reader
}

func newHTTPStream(req *Request) *httpStream {
	c := &httpStream{
		req: req,
	}
	return c
}

// 检查是不是HTTP请求
func (that *httpStream) validHead() bool {
	if that.req.reader.Buffered() < 8 {
		return false
	}
	tmpBuf, err := that.req.reader.Peek(8)
	if err != nil {
		return false
	}
	// 解析方法名
	s1 := bytes.IndexByte(tmpBuf, ' ')
	if s1 < 0 {
		return false
	}
	that.Method = strings.ToUpper(string(tmpBuf[:s1]))

	isHTTP := false
	allMethods := []string{"CONNECT", "OPTIONS", "DELETE", "TRACE", "POST", "HEAD", "GET", "PUT", "PATCH"}
	for _, one := range allMethods {
		if one == that.Method {
			isHTTP = true
		}
	}
	if isHTTP {
		return that.readFistLine()
	}
	return false
}

// 会在keep.go调用，所以要独立出来
func (that *httpStream) readFistLine() bool {
	var err error
	// 下面是http的内容了，用封装的reader比较好按行取内容
	that.tp = text.NewReader(that.req.reader)
	// First line: GET /index.html HTTP/1.0
	if that.FirstLine, err = that.tp.ReadLine(true); err != nil {
		return false
	}

	var ok bool
	that.RequestURI, that.Proto, ok = parseRequestLine(that.FirstLine)
	if !ok {
		// 格式非http请求, 报错
		return false
	}
	if that.Proto != "HTTP/1.0" && that.Proto != "HTTP/1.1" {
		return false
	}
	return true
}

func (that *httpStream) readRequest(from string) (canProxy bool, err error) {
	rawurl := that.RequestURI
	if that.Method == "CONNECT" && from == "server" {
		key := getAesKey()
		x1, err := base64.StdEncoding.DecodeString(that.RequestURI)
		if err != nil {
			return false, err
		}
		if len(x1) > 0 {
			x2, err := crypto.DecryptAES(x1, key)
			if err != nil {
				return false, err
			}
			rawurl = string(x2)
		}
	}
	if config.DebugLevel >= config.LevelDebug {
		log.Println(trace.ID(that.req.ID), "rawurl:", rawurl)
	}
	justAuthority := that.Method == "CONNECT" && !strings.HasPrefix(rawurl, "/")
	addedScheme := false
	if justAuthority {
		//CONNECT是http的,如果RequestURI不是/开头,则为域名且不带http://, 这里补上
		rawurl = "http://" + rawurl
		addedScheme = true
	}

	if that.URL, err = url.ParseRequestURI(rawurl); err != nil {
		return false, err
	}

	// 读取http的头部信息
	// Subsequent lines: Key: value.
	that.Header, err = that.tp.ReadHeader()
	if err != nil {
		return false, err
	}

	// 首先header里的host可能会没传，有遇到taobao的个别CONNECT请求，所以优先使用that.URL.Host, 但这个也可能没传域名，比如 GET /test HTTP/1.1 这些情况都用原FirstLine值
	// 另外如果全信that.URL.Host，当手机代理走电脑再走iptables代理后访问百度贴吧有遇到首行中的域名被变成了ip请求会403。所以头部host也要看，当不一致时将FirstLine更新
	that.Host = that.URL.Host
	if that.URL.Host == "" {
		that.Host = that.Header.Get("Host")
		//在通过本地websocket接收服务端透传http请求再转发到charles遇到
		//如果遇到 Charles proxy malformed request url error
		//解决方法：在Charles 的 proxy 菜单下的 Proxy Settings. 开启选项 enable Transparent HTTP proxying.
		//   或者开启本软件的首行增加域名配置（firstLine.custom)
		that.URL.Host = that.Host
		that.URL.Scheme = "http"
	} else if that.Header.Get("Host") != "" {
		if that.Header.Get("Host") != that.URL.Host {
			if config.DebugLevel >= config.LevelDebug {
				fmt.Println(trace.ID(that.req.ID), "headerHost:", that.Header.Get("Host"), "urlHost:", that.URL.Host)
				fmt.Println(trace.ID(that.req.ID), "firstLine:", that.FirstLine)
			}
			// 有些header里的域名没带端口，拼接上端口
			that.Host = that.Header.Get("Host")
			if strings.Contains(that.URL.Host, ":") && !strings.Contains(that.Host, ":") {
				that.Host += ":" + that.URL.Port()
			}
			// 赋值回URL来生成RequestURI
			that.URL.Host = that.Host
		}
	}

	if addedScheme {
		// 去掉拼的http://, CONNECT请求首行单独处理
		that.RequestURI = that.URL.String()
		that.FirstLine = fmt.Sprintf("%s %s %s", that.Method, that.RequestURI[7:], that.Proto)
	} else {
		// 在代理部分vue本地开发环境时，有些用到websocket技术的请求首行带域名反而会404
		// 这种情况可以把域名配置在自定义配置里去掉首行域名
		if strings.ToLower(that.URL.Scheme) == "http" && firstLineHost(that.URL.Host) == "off" {
			if config.DebugLevel >= config.LevelDebug {
				log.Println(trace.ID(that.req.ID), "firstline host removed")
			}
			that.URL.Scheme = ""
			that.URL.Host = ""
		}
		that.RequestURI = that.URL.String()
		that.FirstLine = fmt.Sprintf("%s %s %s", that.Method, that.RequestURI, that.Proto)
	}

	that.readBody()
	that.getNameIPPort()

	//debug
	if config.DebugLevel >= config.LevelDebug {
		fmt.Println(trace.ID(that.req.ID), that.FirstLine)
		for k, v := range that.Header {
			fmt.Println(trace.ID(that.req.ID), k, "=", v)
		}
		fmt.Println(trace.ID(that.req.ID), string(that.BodyBuf))
	}
	return true, nil
}

func firstLineHost(host string) string {
	host = strings.ReplaceAll(host, ":", ".")
	// 显式配置优先于自动探测的结果
	if val, ok := conf.RouterConfig().FirstLine.Custom[host]; ok {
		return val
	}
	if isFirstLineLearnedOff(host) {
		return "off"
	}
	if conf.RouterConfig().FirstLine.Host == "off" {
		return "off"
	}
	return "on"
}

func (that *httpStream) readBody() {
	that.clientUnRead = -1
	if that.Method == "CONNECT" {
		// 多层代理按长连接处理
		that.BodyBuf = that.req.reader.UnreadBuf(-1)
		return
	}
	if that.Proto == "HTTP/1.1" {
		//websocket 按长连接处理
		if test, ok := that.Header["Connection"]; ok && test[0] == "Upgrade" {
			that.BodyBuf = that.req.reader.UnreadBuf(-1)
			return
		}
		//todo chunk的暂没处理支持, 按长连接处理
		if _, ok := that.Header["Transfer-Encoding"]; ok {
			that.BodyBuf = that.req.reader.UnreadBuf(-1)
			return
		}
		// 主要处理IE复用链接请求不同域名的问题
		if contentLen, ok := that.Header["Content-Length"]; ok {
			if bodyLen, err := parseContentLength(contentLen[0]); err == nil {
				that.BodyBuf = that.req.reader.UnreadBuf(int(bodyLen))
				that.clientUnRead = int(bodyLen) - len(that.BodyBuf)
				return
			}
		}
		//默认没有body，不需要读了，返回
		that.clientUnRead = 0
		return
	}
	// 其它按长连接处理
	that.BodyBuf = that.req.reader.UnreadBuf(-1)
	return
}

// getNameIPPort 分析请求目标
func (that *httpStream) getNameIPPort() {
	splitStr := strings.Split(that.Host, ":")
	that.req.DstName = splitStr[0]
	if len(splitStr) == 2 {
		// 优先Host中的端口
		c, _ := strconv.ParseUint(splitStr[1], 0, 16)
		that.req.DstPort = uint16(c)
		if that.req.DstPort > 0 {
			return
		}
	}

	c, _ := strconv.ParseUint(that.URL.Port(), 0, 16)
	that.req.DstPort = uint16(c)
	if that.req.DstPort == 0 {
		if that.URL.Scheme == "https" {
			that.req.DstPort = 443
		} else {
			that.req.DstPort = 80
		}
	}
}

// Request 请求地址
func (that *httpStream) Request() string {
	if that.RequestURI[0] == '/' {
		return that.Host + that.RequestURI
	}
	return that.RequestURI
}

// badRequest 400响应
func (that *httpStream) badRequest(err error) {

	const errorHeaders = "\r\nContent-Type: text/plain; charset=utf-8\r\nConnection: close\r\n\r\n"

	publicErr := "400 Bad Request"
	if err != nil {
		publicErr = "400 Bad Request" + ": " + err.Error()
	}

	fmt.Fprint(that.req.conn, "HTTP/1.1 "+publicErr+errorHeaders+publicErr)
}

func (that *httpStream) response() error {
	cfg := conf.RouterConfig()
	tunnel := newTunnel(that.req)
	host := findHost(cfg, that.req.DstName, "")
	if err := tunnel.authorizeIngress(cfg, host); err != nil {
		return err
	}

	specialHeader := "Anyproxy-Action"
	if config.DebugLevel >= config.LevelDebug {
		log.Println(trace.ID(that.req.ID), "nat server status:", nat.Eable(), ",special header:", that.Header.Get(specialHeader))
	}
	if that.Method != "CONNECT" && nat.Eable() { //CONNECT 请求不支持ws转发
		if that.Header.Get(specialHeader) == "websocket" {
			that.Header.Del(specialHeader)
			tunnel := newWsTunnel(that.req, that.Header)
			if that.req.DstName != "" && getString(host.Target, cfg.Default.Target, "auto") != "deny" {
				// 先将请求头部发出
				tunnel.buffer.Write([]byte(fmt.Sprintf("%s\r\n", that.FirstLine)))
				that.Header.Write(tunnel.buffer)
				tunnel.buffer.Write([]byte("\r\n"))
				// 多读取的body部分
				tunnel.buffer.Write(that.BodyBuf)
				ok := tunnel.transfer()
				if ok {
					that.showIP("WS")
					return nil
				}
				// 请求不成，则走普通转发
			}
		}
	}
	if that.Method == "CONNECT" {
		that.showIP("CONNECT")
		err := tunnel.handshakeAuthorized(cfg, host, protoHTTPS, that.req.DstName, "", that.req.DstPort)
		if err != nil {
			log.Println(trace.ID(that.req.ID), "handshake err", err.Error())
			return err
		}
		// 遇到过后端连不上先输出established导致某手机app闪退
		// 所以要在能连上后端的情况下再输出
		_, err = that.req.conn.Write([]byte("HTTP/1.1 200 Connection established\r\n\r\n"))
		if err != nil {
			log.Println(trace.ID(that.req.ID), "write err", err.Error())
			return err
		}
		tunnel.transfer(-1)
	} else {
		that.showIP("HTTP")
		err := tunnel.handshakeAuthorized(cfg, host, protoHTTP, that.req.DstName, "", that.req.DstPort)
		if err != nil {
			log.Println(trace.ID(that.req.ID), "handshake err", err.Error())
			return err
		}

		// 先将请求头部发出
		tunnel.Write([]byte(fmt.Sprintf("%s\r\n", that.FirstLine)))
		that.Header.Write(tunnel)
		tunnel.Write([]byte("\r\n"))
		// 多读取的body部分
		tunnel.Write(that.BodyBuf)

		// 只有首行仍带 scheme+host(absolute-form)转发时才可能触发自重定向死循环,
		// 才值得探测；已经是 off(origin-form)的域名没有这个问题，不必探测。
		if strings.ToLower(that.URL.Scheme) == "http" && firstLineHost(that.URL.Host) != "off" {
			tunnel.selfRedirectURL = that.URL
		}
		tunnel.transfer(that.clientUnRead)
	}
	return nil
}

func (that *httpStream) showIP(method string) {
	if method == "CONNECT" {
		log.Println(trace.ID(that.req.ID), fmt.Sprintf("%s %s -> %s:%d", method, that.req.conn.RemoteAddr().String(), that.req.DstName, that.req.DstPort))
	} else {
		log.Println(trace.ID(that.req.ID), fmt.Sprintf("%s %s -> %s", method, that.req.conn.RemoteAddr().String(), that.Request()))
	}
}

// parseRequestLine parses "GET /foo HTTP/1.1" into its three parts.
func parseRequestLine(line string) (requestURI, proto string, ok bool) {
	s1 := strings.Index(line, " ")
	s2 := strings.Index(line[s1+1:], " ")
	if s1 < 0 || s2 < 0 {
		return
	}
	s2 += s1 + 1
	return line[s1+1 : s2], line[s2+1:], true
}

// parseContentLength trims whitespace from s and returns -1 if no value
// is set, or the value if it's >= 0.
func parseContentLength(cl string) (int64, error) {
	cl = strings.TrimSpace(cl)
	if cl == "" {
		return -1, nil
	}
	n, err := strconv.ParseInt(cl, 10, 64)
	if err != nil || n < 0 {
		return 0, fmt.Errorf("bad Content-Length %s", cl)
	}
	return n, nil
}

// checkSelfRedirect 检查服务端响应的第一个数据块是否是"首行 absolute-form 转发触发的自
// 重定向死循环": 部分后端(如 Next.js dev server)收到 GET http://host/path 这种绝对形式
// 首行时会对"path"做规范化判断, 判不匹配就发 3xx, 且 Location 和刚发的请求完全一样——
// 直连或绑 hosts 访问不会有这个问题(客户端发的是 origin-form), 只有经本代理转发绝对形式
// 首行时才会触发, 导致客户端反复经代理重发同一 URL, 短时间内堆大量连接。
//
// chunk 是 copyBuffer 里本来就要读、马上要转发给客户端的那块数据, 这里只是顺手看一眼,
// 不是额外发起读取, 不影响转发内容/时序。数据块不够大(头部被截断)就直接放弃、不强行
// 猜测——反正只是"能不能自动学到"的优化, 学不到还有 firstLine.custom 手动兜底。
func (s *tunnel) checkSelfRedirect(chunk []byte) {
	reqURL := s.selfRedirectURL
	if !isRedirectStatus(parseStatusCode(chunk)) {
		return
	}
	loc := findLocationHeader(chunk)
	if loc == "" {
		return
	}
	locURL, err := url.Parse(loc)
	if err != nil {
		return
	}
	resolved := reqURL.ResolveReference(locURL)
	if sameSelfRedirectTarget(resolved, reqURL) {
		learnFirstLineOff(s.req.ID, strings.ReplaceAll(reqURL.Host, ":", "."), reqURL.String())
	}
}

// parseStatusCode 从响应首行探测字节里取状态码(如 "HTTP/1.1 308 ..." -> 308), 取不到返回0。
func parseStatusCode(peek []byte) int {
	i := bytes.IndexByte(peek, ' ')
	if i < 0 || i+4 > len(peek) {
		return 0
	}
	code, err := strconv.Atoi(string(peek[i+1 : i+4]))
	if err != nil {
		return 0
	}
	return code
}

func isRedirectStatus(code int) bool {
	switch code {
	case 301, 302, 303, 307, 308:
		return true
	}
	return false
}

// findLocationHeader 在探测到的响应头字节里找 Location 首部的值(大小写不敏感)。
// 探测字节可能因为长度上限被截断, 找不到完整头部时直接返回空, 不强行猜测。
func findLocationHeader(peek []byte) string {
	lines := bytes.Split(peek, []byte("\n"))
	for _, line := range lines {
		line = bytes.TrimRight(line, "\r")
		if len(line) == 0 {
			return "" // 头部提前结束(空行)还没找到，说明没有 Location
		}
		i := bytes.IndexByte(line, ':')
		if i <= 0 {
			continue
		}
		if strings.EqualFold(string(bytes.TrimSpace(line[:i])), "Location") {
			return string(bytes.TrimSpace(line[i+1:]))
		}
	}
	return ""
}

// sameSelfRedirectTarget 判断 3xx 的 Location 解析后是否和刚发出的请求完全相同
// (scheme+host+path+query 全等), 这正是"绝对形式首行把后端绕晕"的死循环特征;
// 普通的 http->https 升级、路径规范化等正常重定向目标不同，不会误判。
func sameSelfRedirectTarget(a, b *url.URL) bool {
	return strings.EqualFold(a.Scheme, b.Scheme) &&
		strings.EqualFold(a.Host, b.Host) &&
		a.EscapedPath() == b.EscapedPath() &&
		a.RawQuery == b.RawQuery
}
