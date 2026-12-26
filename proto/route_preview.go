package proto

import (
	"context"
	"errors"
	"net"
	"net/netip"
	"strconv"
	"strings"

	"github.com/keminar/anyproxy/config"
	"github.com/keminar/anyproxy/utils/conf"
	"golang.org/x/net/idna"
)

var errRouteDenied = errors.New("deny")
var errEmptyTargetHost = errors.New("target host is empty")

// RoutePreview describes an explicit local proxy scenario before any TCP dial.
type RoutePreview struct {
	Kind           string   `json:"kind"`
	Protocol       string   `json:"protocol,omitempty"`
	Target         string   `json:"target,omitempty"`
	Port           uint16   `json:"port,omitempty"`
	Proxies        []string `json:"proxies,omitempty"`
	HostFallback   string   `json:"host_fallback,omitempty"`
	GlobalFallback string   `json:"global_fallback,omitempty"`
}

type routePreview struct {
	ctx    context.Context
	result RoutePreview
}

func previewHost(s string) (string, bool) {
	if ip, err := netip.ParseAddr(s); err == nil && ip.Zone() == "" {
		return s, true
	}
	if strings.ContainsAny(s, ":/%@?#[]\\") {
		return "", false
	}
	ascii, err := idna.Lookup.ToASCII(s)
	if err != nil || len(ascii) > 254 {
		return "", false
	}
	for _, label := range strings.Split(strings.TrimSuffix(ascii, "."), ".") {
		if len(label) == 0 || len(label) > 63 || label[0] == '-' || label[len(label)-1] == '-' {
			return "", false
		}
		for _, c := range label {
			if !(c >= 'a' && c <= 'z' || c >= '0' && c <= '9' || c == '-') {
				return "", false
			}
		}
	}
	// Host.Matched compares the CONNECT hostname as received. Preserve ASCII
	// case while using the IDNA wire spelling for international input.
	if strings.IndexFunc(s, func(r rune) bool { return r > 127 }) < 0 {
		return s, true
	}
	return ascii, true
}

func previewTarget(target string, port uint16) (string, uint16, bool) {
	host := strings.TrimSpace(target)
	if h, rawPort, err := net.SplitHostPort(host); err == nil {
		host = h
		p, err := strconv.ParseUint(rawPort, 10, 16)
		if err != nil || p == 0 {
			return "", 0, false
		}
		port = uint16(p)
	}
	host, ok := previewHost(host)
	// The explicit HTTP proxy's
	// hostname parser supports domains and IPv4 literals.
	return host, port, ok && !strings.Contains(host, ":")
}

// PreviewHTTPS uses the current in-memory snapshot and the CONNECT route path.
// It does not reserve loopguard slots, populate the DNS cache, or probe sockets.
func PreviewHTTPS(ctx context.Context, target string) RoutePreview {
	return previewExplicitProxy(ctx, target, protoHTTPS, 443)
}

// PreviewRoute accepts an authority, optionally tagged with the scheme.
// The local client strips URL paths, queries and fragments before sending it.
func PreviewRoute(ctx context.Context, target string) RoutePreview {
	if scheme, authority, found := strings.Cut(target, "://"); found {
		switch scheme {
		case protoHTTP:
			return previewExplicitProxy(ctx, authority, protoHTTP, 80)
		case protoHTTPS:
			return PreviewHTTPS(ctx, authority)
		default:
			return RoutePreview{Kind: "invalid"}
		}
	}
	return PreviewHTTPS(ctx, target)
}

func previewExplicitProxy(ctx context.Context, target, protocol string, defaultPort uint16) RoutePreview {
	host, port, ok := previewTarget(target, defaultPort)
	if !ok {
		return RoutePreview{Kind: "invalid", Protocol: protocol}
	}
	cfg := conf.RouterConfig()
	if cfg == nil {
		return RoutePreview{Kind: "unavailable", Protocol: protocol}
	}
	p := &routePreview{ctx: ctx, result: RoutePreview{
		Protocol: protocol, Target: net.JoinHostPort(host, strconv.Itoa(int(port))), Port: port,
	}}
	s := &tunnel{req: &Request{}, inboundIP: "127.0.0.1", preview: p}
	rule := findHost(cfg, host, "")
	err := s.authorizeIngress(cfg, rule)
	if err == nil {
		err = s.handshakeAuthorized(cfg, rule, protocol, host, "", port)
	}
	switch {
	case errors.Is(err, errRouteDenied):
		p.result.Kind = "deny"
	case ctx.Err() != nil:
		p.result.Kind = "timeout"
	case errors.Is(err, errNoNumericDestination), errors.Is(err, errEmptyTargetHost):
		p.result.Kind = "dns"
	case err != nil:
		p.result.Kind = "unavailable"
	}
	return p.result
}

func proxyEndpointLabel(scheme, server string, port uint16) string {
	switch scheme {
	case "http", "socks5", "tunnel":
	default:
		return ""
	}
	if _, ok := previewHost(server); !ok || port == 0 {
		return ""
	}
	return scheme + "://" + net.JoinHostPort(server, strconv.Itoa(int(port)))
}

func (p *routePreview) selectProxy(cfg *conf.Router, hostSpec, globalSpec string) {
	for i, spec := range []string{hostSpec, globalSpec} {
		items, fallback := splitProxySpec(spec)
		if i == 0 {
			p.result.HostFallback = fallback
		} else {
			p.result.GlobalFallback = fallback
		}
		for _, item := range items {
			scheme, server, port, err := parseProxyServer(item)
			if err != nil {
				continue
			}
			if label := proxyEndpointLabel(scheme, server, port); label != "" {
				p.result.Proxies = append(p.result.Proxies, proxyPreviewLabel(cfg, label))
			}
			if len(p.result.Proxies) == 12 {
				return
			}
		}
		if fallback != "" {
			return
		}
	}
}

func proxyPreviewLabel(cfg *conf.Router, endpoint string) string {
	if label := cfg.ProxyLabels[endpoint]; label != "" {
		return label + " (" + endpoint + ")"
	}
	return endpoint
}

func upstreamProxySpec(cfg *conf.Router) string {
	return config.IfEmptyThen(config.ProxyCmdline, cfg.Default.Proxy, "")
}
