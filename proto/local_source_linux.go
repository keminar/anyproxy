//go:build linux

package proto

import (
	"net"
	"net/netip"
)

// isLocalInterfaceSource trusts only exact addresses assigned in this network
// namespace, never the subnets containing them. Refresh on each check so address
// removal or DHCP changes cannot leave a stale exemption.
func isLocalInterfaceSource(source string) bool {
	return localInterfaceSource(source, net.InterfaceAddrs)
}

func localInterfaceSource(source string, lookup func() ([]net.Addr, error)) bool {
	ip, err := netip.ParseAddr(source)
	if err != nil || ip.IsUnspecified() || ip.IsMulticast() {
		return false
	}
	ip = ip.WithZone("").Unmap()
	addrs, err := lookup()
	if err != nil {
		return false
	}
	for _, addr := range addrs {
		if network, ok := addr.(*net.IPNet); ok {
			local, valid := netip.AddrFromSlice(network.IP)
			if valid && local.Unmap() == ip {
				return true
			}
		}
	}
	return false
}
