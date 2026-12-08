package traefikoidc

import (
	"fmt"
	"net"
	"net/http"
	"strings"
)

// maxForwardedHops bounds the X-Forwarded-For entries examined, so a client
// cannot make every request walk an arbitrarily long header.
const maxForwardedHops = 32

// trustedProxySet is the parsed TrustedProxies config. A nil set means no
// proxy is trusted: the client source is RemoteAddr only (FIX-11).
type trustedProxySet struct {
	nets []*net.IPNet
}

// parseTrustedProxies parses CIDRs and bare IPs. It returns nil for an empty
// list so callers keep the RemoteAddr-only behavior.
func parseTrustedProxies(entries []string) (*trustedProxySet, error) {
	set := &trustedProxySet{}
	for _, raw := range entries {
		entry := strings.TrimSpace(raw)
		if entry == "" {
			continue
		}
		if !strings.Contains(entry, "/") {
			ip := net.ParseIP(entry)
			if ip == nil {
				return nil, fmt.Errorf("trustedProxies: invalid IP %q", entry)
			}
			bits := 128
			if ip.To4() != nil {
				ip = ip.To4()
				bits = 32
			}
			set.nets = append(set.nets, &net.IPNet{IP: ip, Mask: net.CIDRMask(bits, bits)})
			continue
		}
		_, n, err := net.ParseCIDR(entry)
		if err != nil {
			return nil, fmt.Errorf("trustedProxies: invalid CIDR %q: %w", entry, err)
		}
		set.nets = append(set.nets, n)
	}
	if len(set.nets) == 0 {
		return nil, nil
	}
	return set, nil
}

func (s *trustedProxySet) contains(ip net.IP) bool {
	if s == nil || ip == nil {
		return false
	}
	for _, n := range s.nets {
		if n.Contains(ip) {
			return true
		}
	}
	return false
}

// resolveClientSource returns the client IP and whether that IP is itself a
// trusted proxy. With no trusted proxies it returns RemoteAddr. With trusted
// proxies it walks X-Forwarded-For right to left from a trusted peer and
// returns the first hop that is not a trusted proxy. A malformed hop stops
// the walk at the last parsed address and reports it as a non-proxy, so the
// request is keyed and throttled rather than exempted; isProxy is true only
// when no hop was forwarded or every examined hop is a trusted proxy.
func resolveClientSource(req *http.Request, proxies *trustedProxySet) (string, bool) {
	if req == nil {
		return "", false
	}
	peer := parseHostIP(req.RemoteAddr)
	if peer == nil {
		return "", false
	}
	if proxies == nil || !proxies.contains(peer) {
		return peer.String(), false
	}
	hops := forwardedHops(req)
	current := peer
	for i := len(hops) - 1; i >= 0; i-- {
		ip := parseForwardedHop(hops[i])
		if ip == nil {
			return current.String(), false
		}
		current = ip
		if !proxies.contains(ip) {
			return ip.String(), false
		}
	}
	return current.String(), true
}

// forwardedHops returns the last maxForwardedHops X-Forwarded-For entries
// across every X-Forwarded-For header, in arrival order.
func forwardedHops(req *http.Request) []string {
	var hops []string
	for _, header := range req.Header.Values("X-Forwarded-For") {
		for _, part := range strings.Split(header, ",") {
			hop := strings.TrimSpace(part)
			if hop != "" {
				hops = append(hops, hop)
			}
		}
	}
	if len(hops) > maxForwardedHops {
		hops = hops[len(hops)-maxForwardedHops:]
	}
	return hops
}

// parseForwardedHop parses a hop as a bare IP, "ip:port" or "[ipv6]:port".
// Some proxies (Azure Application Gateway) append the client port.
func parseForwardedHop(hop string) net.IP {
	if ip := net.ParseIP(hop); ip != nil {
		return ip
	}
	if host, _, err := net.SplitHostPort(hop); err == nil {
		return net.ParseIP(host)
	}
	if len(hop) > 2 && hop[0] == '[' && hop[len(hop)-1] == ']' {
		return net.ParseIP(hop[1 : len(hop)-1])
	}
	return nil
}

// parseHostIP parses an "ip:port" or bare IP address.
func parseHostIP(addr string) net.IP {
	if addr == "" {
		return nil
	}
	host, _, err := net.SplitHostPort(addr)
	if err != nil {
		host = addr
	}
	return net.ParseIP(strings.TrimSpace(host))
}
