package peer

import (
	"context"
	"errors"
	"fmt"
	"net"
	"net/netip"
	"slices"
	"strconv"
	"strings"

	discoveryv1 "k8s.io/api/discovery/v1"
	"sigs.k8s.io/controller-runtime/pkg/client"

	"karinokagi.jjgadgets.tech/internal/config"
)

const defaultPeerPort = "8444"

// Discoverer returns host:port addresses of ready sibling KariNoKagi replicas
// excluding the local pod.
type Discoverer interface {
	Discover(ctx context.Context) ([]string, error)
}

// DiscovererOption configures EndpointSliceDiscoverer.
type DiscovererOption func(*EndpointSliceDiscoverer)

// WithSelfIPs configures one or more local pod IP addresses to exclude from
// discovered siblings in addition to cfg.PodName.
func WithSelfIPs(ips ...string) DiscovererOption {
	return func(d *EndpointSliceDiscoverer) {
		for _, raw := range ips {
			if addr, err := netip.ParseAddr(strings.TrimSpace(raw)); err == nil {
				d.selfIPs[addr.Unmap()] = struct{}{}
			}
		}
	}
}

// EndpointSliceDiscoverer discovers ready sibling replicas via EndpointSlices
// labeled kubernetes.io/service-name == cfg.PeerHeadlessService in cfg.PodNamespace.
type EndpointSliceDiscoverer struct {
	reader      client.Reader
	namespace   string
	serviceName string
	podName     string
	defaultPort string
	selfIPs     map[netip.Addr]struct{}
}

// NewEndpointSliceDiscoverer constructs a sibling discoverer backed by a
// controller-runtime client.Reader (typically the informer cache).
func NewEndpointSliceDiscoverer(reader client.Reader, cfg *config.Config, opts ...DiscovererOption) *EndpointSliceDiscoverer {
	port := defaultPeerPort
	if cfg != nil && cfg.PeerListenAddr != "" {
		if _, p, err := net.SplitHostPort(cfg.PeerListenAddr); err == nil && p != "" {
			port = p
		}
	}
	d := &EndpointSliceDiscoverer{
		reader:      reader,
		defaultPort: port,
		selfIPs:     make(map[netip.Addr]struct{}),
	}
	if cfg != nil {
		d.namespace = cfg.PodNamespace
		d.serviceName = cfg.PeerHeadlessService
		d.podName = cfg.PodName
	}
	for _, opt := range opts {
		if opt != nil {
			opt(d)
		}
	}
	return d
}

// Discover lists EndpointSlices for the peer headless Service, filtering for
// explicitly ready addresses and excluding this pod by PodName and own IP(s).
func (d *EndpointSliceDiscoverer) Discover(ctx context.Context) ([]string, error) {
	if d.reader == nil {
		return nil, errors.New("peer discoverer reader is nil")
	}
	if d.namespace == "" || d.serviceName == "" {
		return nil, errors.New("peer discoverer requires pod namespace and headless service name")
	}

	var list discoveryv1.EndpointSliceList
	if err := d.reader.List(ctx, &list,
		client.InNamespace(d.namespace),
		client.MatchingLabels{discoveryv1.LabelServiceName: d.serviceName},
	); err != nil {
		return nil, fmt.Errorf("list peer EndpointSlices: %w", err)
	}

	seen := make(map[string]struct{})
	peers := make([]string, 0)

	for i := range list.Items {
		slice := &list.Items[i]
		if slice.AddressType != discoveryv1.AddressTypeIPv4 && slice.AddressType != discoveryv1.AddressTypeIPv6 {
			continue
		}
		port := resolveSlicePort(slice.Ports, d.defaultPort)

		for _, ep := range slice.Endpoints {
			// Fail closed: require Ready == true explicitly.
			if ep.Conditions.Ready == nil || !*ep.Conditions.Ready {
				continue
			}
			if d.isSelfEndpoint(ep) {
				continue
			}
			for _, rawAddr := range ep.Addresses {
				addr, err := netip.ParseAddr(strings.TrimSpace(rawAddr))
				if err != nil {
					continue
				}
				unmapped := addr.Unmap()
				if !unmapped.IsValid() ||
					unmapped.Zone() != "" ||
					unmapped.IsUnspecified() ||
					unmapped.IsLoopback() ||
					unmapped.IsMulticast() ||
					unmapped.IsLinkLocalUnicast() ||
					unmapped.IsLinkLocalMulticast() {
					continue
				}
				if _, isSelf := d.selfIPs[unmapped]; isSelf {
					continue
				}
				hostPort := net.JoinHostPort(unmapped.String(), port)
				if _, dup := seen[hostPort]; dup {
					continue
				}
				seen[hostPort] = struct{}{}
				peers = append(peers, hostPort)
			}
		}
	}

	slices.Sort(peers)
	return peers, nil
}

func (d *EndpointSliceDiscoverer) isSelfEndpoint(ep discoveryv1.Endpoint) bool {
	if d.podName == "" || ep.TargetRef == nil {
		return false
	}
	if ep.TargetRef.Kind != "" && ep.TargetRef.Kind != "Pod" {
		return false
	}
	if ep.TargetRef.Namespace != "" && ep.TargetRef.Namespace != d.namespace {
		return false
	}
	return ep.TargetRef.Name == d.podName
}

func resolveSlicePort(ports []discoveryv1.EndpointPort, fallback string) string {
	for _, p := range ports {
		if p.Name != nil && *p.Name == "peer" && p.Port != nil && *p.Port > 0 {
			return strconv.Itoa(int(*p.Port))
		}
	}
	if len(ports) == 1 && ports[0].Port != nil && *ports[0].Port > 0 {
		return strconv.Itoa(int(*ports[0].Port))
	}
	return fallback
}
