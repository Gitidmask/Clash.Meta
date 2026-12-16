//go:build !with_gvisor || no_tailscale

package outbound

import (
	"context"
	"fmt"
	"net/netip"
)

var errTailscaleDisabled = fmt.Errorf("tailscale support is disabled by \"no_tailscale\" build tag or not include \"with_gvisor\" build tag")

type Tailscale struct {
	*Base
}

type TailscaleOption struct {
	BasicOption
	Name       string `proxy:"name"`
	Hostname   string `proxy:"hostname,omitempty"`
	AuthKey    string `proxy:"auth-key,omitempty"`
	ControlURL string `proxy:"control-url,omitempty"`
	StateDir   string `proxy:"state-dir,omitempty"`
	Ephemeral  bool   `proxy:"ephemeral,omitempty"`
	UDP        bool   `proxy:"udp,omitempty"`

	AcceptRoutes           *bool  `proxy:"accept-routes,omitempty"`
	ExitNode               string `proxy:"exit-node,omitempty"`
	ExitNodeAllowLANAccess *bool  `proxy:"exit-node-allow-lan-access,omitempty"`
}

type TailscaleStatus struct {
	BackendState   string          `json:"backend-state"`
	AuthURL        string          `json:"auth-url"`
	Hostname       string          `json:"hostname"`
	ControlURL     string          `json:"control-url"`
	InterfaceName  string          `json:"interface-name"`
	MagicDNSSuffix string          `json:"magic-dns-suffix"`
	Addresses      []string        `json:"addresses"`
	Health         []string        `json:"health"`
	Online         bool            `json:"online"`
	Routes         []string        `json:"routes"`
	Peers          []TailscalePeer `json:"peers"`
}

type TailscalePeer struct {
	Hostname  string   `json:"hostname"`
	OS        string   `json:"os"`
	Online    bool     `json:"online"`
	Active    bool     `json:"active"`
	Direct    bool     `json:"direct"`
	PeerRelay string   `json:"peer-relay"`
	Relay     string   `json:"relay"`
	RelayName string   `json:"relay-name"`
	Addresses []string `json:"addresses"`
}

type TailscalePingResult struct {
	LatencyMS int    `json:"latency-ms"`
	Direct    bool   `json:"direct"`
	PeerRelay string `json:"peer-relay"`
	Relay     string `json:"relay"`
	RelayName string `json:"relay-name"`
}

func NewTailscale(option TailscaleOption) (*Tailscale, error) {
	return nil, errTailscaleDisabled
}

func (t *Tailscale) Status(context.Context) (*TailscaleStatus, error) {
	return nil, errTailscaleDisabled
}

func (t *Tailscale) Login(context.Context) error {
	return errTailscaleDisabled
}

func (t *Tailscale) Logout(context.Context) error {
	return errTailscaleDisabled
}

func (t *Tailscale) Ping(context.Context, netip.Addr) (*TailscalePingResult, error) {
	return nil, errTailscaleDisabled
}
