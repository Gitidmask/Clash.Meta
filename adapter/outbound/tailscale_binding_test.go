//go:build with_gvisor && !no_tailscale

package outbound

import (
	"testing"

	"github.com/metacubex/tailscale/tailcfg"
)

func TestValidateTailscaleBinding(t *testing.T) {
	tests := []struct {
		name     string
		option   TailscaleOption
		wantName string
		wantErr  bool
	}{
		{
			name:    "missing interface",
			option:  TailscaleOption{},
			wantErr: true,
		},
		{
			name: "blank interface",
			option: TailscaleOption{
				BasicOption: BasicOption{Interface: "   "},
			},
			wantErr: true,
		},
		{
			name: "dialer proxy conflict",
			option: TailscaleOption{
				BasicOption: BasicOption{
					Interface:   "WLAN",
					DialerProxy: "Proxy",
				},
			},
			wantErr: true,
		},
		{
			name: "selected interface",
			option: TailscaleOption{
				BasicOption: BasicOption{Interface: " WLAN "},
			},
			wantName: "WLAN",
		},
	}

	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			name, err := validateTailscaleBinding(test.option)
			if test.wantErr {
				if err == nil {
					t.Fatal("validateTailscaleBinding returned no error")
				}
				return
			}
			if err != nil {
				t.Fatalf("validateTailscaleBinding returned %v", err)
			}
			if name != test.wantName {
				t.Fatalf("interface = %q, want %q", name, test.wantName)
			}
		})
	}
}

func TestTailscalePingLatencyMS(t *testing.T) {
	tests := []struct {
		seconds float64
		want    int
	}{
		{seconds: 0, want: 1},
		{seconds: -1, want: 1},
		{seconds: 0.0001, want: 1},
		{seconds: 0.029, want: 29},
		{seconds: 1.166, want: 1166},
	}

	for _, test := range tests {
		if got := tailscalePingLatencyMS(test.seconds); got != test.want {
			t.Fatalf(
				"tailscalePingLatencyMS(%v) = %d, want %d",
				test.seconds,
				got,
				test.want,
			)
		}
	}
}

func TestTailscaleRelayName(t *testing.T) {
	derpMap := &tailcfg.DERPMap{
		Regions: map[int]*tailcfg.DERPRegion{
			1: {
				RegionID:   1,
				RegionCode: "lax",
				RegionName: "Los Angeles",
			},
			2: {
				RegionID:   2,
				RegionCode: "xyz",
				RegionName: "XYZ",
			},
		},
	}

	if got := tailscaleRelayName(derpMap, "lax"); got != "Los Angeles" {
		t.Fatalf("tailscaleRelayName(lax) = %q", got)
	}
	if got := tailscaleRelayName(derpMap, "xyz"); got != "" {
		t.Fatalf("tailscaleRelayName(xyz) echoed the code as %q", got)
	}
	if got := tailscaleRelayName(derpMap, "unknown"); got != "" {
		t.Fatalf("tailscaleRelayName(unknown) = %q", got)
	}
}
