package tunnel

import (
	"context"
	"testing"

	"github.com/metacubex/mihomo/component/resolver"
	C "github.com/metacubex/mihomo/constant"
)

type stubProxyAdapter struct {
	C.ProxyAdapter
}

func TestResolveDNSDialerBindingForcesInterface(t *testing.T) {
	adapter := C.ProxyAdapter(&stubProxyAdapter{})
	ctx := resolver.WithInterface(context.Background(), " WLAN ")

	binding := resolveDNSDialerBinding(ctx, adapter, "Proxy")

	if binding.proxyAdapter != nil {
		t.Fatal("interface binding kept the proxy adapter")
	}
	if binding.proxyName != "" {
		t.Fatalf("interface binding kept proxy name %q", binding.proxyName)
	}
	if binding.interfaceName != "WLAN" {
		t.Fatalf("interface binding = %q, want %q", binding.interfaceName, "WLAN")
	}
}

func TestResolveDNSDialerBindingPreservesRouteWithoutInterface(t *testing.T) {
	adapter := C.ProxyAdapter(&stubProxyAdapter{})

	for _, name := range []string{"", "   "} {
		ctx := resolver.WithInterface(context.Background(), name)
		binding := resolveDNSDialerBinding(ctx, adapter, "Proxy")

		if binding.proxyAdapter != adapter {
			t.Fatalf("blank interface %q replaced the proxy adapter", name)
		}
		if binding.proxyName != "Proxy" {
			t.Fatalf("blank interface %q changed proxy name to %q", name, binding.proxyName)
		}
		if binding.interfaceName != "" {
			t.Fatalf("blank interface %q resolved to %q", name, binding.interfaceName)
		}
	}
}

func TestInterfaceContextRoundTrip(t *testing.T) {
	ctx := resolver.WithInitiator(context.Background(), resolver.InitiatorRule)
	ctx = resolver.WithInterface(ctx, " WLAN ")

	if got := resolver.InterfaceFrom(ctx); got != "WLAN" {
		t.Fatalf("InterfaceFrom = %q, want %q", got, "WLAN")
	}
	if got := resolver.InitiatorFrom(ctx); got != resolver.InitiatorRule {
		t.Fatalf("InitiatorFrom = %q, want %q", got, resolver.InitiatorRule)
	}
}
