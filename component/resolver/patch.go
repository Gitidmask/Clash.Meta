package resolver

import (
	"context"
	"strings"
)

const (
	InitiatorApp    = "app"
	InitiatorRule   = "rule"
	InitiatorDirect = "direct"
	InitiatorProxy  = "proxy"
	InitiatorOther  = "other"
)

type initiatorKey struct{}
type interfaceKey struct{}

func WithInitiator(ctx context.Context, initiator string) context.Context {
	return context.WithValue(ctx, initiatorKey{}, initiator)
}

func InitiatorFrom(ctx context.Context) string {
	initiator, _ := ctx.Value(initiatorKey{}).(string)
	return initiator
}

func WithInterface(ctx context.Context, name string) context.Context {
	return context.WithValue(ctx, interfaceKey{}, strings.TrimSpace(name))
}

func InterfaceFrom(ctx context.Context) string {
	name, _ := ctx.Value(interfaceKey{}).(string)
	return strings.TrimSpace(name)
}
