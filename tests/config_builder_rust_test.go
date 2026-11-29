package tests

import (
	"encoding/json"
	"fmt"
	"net/netip"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"slices"
	"sync"
	"testing"

	"github.com/hiddify/hiddify-core/internal/rustbridge"
	"github.com/hiddify/hiddify-core/v2/config"
	C "github.com/sagernet/sing-box/constant"
	"github.com/sagernet/sing-box/experimental/libbox"
	"github.com/sagernet/sing-box/option"
	"github.com/stretchr/testify/require"
)

const (
	builderOneProxyProfile = `{"outbounds":[{"type":"vless","tag":"n1","server":"1.1.1.1","server_port":443,"uuid":"12345678-1234-1234-1234-123456789abc"}]}`
	builderChainProfile    = `{"outbounds":[
		{"type":"vless","tag":"n1","server":"1.1.1.1","server_port":443,"uuid":"12345678-1234-1234-1234-123456789abc"},
		{"type":"vless","tag":"n2","server":"1.1.1.2","server_port":443,"uuid":"12345678-1234-1234-1234-123456789abc"}
	]}`
)

func builderDefaultOptions() *config.HiddifyOptions {
	opts := config.DefaultHiddifyOptions()
	useSysTLS := false
	opts.UseSystemTLSEngine = &useSysTLS
	return opts
}

func builderOptionsFromJSON(t *testing.T, raw string) *config.HiddifyOptions {
	t.Helper()
	opts := builderDefaultOptions()
	if raw != "" {
		require.NoError(t, json.Unmarshal([]byte(raw), opts))
	}
	return opts
}

func TestConfigBuilderDNSGroupsAndLocalDNS(t *testing.T) {
	ctx := libbox.BaseContext(nil)

	opts := builderDefaultOptions()
	opts.RemoteDnsAddress = "udp://1.1.1.1"
	opts.DirectDnsAddress = "udp://9.9.9.9"
	built, err := config.BuildConfig(ctx, opts, &config.ReadOptions{Content: builderChainProfile})
	require.NoError(t, err)
	require.NoError(t, libbox.CheckConfigOptions(built))
	require.Equal(t, config.DNSMultiRemoteTag, built.DNS.Final)

	servers := map[string]option.DNSServerOptions{}
	for _, s := range built.DNS.Servers {
		servers[s.Tag] = s
	}

	// Remote group tries TCP first, then UDP, then TLS; direct keeps selected UDP first.
	remoteGroup := servers[config.DNSMultiRemoteTag].Options.(*option.GroupDNSServerOptions)
	var remoteTypes []string
	for _, tag := range remoteGroup.Servers {
		remoteTypes = append(remoteTypes, servers[tag].Type)
	}
	require.Equal(t, []string{C.DNSTypeTCP, C.DNSTypeTCP, C.DNSTypeUDP, C.DNSTypeUDP, C.DNSTypeTLS, C.DNSTypeTLS}, remoteTypes)
	require.Equal(t, config.DNSRemoteTag, remoteGroup.Servers[2])

	directGroup := servers[config.DNSMultiDirectTag].Options.(*option.GroupDNSServerOptions)
	var directTypes []string
	for _, tag := range directGroup.Servers {
		directTypes = append(directTypes, servers[tag].Type)
	}
	require.Equal(t, []string{C.DNSTypeUDP, C.DNSTypeTCP, C.DNSTypeTLS, C.DNSTypeUDP, C.DNSTypeTCP, C.DNSTypeTLS}, directTypes)
	require.Equal(t, config.DNSDirectTag, directGroup.Servers[0])

	// Remote DNS set to "local" keeps type=local without mangling to "udp://local"
	optsLocal := builderDefaultOptions()
	optsLocal.RemoteDnsAddress = "local"
	builtLocal, err := config.BuildConfig(ctx, optsLocal, &config.ReadOptions{Content: builderChainProfile})
	require.NoError(t, err)
	require.NoError(t, libbox.CheckConfigOptions(builtLocal))
	for _, s := range builtLocal.DNS.Servers {
		if s.Tag == config.DNSRemoteTag {
			require.Equal(t, C.DNSTypeLocal, s.Type)
		}
	}
}

func TestConfigBuilderInboundPortsMatrix(t *testing.T) {
	ctx := libbox.BaseContext(nil)

	mixedOf := func(settings string) map[string]*option.HTTPMixedInboundOptions {
		built, err := config.BuildConfig(ctx, builderOptionsFromJSON(t, settings), &config.ReadOptions{Content: builderOneProxyProfile})
		require.NoError(t, err)
		require.NoError(t, libbox.CheckConfigOptions(built))
		res := map[string]*option.HTTPMixedInboundOptions{}
		for _, inb := range built.Inbounds {
			if inb.Type == C.TypeMixed {
				m := inb.Options.(*option.HTTPMixedInboundOptions)
				res[fmt.Sprint(netip.Addr(*m.Listen), " ", m.ListenPort)] = m
			}
		}
		return res
	}

	// VPN mode opens no local mixed port unless local-proxy-in-vpn is set
	require.Empty(t, mixedOf(`{"enable-tun":true}`))
	require.Contains(t, mixedOf(`{"enable-tun":true,"local-proxy-in-vpn":true}`), "127.0.0.1 12334")

	// LAN sharing opens dedicated port with password
	shared := mixedOf(`{"enable-tun":true,"allow-connection-from-lan":true,"lan-sharing-password":"pw"}`)
	require.Len(t, shared, 1)
	for _, m := range shared {
		require.Equal(t, uint16(12338), m.ListenPort)
		require.Len(t, m.Users, 1)
		require.Equal(t, config.ProxyUser, m.Users[0].Username)
		require.Equal(t, "pw", m.Users[0].Password)
	}

	// Proxy mode local port: no password by default; asks password with local-proxy-auth; never asks when set-system-proxy
	defLocal := mixedOf(`{"lan-sharing-password":"pw"}`)
	require.Empty(t, defLocal["127.0.0.1 12334"].Users)

	authLocal := mixedOf(`{"lan-sharing-password":"pw","local-proxy-auth":true}`)
	require.Len(t, authLocal["127.0.0.1 12334"].Users, 1)

	sysProxy := mixedOf(`{"set-system-proxy":true,"lan-sharing-password":"pw","local-proxy-auth":true}`)
	require.True(t, sysProxy["127.0.0.1 12334"].SetSystemProxy)
	require.Empty(t, sysProxy["127.0.0.1 12334"].Users)
	if v6, ok := sysProxy["::1 12334"]; ok {
		require.False(t, v6.SetSystemProxy)
	}

	// Sharing on same port takes over local port
	samePort := mixedOf(`{"allow-connection-from-lan":true,"lan-sharing-port":12334,"lan-sharing-password":"pw"}`)
	require.Len(t, samePort, 1)

	// Port switch off disables mixed port
	require.Empty(t, mixedOf(`{"enable-mixed-port":false}`))

	// Transparent ports are off until explicitly enabled
	builtDef, err := config.BuildConfig(ctx, builderDefaultOptions(), &config.ReadOptions{Content: builderOneProxyProfile})
	require.NoError(t, err)
	for _, inb := range builtDef.Inbounds {
		require.NotContains(t, []string{C.TypeTProxy, C.TypeRedirect, C.TypeDirect}, inb.Type)
	}
}

func TestConfigBuilderKeepTopAndKeepOnlyProxies(t *testing.T) {
	ctx := libbox.BaseContext(nil)
	profileJSON := `{
		"outbounds": [
			{"type":"vless","tag":"p1","server":"1.1.1.1","server_port":443,"uuid":"12345678-1234-1234-1234-123456789abc"},
			{"type":"vless","tag":"p2","detour":"relay §hide§","server":"1.1.1.2","server_port":443,"uuid":"12345678-1234-1234-1234-123456789abc"},
			{"type":"shadowsocks","tag":"relay §hide§","server":"1.1.1.3","server_port":443,"method":"aes-128-gcm","password":"p"},
			{"type":"vless","tag":"p3","server":"1.1.1.4","server_port":443,"uuid":"12345678-1234-1234-1234-123456789abc"}
		],
		"endpoints": [
			{"type":"wireguard","tag":"wg-c","address":["172.16.0.2/32"],"private_key":"aGlkZGlmeS1oaWRkaWZ5LWhpZGRpZnktaGlkZGlmeT0=","peers":[{"address":"2.2.2.2","port":51820,"public_key":"bmXOC+F1FxEMF9dyiK2H5/1SUtzH0JuVo51h2wPfgyo=","allowed_ips":["0.0.0.0/0"]}]},
			{"type":"wireguard","tag":"wg-s","listen_port":51820,"address":["172.16.0.1/32"],"private_key":"aGlkZGlmeS1oaWRkaWZ5LWhpZGRpZnktaGlkZGlmeT0=","peers":[{"address":"2.2.2.3","port":51820,"public_key":"bmXOC+F1FxEMF9dyiK2H5/1SUtzH0JuVo51h2wPfgyo=","allowed_ips":["0.0.0.0/0"]}]}
		]
	}`

	var input option.Options
	require.NoError(t, input.UnmarshalJSONContext(ctx, []byte(profileJSON)))

	require.Equal(t, []string{"p1", "p2", "p3", "wg-c", "wg-s"}, config.UserProxyTags(&input))
	candidates := config.LazyProxyTags(&input)
	require.Equal(t, []string{"p1", "p2", "p3", "wg-c"}, candidates)
	require.Equal(t, map[string]bool{"p2": true}, config.ChosenProxies(&input, []string{"p2", "nope"}))

	// ApplyKeepTop with chain hop must mark managed proxies lazy and never chain hops
	opts := builderDefaultOptions()
	opts.KeepTop = 2
	opts.ChainStatus = config.ChainStatusExtraSecurity
	opts.ExtraSecurity.Mode = config.ChainModeWarpAuto
	built, err := config.BuildConfig(ctx, opts, &config.ReadOptions{Options: &input})
	require.NoError(t, err)
	managed := config.ApplyKeepTop(built, opts, candidates)
	require.Equal(t, 4, managed)
	require.NotNil(t, built.Experimental.Monitoring.KeepTop)
	require.Equal(t, 2, built.Experimental.Monitoring.KeepTop.Count)
	for _, ep := range built.Endpoints {
		if ep.Type == C.TypeWARP {
			require.False(t, ep.Lazy, "chain hop must never be lazy")
		}
		if ep.Tag == "wg-c" {
			require.True(t, ep.Lazy, "client wireguard endpoint must be lazy")
		}
	}
	require.NoError(t, libbox.CheckConfigOptions(built))

	// KeepTop off when count >= managed proxies
	optsAll := builderDefaultOptions()
	optsAll.KeepTop = 10
	builtAll, err := config.BuildConfig(ctx, optsAll, &config.ReadOptions{Options: &input})
	require.NoError(t, err)
	require.Equal(t, 0, config.ApplyKeepTop(builtAll, optsAll, candidates))
	require.Nil(t, builtAll.Experimental.Monitoring.KeepTop)

	// KeepOnlyProxies drops non-chosen proxies while keeping detour chain and hidden nodes
	var pruned option.Options
	require.NoError(t, pruned.UnmarshalJSONContext(ctx, []byte(profileJSON)))
	dropped := config.KeepOnlyProxies(ctx, &pruned, map[string]bool{"p2": true})
	require.Equal(t, 4, dropped)
	var tags []string
	for _, ob := range pruned.Outbounds {
		tags = append(tags, ob.Tag)
	}
	require.Equal(t, []string{"p2", "relay §hide§"}, tags)
	require.Empty(t, pruned.Endpoints)
}

func TestConfigBuilderWarpAutoAndOwnServer(t *testing.T) {
	ctx := libbox.BaseContext(nil)

	// Self-hosted WireGuard with domain peer stays WireGuard (not converted to WARP scanner)
	ownServer := `{"endpoints":[{"type":"wireguard","tag":"own","address":["10.0.0.2/32"],"private_key":"aGlkZGlmeS1oaWRkaWZ5LWhpZGRpZnktaGlkZGlmeT0=","peers":[{"address":"vpn.example.com","port":51820,"public_key":"AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=","allowed_ips":["0.0.0.0/0"]}]}]}`
	builtOwn, err := config.BuildConfig(ctx, builderDefaultOptions(), &config.ReadOptions{Content: ownServer})
	require.NoError(t, err)
	require.NoError(t, libbox.CheckConfigOptions(builtOwn))
	require.Equal(t, C.TypeWireGuard, builtOwn.Endpoints[0].Type)

	// WARP auto4 endpoint with MTU < 1280 converts to warp endpoint with IPv4 CIDRs and MTU >= 1280
	warpAuto := `{"endpoints":[{"type":"wireguard","tag":"w1","address":["172.16.0.2/32"],"private_key":"aGlkZGlmeS1oaWRkaWZ5LWhpZGRpZnktaGlkZGlmeT0=","mtu":1200,"peers":[{"address":"auto4","port":2408,"public_key":"bmXOC+F1FxEMF9dyiK2H5/1SUtzH0JuVo51h2wPfgyo=","allowed_ips":["0.0.0.0/0"]}]}]}`
	builtWarp, err := config.BuildConfig(ctx, builderDefaultOptions(), &config.ReadOptions{Content: warpAuto})
	require.NoError(t, err)
	require.NoError(t, libbox.CheckConfigOptions(builtWarp))
	require.Equal(t, C.TypeWARP, builtWarp.Endpoints[0].Type)
	wopts := builtWarp.Endpoints[0].Options.(*option.WARPEndpointOptions)
	require.NotNil(t, wopts.Scanner)
	require.True(t, wopts.Scanner.Enabled)
	require.Equal(t, uint32(1280), wopts.MTU)
	require.NotEmpty(t, wopts.Scanner.CIDRs)
	for _, p := range wopts.Scanner.CIDRs {
		require.True(t, p.Addr().Is4())
	}
}

func TestConfigBuilderProxyDetailsSystemProxyAndStableTags(t *testing.T) {
	ctx := libbox.BaseContext(nil)
	links := "vless://12345678-1234-1234-1234-123456789abc@example.com:443?security=reality&pbk=AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA&sni=example.com&type=xhttp&path=%2Fxh#Alpha\n" +
		"trojan://pass@example.com:443?security=tls&sni=example.com&type=ws&path=%2Fws#Beta\n"
	parsed, err := config.ParseConfig(ctx, &config.ReadOptions{Content: links}, false, config.DefaultHiddifyOptions(), false)
	require.NoError(t, err)

	details := config.ProxyDetails(parsed)
	require.Equal(t, "XHTTP · REALITY", details["Alpha § 0"])
	require.Equal(t, "WS · TLS", details["Beta § 1"])

	// StableProxyTags keeps tags across reorder
	firstItems, renamed, err := config.StableProxyTags(ctx, parsed, nil)
	require.NoError(t, err)
	require.Equal(t, 0, renamed)
	require.Len(t, firstItems, 2)

	reorderedLinks := "trojan://pass@example.com:443?security=tls&sni=example.com&type=ws&path=%2Fws#Beta\n" +
		"vless://12345678-1234-1234-1234-123456789abc@example.com:443?security=reality&pbk=AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA&sni=example.com&type=xhttp&path=%2Fxh#Alpha\n"
	parsed2, err := config.ParseConfig(ctx, &config.ReadOptions{Content: reorderedLinks}, false, config.DefaultHiddifyOptions(), false)
	require.NoError(t, err)
	_, renamed2, err := config.StableProxyTags(ctx, parsed2, firstItems)
	require.NoError(t, err)
	require.Equal(t, 2, renamed2)
	var tags2 []string
	for _, ob := range parsed2.Outbounds {
		tags2 = append(tags2, ob.Tag)
	}
	require.True(t, slices.Contains(tags2, "Alpha § 0"))
	require.True(t, slices.Contains(tags2, "Beta § 1"))

	// SystemProxyOf / TakeSystemProxy
	opts := builderDefaultOptions()
	opts.SetSystemProxy = true
	built, err := config.BuildConfig(ctx, opts, &config.ReadOptions{Content: builderOneProxyProfile})
	require.NoError(t, err)
	target := config.SystemProxyOf(built)
	require.NotNil(t, target)
	require.Equal(t, "127.0.0.1:12334", target.Address)
	require.True(t, target.SupportSOCKS)
	taken := config.TakeSystemProxy(built)
	require.Equal(t, target, taken)
	require.Nil(t, config.SystemProxyOf(built))

	// RouterMode error mapping on non-Linux
	if runtime.GOOS != "linux" {
		ropts := builderDefaultOptions()
		ropts.RouterMode = true
		_, err := config.BuildConfig(ctx, ropts, &config.ReadOptions{Content: builderOneProxyProfile})
		require.ErrorIs(t, err, config.ErrRouterModeUnsupported)
	}
}

func TestConfigBuilderConcurrentMainDetourIsolation(t *testing.T) {
	ctx := libbox.BaseContext(nil)
	var wg sync.WaitGroup
	errs := make(chan error, 16)
	for i := 0; i < 8; i++ {
		wg.Add(2)
		go func() {
			defer wg.Done()
			opts := builderDefaultOptions()
			opts.ChainStatus = config.ChainStatusExtraSecurity
			opts.ExtraSecurity.Mode = config.ChainModeWarp
			built, err := config.BuildConfig(ctx, opts, &config.ReadOptions{Content: builderChainProfile})
			if err != nil {
				errs <- err
				return
			}
			want := config.ChainHopTag(config.ChainStatusExtraSecurity, config.ChainModeWarp)
			if built.Route.Final != want {
				errs <- fmt.Errorf("extra_security final = %q, want %q", built.Route.Final, want)
			}
		}()
		go func() {
			defer wg.Done()
			built, err := config.BuildConfig(ctx, builderDefaultOptions(), &config.ReadOptions{Content: builderChainProfile})
			if err != nil {
				errs <- err
				return
			}
			if built.Route.Final != config.OutboundSelectTag {
				errs <- fmt.Errorf("plain final = %q, want %q", built.Route.Final, config.OutboundSelectTag)
			}
		}()
	}
	wg.Wait()
	close(errs)
	for err := range errs {
		require.NoError(t, err)
	}
}

func TestRustCoreRSBuildCLISmoke(t *testing.T) {
	bin := os.Getenv("HIDDIFY_CORE_RS_BIN")
	if bin == "" {
		cand := filepath.Join("..", "rust", "target", "release", "hiddify-core-rs")
		if runtime.GOOS == "windows" {
			cand += ".exe"
		}
		if _, err := os.Stat(cand); err == nil {
			bin = cand
		}
	}
	if bin == "" {
		t.Skip("hiddify-core-rs binary not built")
	}

	tmp := t.TempDir()
	inPath := filepath.Join(tmp, "profile.txt")
	outPath := filepath.Join(tmp, "out.json")
	require.NoError(t, os.WriteFile(inPath, []byte("vless://12345678-1234-1234-1234-123456789abc@example.com:443?security=tls&sni=example.com&type=ws&path=%2Fws#TestNode\n"), 0o644))

	cmd := exec.Command(bin, "build", "-c", inPath, "-o", outPath, "--in-proxy-port", "12444")
	out, err := cmd.CombinedOutput()
	require.NoError(t, err, "hiddify-core-rs build failed: %s", string(out))

	builtBytes, err := os.ReadFile(outPath)
	require.NoError(t, err)
	var parsed option.Options
	ctx := libbox.BaseContext(nil)
	require.NoError(t, parsed.UnmarshalJSONContext(ctx, builtBytes))
	require.NoError(t, libbox.CheckConfigOptions(&parsed))

	// Sanity check rustbridge.DropAutoRedirect round-trip
	tunDoc := []byte(`{"inbounds":[{"type":"tun","tag":"tun-in","auto_route":true,"auto_redirect":true}]}`)
	dropped, err := rustbridge.DropAutoRedirect(tunDoc)
	require.NoError(t, err)
	require.NotContains(t, string(dropped), "auto_redirect")
}
