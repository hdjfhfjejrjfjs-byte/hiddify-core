package tests

import (
	"testing"

	"github.com/hiddify/hiddify-core/internal/rustbridge"
	"github.com/hiddify/hiddify-core/v2/config"
	"github.com/sagernet/sing-box/experimental/libbox"
	"github.com/stretchr/testify/require"
)

func TestRustBridgeEndToEndEquivalence(t *testing.T) {
	ctx := libbox.BaseContext(nil)

	// 1. Clash YAML (with AmneziaWG + duplicate proxy names) -> Sing-box Options
	clashYAML := `
proxies:
  - name: "NodeA"
    type: vless
    server: edge1.example.com
    port: 443
    uuid: 12345678-abcd-abcd-abcd-123456789abc
    tls: true
    servername: sni.example.com
    network: ws
    ws-opts:
      path: /ws
  - name: "NodeA"
    type: wireguard
    server: 162.159.192.1
    port: 2408
    ip: 172.16.0.2
    private-key: aGlkZGlmeS1oaWRkaWZ5LWhpZGRpZnktaGlkZGlmeT0=
    public-key: bmXOC+F1FxEMF9dyiK2H5/1SUtzH0JuVo51h2wPfgyo=
    mtu: 1280
    udp: true
    amnezia-wg-option:
      jc: 4
      jmin: 40
      jmax: 70
proxy-groups:
  - name: "Auto"
    type: select
    proxies:
      - "NodeA"
      - "NodeA"
`
	opts, err := config.ParseConfig(ctx, &config.ReadOptions{Content: clashYAML}, false, config.DefaultHiddifyOptions(), false)
	require.NoError(t, err)
	require.NotEmpty(t, opts.Outbounds)
	require.NotEmpty(t, opts.Endpoints)
	require.Equal(t, "awg", opts.Endpoints[0].Type)
	require.Equal(t, "NodeA § 2", opts.Endpoints[0].Tag)

	// 2. Xray JSON -> Share Links -> Sing-box Options, and Share Links -> Xray JSON
	xrayJSON := `{
		"outbounds": [
			{
				"protocol": "vless",
				"tag": "XrayNode",
				"settings": {
					"vnext": [{
						"address": "xray.example.com",
						"port": 443,
						"users": [{"id": "12345678-abcd-abcd-abcd-123456789abc", "encryption": "none"}]
					}]
				},
				"streamSettings": {
					"network": "ws",
					"security": "tls",
					"tlsSettings": {"serverName": "xray.example.com"},
					"wsSettings": {"path": "/vless"}
				}
			}
		]
	}`
	xrayOpts, err := config.ParseConfig(ctx, &config.ReadOptions{Content: xrayJSON}, false, config.DefaultHiddifyOptions(), false)
	require.NoError(t, err)
	require.Len(t, xrayOpts.Outbounds, 1)
	require.Contains(t, xrayOpts.Outbounds[0].Tag, "XrayNode")

	xrayBack, err := rustbridge.ShareLinksToXrayJSON("vless://12345678-abcd-abcd-abcd-123456789abc@xray.example.com:443?security=tls&sni=xray.example.com&type=ws&path=%2Fvless#XrayNode")
	require.NoError(t, err)
	require.Contains(t, string(xrayBack), `"protocol": "vless"`)
	require.Contains(t, string(xrayBack), `"tag": "XrayNode"`)

	// 3. SanitizeConfigJSON & RandomWarpEndpoint
	sanitized := config.SanitizeConfigJSON([]byte(`{"server":"secret.example.com","server_port":443,"listen":"127.0.0.1","password":"secret"}`))
	require.Contains(t, string(sanitized), `"server": "<redacted>"`)
	require.Contains(t, string(sanitized), `"password": "<redacted>"`)
	require.Contains(t, string(sanitized), `"server_port": 443`)
	require.Contains(t, string(sanitized), `"listen": "127.0.0.1"`)

	ep, err := rustbridge.RandomWarpEndpoint(true, false)
	require.NoError(t, err)
	require.True(t, ep.Addr().Is4())
	require.NotZero(t, ep.Port())

	// 4. Share links (VLESS + WARP + chain) -> Sing-box Options via Rust ray2sing
	shareLinks := "vless://12345678-abcd-abcd-abcd-123456789abc@edge.example.com:443?security=reality&amp;sni=sni.example.com&amp;pbk=AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA&amp;sid=1a2b&amp;type=xhttp&amp;path=%2Fxh&amp;ipv6=1#VlessXhttp\nwarp://mywarp@auto?mode=auto&ifpm=dns-google#WarpAuto"
	linkOpts, err := config.ParseConfig(ctx, &config.ReadOptions{Content: shareLinks}, false, config.DefaultHiddifyOptions(), false)
	require.NoError(t, err)
	require.Len(t, linkOpts.Outbounds, 1)
	require.Equal(t, "vless", linkOpts.Outbounds[0].Type)
	require.Equal(t, "VlessXhttp § 0", linkOpts.Outbounds[0].Tag)
	require.Len(t, linkOpts.Endpoints, 1)
	require.Equal(t, "warp", linkOpts.Endpoints[0].Type)
	require.NotNil(t, linkOpts.Experimental)
	require.True(t, linkOpts.Experimental.Monitoring.IPv6Declared["VlessXhttp § 0"])

	// 5. Sing-box JSON legacy WireGuard migration + duplicate tag numbering via Rust normalize_singbox
	legacyWG := `{"outbounds":[
		{"type":"wireguard","tag":"Dup","server":"162.159.192.1","server_port":2408,"local_address":"172.16.0.2/32","private_key":"aGlkZGlmeS1oaWRkaWZ5LWhpZGRpZnktaGlkZGlmeT0=","peer_public_key":"bmXOC+F1FxEMF9dyiK2H5/1SUtzH0JuVo51h2wPfgyo=","jc":4,"jmin":40,"jmax":70},
		{"type":"shadowsocks","tag":"Dup","server":"1.2.3.4","server_port":443,"method":"aes-128-gcm","password":"p","detour":"Dup"}
	]}`
	normOpts, err := config.ParseConfig(ctx, &config.ReadOptions{Content: legacyWG}, false, config.DefaultHiddifyOptions(), false)
	require.NoError(t, err)
	require.Len(t, normOpts.Endpoints, 1)
	require.Equal(t, "awg", normOpts.Endpoints[0].Type)
	require.Equal(t, "Dup", normOpts.Endpoints[0].Tag)
	require.Len(t, normOpts.Outbounds, 1)
	require.Equal(t, "Dup § 2", normOpts.Outbounds[0].Tag)

	// 6. Commented Sing-box JSON (#, //, /* ... */) parsed in a single ParseProfile FFI call
	commentedJSON := `#profile-title: sample
	// leading comment
	{
		/* block comment */
		"outbounds": [
			{"type":"shadowsocks","tag":"Commented","server":"1.2.3.4","server_port":443,"method":"aes-128-gcm","password":"p"}
		]
	}`
	commentedOpts, err := config.ParseConfig(ctx, &config.ReadOptions{Content: commentedJSON}, false, config.DefaultHiddifyOptions(), false)
	require.NoError(t, err)
	require.Len(t, commentedOpts.Outbounds, 1)
	require.Equal(t, "Commented", commentedOpts.Outbounds[0].Tag)

	// 7. Empty Clash YAML returns terminal [ClashParser] error; invalid text returns unable to determine config format
	_, err = config.ParseConfig(ctx, &config.ReadOptions{Content: "proxies: []\n"}, false, config.DefaultHiddifyOptions(), false)
	require.ErrorContains(t, err, "[ClashParser] no outbounds found")

	_, err = config.ParseConfig(ctx, &config.ReadOptions{Content: "not a valid config @@@"}, false, config.DefaultHiddifyOptions(), false)
	require.ErrorContains(t, err, "unable to determine config format")

	// 8. Host IPv4 probe via Rust host_net
	_ = rustbridge.HostHasIPv4()
}
