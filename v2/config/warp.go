package config

import (
	"github.com/hiddify/hiddify-core/internal/rustbridge"
	C "github.com/sagernet/sing-box/constant"
	"github.com/sagernet/sing-box/experimental/libbox"
	T "github.com/sagernet/sing-box/option"
	SJ "github.com/sagernet/sing/common/json"
	"github.com/sagernet/wireguard-go/hiddify"
)

type SingboxConfig struct {
	Type          string   `json:"type"`
	Tag           string   `json:"tag"`
	Server        string   `json:"server"`
	ServerPort    int      `json:"server_port"`
	LocalAddress  []string `json:"local_address"`
	PrivateKey    string   `json:"private_key"`
	PeerPublicKey string   `json:"peer_public_key"`
	Reserved      []int    `json:"reserved"`
	MTU           int      `json:"mtu"`
}

func GenerateWarpSingbox(wgConfig WarpWireguardConfig, host string, port uint16, noise *hiddify.NoiseOptions) (*T.Endpoint, error) {
	raw, err := rustbridge.GenerateWarpSingboxJSON(rustbridge.WarpWireguardData{
		PrivateKey:       wgConfig.PrivateKey,
		LocalAddressIPv4: wgConfig.LocalAddressIPv4,
		LocalAddressIPv6: wgConfig.LocalAddressIPv6,
		PeerPublicKey:    wgConfig.PeerPublicKey,
		ClientID:         wgConfig.ClientID,
	}, host, port, noise)
	if err != nil {
		return nil, err
	}
	ep, err := SJ.UnmarshalExtendedContext[T.Endpoint](libbox.BaseContext(nil), raw)
	if err != nil {
		return nil, err
	}
	if noise != nil {
		if opts, ok := ep.Options.(*T.WireGuardEndpointOptions); ok {
			opts.Noise = *noise
		}
	}
	return &ep, nil
}

func GenerateWarpInfo(license string, oldAccountId string, oldAccessToken string) (*WarpAccount, string, *WarpWireguardConfig, error) {
	accountID, accessToken, logStr, cfg, err := rustbridge.GenerateWarpInfo(license, oldAccountId, oldAccessToken)
	if err != nil {
		return nil, "Error!", nil, err
	}
	acct := &WarpAccount{
		AccountID:   accountID,
		AccessToken: accessToken,
	}
	wgCfg := &WarpWireguardConfig{
		PrivateKey:       cfg.PrivateKey,
		LocalAddressIPv4: cfg.LocalAddressIPv4,
		LocalAddressIPv6: cfg.LocalAddressIPv6,
		PeerPublicKey:    cfg.PeerPublicKey,
		ClientID:         cfg.ClientID,
	}
	return acct, logStr, wgCfg, nil
}

func GenerateWarpSingboxNew(uniqueIdentifier string, noise *hiddify.NoiseOptions) (*T.Endpoint, error) {
	out := T.Endpoint{
		Type: C.TypeWARP,
		Tag:  "WARP",
		Options: &T.WARPEndpointOptions{
			UniqueIdentifier: uniqueIdentifier,
			Profile: T.WARPProfile{
				Detour: OutboundSelectTag,
			},
			Noise: *noise,
			MTU:   1280,
		},
	}
	return &out, nil
}
