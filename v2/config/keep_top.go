package config

import (
	"context"
	"encoding/json"

	"github.com/hiddify/hiddify-core/internal/rustbridge"
	"github.com/sagernet/sing-box/option"
)

// KeepTopAnswering is the keep-top that keeps every proxy answering its first ping and stops
// the ones that do not. Implementation lives in Rust (`hiddify-config-conv::builder::keep_top`).
const KeepTopAnswering = -2

func inspectKeepTop(input *option.Options, chosen []string) *rustbridge.KeepTopInspection {
	if input == nil {
		return &rustbridge.KeepTopInspection{}
	}
	ctx := ensureSingboxContext(context.Background())
	raw, err := input.MarshalJSONContext(ctx)
	if err != nil {
		return &rustbridge.KeepTopInspection{}
	}
	res, err := rustbridge.KeepTopInspect(raw, chosen)
	if err != nil || res == nil {
		return &rustbridge.KeepTopInspection{}
	}
	return res
}

// UserProxyTags are the proxies of the profile that end up in the select group.
func UserProxyTags(input *option.Options) []string {
	return inspectKeepTop(input, nil).UserTags
}

// LazyProxyTags are the proxies of the profile that keep top manages.
func LazyProxyTags(input *option.Options) []string {
	return inspectKeepTop(input, nil).LazyTags
}

// ChosenProxies are the tags of chosen that are the profile's proxies (UserProxyTags), to keep.
func ChosenProxies(input *option.Options, chosen []string) map[string]bool {
	keep := make(map[string]bool)
	for _, tag := range inspectKeepTop(input, chosen).ChosenTags {
		keep[tag] = true
	}
	return keep
}

// ApplyKeepTop turns keep top on in a built config via Rust (`hiddify-config-conv::builder::keep_top`).
func ApplyKeepTop(options *option.Options, hopt *HiddifyOptions, candidates []string) int {
	if options == nil || hopt == nil {
		return 0
	}
	ctx := ensureSingboxContext(context.Background())
	raw, err := options.MarshalJSONContext(ctx)
	if err != nil {
		return 0
	}
	optJSON, err := json.Marshal(hopt)
	if err != nil {
		return 0
	}
	updated, managed, err := rustbridge.ApplyKeepTop(raw, optJSON, candidates)
	if err != nil || managed == 0 {
		return 0
	}
	var parsed option.Options
	if err := parsed.UnmarshalJSONContext(ctx, updated); err != nil {
		return 0
	}
	*options = parsed
	return managed
}

// KeepOnlyProxies drops profile proxies not in keep (preserving detour chains) via Rust.
func KeepOnlyProxies(ctx context.Context, input *option.Options, keep map[string]bool) int {
	if input == nil {
		return 0
	}
	ctx = ensureSingboxContext(ctx)
	raw, err := input.MarshalJSONContext(ctx)
	if err != nil {
		return 0
	}
	keepList := make([]string, 0, len(keep))
	for tag, ok := range keep {
		if ok {
			keepList = append(keepList, tag)
		}
	}
	updated, dropped, err := rustbridge.KeepOnlyProxies(raw, keepList)
	if err != nil {
		return 0
	}
	var parsed option.Options
	if err := parsed.UnmarshalJSONContext(ctx, updated); err != nil {
		return 0
	}
	*input = parsed
	return dropped
}
