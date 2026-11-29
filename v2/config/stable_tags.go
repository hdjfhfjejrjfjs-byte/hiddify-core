package config

import (
	"context"

	"github.com/hiddify/hiddify-core/internal/rustbridge"
	"github.com/sagernet/sing-box/option"
)

// Stable tags across profile updates, backed by `hiddify-config-conv` (Rust).
//
// The share links of a profile are numbered by their position ("name § 59"). A subscription
// update that adds, removes or reorders a link renumbers every link after it, so every proxy
// looked changed: the hot reload replaced them all, their pings went back to cached, and the
// whole list was tested again, which also made keep top pick anew. StableProxyTags gives a proxy
// of the new profile the tag it had in the previous one when its options are the same (the tag
// and the detour aside, the detour being the previous link of a chain, renamed with it), so the
// hot reload keeps its instance and its ping. A new proxy whose tag an old one took gets a free
// number. References follow the renaming: detours, group members, route and selector targets.

// ProxyItem is a proxy of a profile: its tag and its fingerprint, a hash of its options but the
// tag and the detour. Keep top keeps its pick by the same fingerprint.
type ProxyItem = rustbridge.ProxyItem

// Fingerprints are the items by tag, as keep top keeps them.
func Fingerprints(items []ProxyItem) map[string]string {
	fingerprints := make(map[string]string, len(items))
	for _, item := range items {
		fingerprints[item.Tag] = item.Fingerprint
	}
	return fingerprints
}

// ProxyItems are the profile's proxies in tree, the profile's options as a JSON tree.
func ProxyItems(tree map[string]any) []ProxyItem {
	return rustbridge.ProxyItemsFromJSON(tree)
}

// StableProxyTags renames the profile's proxies in input to the tags they had in previous (the
// ProxyItems of the profile as last built, nil the first time), when their options are the same.
// It returns input's proxies with their tags as they are now, for the next time, and how many
// were renamed.
func StableProxyTags(ctx context.Context, input *option.Options, previous []ProxyItem) ([]ProxyItem, int, error) {
	if input == nil {
		return nil, 0, nil
	}
	ctx = ensureSingboxContext(ctx)
	raw, err := input.MarshalJSONContext(ctx)
	if err != nil {
		return nil, 0, err
	}
	updated, items, renamed, err := rustbridge.StableProxyTags(raw, previous)
	if err != nil {
		return nil, 0, err
	}
	if len(updated) == 0 {
		return items, 0, nil
	}
	var options option.Options
	if err := options.UnmarshalJSONContext(ctx, updated); err != nil {
		return nil, 0, err
	}
	*input = options
	return items, renamed, nil
}
