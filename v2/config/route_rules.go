package config

import (
	"fmt"

	"google.golang.org/protobuf/encoding/protojson"
)

// RouteRuleOptions is the app's rule list ("route-rule"), sent as the proto3 JSON of RouteRule.
// Rule translation into sing-box route/DNS rules and rule-sets lives in Rust (`hiddify-config-conv::builder::route`).
type RouteRuleOptions struct {
	*RouteRule
}

func (r *RouteRuleOptions) UnmarshalJSON(content []byte) error {
	routeRule := &RouteRule{}
	if err := (protojson.UnmarshalOptions{DiscardUnknown: true}).Unmarshal(content, routeRule); err != nil {
		return fmt.Errorf("route-rule: %w", err)
	}
	r.RouteRule = routeRule
	return nil
}

func (r RouteRuleOptions) MarshalJSON() ([]byte, error) {
	if r.RouteRule == nil {
		return []byte("null"), nil
	}
	return protojson.Marshal(r.RouteRule)
}
