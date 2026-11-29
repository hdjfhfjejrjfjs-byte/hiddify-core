package config

import "github.com/hiddify/hiddify-core/internal/rustbridge"

// hostHasIPv4 reports whether any interface has a usable IPv4 address outside the TUN range
// (`172.19.0.0/28`), via `hiddify-service-ctl::host_net::host_has_ipv4`.
// IPv6-only option adaptation and public resolver IPv6 mapping live in Rust (`hiddify-config-conv::builder`).
var hostHasIPv4 = rustbridge.HostHasIPv4
