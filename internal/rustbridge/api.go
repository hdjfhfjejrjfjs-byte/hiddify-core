package rustbridge

import (
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"net/netip"
	"os"
	"strings"
)

type baseEnvelope struct {
	OK    bool   `json:"ok"`
	Error string `json:"error"`
}

func invokeJSON[T any](op string, req any, out *T) error {
	var reqBytes []byte
	var err error
	switch v := req.(type) {
	case nil:
		reqBytes = []byte("{}")
	case []byte:
		reqBytes = v
	case string:
		reqBytes = []byte(v)
	default:
		reqBytes, err = json.Marshal(v)
		if err != nil {
			return err
		}
	}
	respBytes, err := rawCall(op, reqBytes)
	if err != nil {
		return err
	}
	var env baseEnvelope
	if err := json.Unmarshal(respBytes, &env); err != nil {
		return fmt.Errorf("rustbridge: invalid JSON response from %q: %w", op, err)
	}
	if !env.OK {
		if strings.HasPrefix(env.Error, "not_found:") {
			return fmt.Errorf("%w: %s", os.ErrNotExist, strings.TrimSpace(strings.TrimPrefix(env.Error, "not_found:")))
		}
		return errors.New(env.Error)
	}
	if out != nil {
		if err := json.Unmarshal(respBytes, out); err != nil {
			return fmt.Errorf("rustbridge: decode payload from %q: %w", op, err)
		}
	}
	return nil
}

// ============================================================================
// Subsystem 1: Config Converters (Xray, Clash, YAML)
// ============================================================================

func XrayJSONShareLinks(structured any) (string, bool) {
	raw, err := json.Marshal(structured)
	if err != nil {
		return "", false
	}
	var resp struct {
		Matched bool   `json:"matched"`
		Links   string `json:"links"`
	}
	if err := invokeJSON("xray_to_links", raw, &resp); err != nil {
		return "", false
	}
	return resp.Links, resp.Matched
}

func ShareLinksToXrayJSON(text string) ([]byte, error) {
	var resp struct {
		XrayJSON string `json:"xray_json"`
	}
	if err := invokeJSON("links_to_xray", []byte(text), &resp); err != nil {
		return nil, err
	}
	return []byte(resp.XrayJSON), nil
}

func ParseYAMLConfig(content []byte) (any, bool) {
	var resp struct {
		IsYAML bool `json:"is_yaml"`
		JSON   any  `json:"json"`
	}
	if err := invokeJSON("parse_yaml", content, &resp); err != nil || !resp.IsYAML {
		return nil, false
	}
	return resp.JSON, true
}

func ClashYAMLToSingboxJSON(content []byte) ([]byte, bool, error) {
	var resp struct {
		IsClash    bool   `json:"is_clash"`
		SingboxB64 string `json:"singbox_b64"`
		Error      string `json:"error"`
	}
	if err := invokeJSON("clash_to_singbox", content, &resp); err != nil {
		return nil, false, err
	}
	if !resp.IsClash {
		return nil, false, nil
	}
	if resp.Error != "" {
		return nil, true, errors.New(resp.Error)
	}
	decoded, err := base64.StdEncoding.DecodeString(resp.SingboxB64)
	if err != nil {
		return nil, true, err
	}
	return decoded, true, nil
}

func RayToSingboxJSON(content string, useXrayWhenPossible bool) ([]byte, error) {
	var resp struct {
		SingboxB64 string `json:"singbox_b64"`
	}
	if err := invokeJSON("ray_to_singbox", map[string]any{
		"content":                content,
		"use_xray_when_possible": useXrayWhenPossible,
	}, &resp); err != nil {
		return nil, err
	}
	return base64.StdEncoding.DecodeString(resp.SingboxB64)
}

func XrayJSONToSingboxJSON(structured any, useXrayWhenPossible bool) ([]byte, bool, error) {
	var resp struct {
		Matched    bool   `json:"matched"`
		SingboxB64 string `json:"singbox_b64"`
		Error      string `json:"error"`
	}
	if err := invokeJSON("xray_to_singbox", map[string]any{
		"structured":             structured,
		"use_xray_when_possible": useXrayWhenPossible,
	}, &resp); err != nil {
		return nil, false, err
	}
	if !resp.Matched {
		return nil, false, nil
	}
	if resp.Error != "" {
		return nil, true, errors.New(resp.Error)
	}
	decoded, err := base64.StdEncoding.DecodeString(resp.SingboxB64)
	if err != nil {
		return nil, true, err
	}
	return decoded, true, nil
}

func NormalizeSingboxJSON(structured any, fullConfig bool) ([]byte, error) {
	var resp struct {
		SingboxB64 string `json:"singbox_b64"`
	}
	if err := invokeJSON("normalize_singbox", map[string]any{
		"structured":  structured,
		"full_config": fullConfig,
	}, &resp); err != nil {
		return nil, err
	}
	return base64.StdEncoding.DecodeString(resp.SingboxB64)
}

type ProxyItem struct {
	Tag         string `json:"Tag"`
	Fingerprint string `json:"Fingerprint"`
}

func StableProxyTags(configJSON []byte, previous []ProxyItem) (updated []byte, items []ProxyItem, renamed int, err error) {
	if previous == nil {
		previous = []ProxyItem{}
	}
	var resp struct {
		Changed   bool        `json:"changed"`
		ConfigB64 string      `json:"config_b64"`
		Items     []ProxyItem `json:"items"`
		Renamed   int         `json:"renamed"`
	}
	if err := invokeJSON("stable_proxy_tags", map[string]any{
		"config_b64": base64.StdEncoding.EncodeToString(configJSON),
		"previous":   previous,
	}, &resp); err != nil {
		return nil, nil, 0, err
	}
	if resp.Changed {
		updated, err = base64.StdEncoding.DecodeString(resp.ConfigB64)
		if err != nil {
			return nil, nil, 0, err
		}
	}
	return updated, resp.Items, resp.Renamed, nil
}

func ProxyItemsFromJSON(tree map[string]any) []ProxyItem {
	raw, err := json.Marshal(tree)
	if err != nil {
		return nil
	}
	var resp struct {
		Items []ProxyItem `json:"items"`
	}
	if err := invokeJSON("proxy_items", raw, &resp); err != nil {
		return nil
	}
	return resp.Items
}

type ProfileCandidate struct {
	Parser      string
	SingboxJSON []byte
	Error       string
	Terminal    bool
}

type ProfileParsePlan struct {
	Candidates   []ProfileCandidate
	FatalError   string
	SingboxError string
}

func ParseProfile(content []byte, useXrayWhenPossible, fullConfig bool) (*ProfileParsePlan, error) {
	var resp struct {
		Candidates []struct {
			Parser     string `json:"parser"`
			SingboxB64 string `json:"singbox_b64"`
			Error      string `json:"error"`
			Terminal   bool   `json:"terminal"`
		} `json:"candidates"`
		FatalError   string `json:"fatal_error"`
		SingboxError string `json:"singbox_error"`
	}
	if err := invokeJSON("parse_profile", map[string]any{
		"content_b64":            base64.StdEncoding.EncodeToString(content),
		"use_xray_when_possible": useXrayWhenPossible,
		"full_config":            fullConfig,
	}, &resp); err != nil {
		return nil, err
	}
	plan := &ProfileParsePlan{
		Candidates:   make([]ProfileCandidate, 0, len(resp.Candidates)),
		FatalError:   resp.FatalError,
		SingboxError: resp.SingboxError,
	}
	for _, c := range resp.Candidates {
		var decoded []byte
		if c.SingboxB64 != "" {
			b, err := base64.StdEncoding.DecodeString(c.SingboxB64)
			if err != nil {
				return nil, err
			}
			decoded = b
		}
		plan.Candidates = append(plan.Candidates, ProfileCandidate{
			Parser:      c.Parser,
			SingboxJSON: decoded,
			Error:       c.Error,
			Terminal:    c.Terminal,
		})
	}
	return plan, nil
}

type BuildConfigContext struct {
	OS                    string `json:"os"`
	IsAdmin               bool   `json:"is_admin"`
	HostHasIPv4           bool   `json:"host_has_ipv4"`
	IPv6Supported         bool   `json:"ipv6_supported"`
	AutoRedirectAvailable bool   `json:"auto_redirect_available"`
	SystemTLSEngine       string `json:"system_tls_engine"`
	ClashAPISecret        string `json:"clash_api_secret,omitempty"`
	SkipDNSBlockCheck     bool   `json:"skip_dns_block_check,omitempty"`
}

func BuildConfig(inputSingboxJSON []byte, optionsJSON []byte, ctx BuildConfigContext) (configJSON []byte, warnings []string, err error) {
	var resp struct {
		ConfigB64 string   `json:"config_b64"`
		Warnings  []string `json:"warnings"`
	}
	if err := invokeJSON("build_config", map[string]any{
		"input_b64":    base64.StdEncoding.EncodeToString(inputSingboxJSON),
		"options_json": string(optionsJSON),
		"context":      ctx,
	}, &resp); err != nil {
		return nil, nil, err
	}
	decoded, err := base64.StdEncoding.DecodeString(resp.ConfigB64)
	if err != nil {
		return nil, nil, err
	}
	return decoded, resp.Warnings, nil
}

func PatchWarpParse(configJSON []byte) ([]byte, error) {
	var resp struct {
		ConfigB64 string `json:"config_b64"`
	}
	if err := invokeJSON("patch_warp_parse", map[string]any{
		"config_b64": base64.StdEncoding.EncodeToString(configJSON),
	}, &resp); err != nil {
		return nil, err
	}
	return base64.StdEncoding.DecodeString(resp.ConfigB64)
}

type KeepTopInspection struct {
	UserTags   []string `json:"user_tags"`
	LazyTags   []string `json:"lazy_tags"`
	ChosenTags []string `json:"chosen_tags"`
}

func KeepTopInspect(configJSON []byte, chosen []string) (*KeepTopInspection, error) {
	if chosen == nil {
		chosen = []string{}
	}
	var resp KeepTopInspection
	if err := invokeJSON("keep_top_inspect", map[string]any{
		"config_b64": base64.StdEncoding.EncodeToString(configJSON),
		"chosen":     chosen,
	}, &resp); err != nil {
		return nil, err
	}
	return &resp, nil
}

func KeepOnlyProxies(configJSON []byte, keep []string) (updated []byte, dropped int, err error) {
	if keep == nil {
		keep = []string{}
	}
	var resp struct {
		ConfigB64 string `json:"config_b64"`
		Dropped   int    `json:"dropped"`
	}
	if err := invokeJSON("keep_only_proxies", map[string]any{
		"config_b64": base64.StdEncoding.EncodeToString(configJSON),
		"keep":       keep,
	}, &resp); err != nil {
		return nil, 0, err
	}
	decoded, err := base64.StdEncoding.DecodeString(resp.ConfigB64)
	if err != nil {
		return nil, 0, err
	}
	return decoded, resp.Dropped, nil
}

func ApplyKeepTop(configJSON []byte, optionsJSON []byte, candidates []string) (updated []byte, managed int, err error) {
	if candidates == nil {
		candidates = []string{}
	}
	var resp struct {
		ConfigB64 string `json:"config_b64"`
		Managed   int    `json:"managed"`
	}
	if err := invokeJSON("apply_keep_top", map[string]any{
		"config_b64":   base64.StdEncoding.EncodeToString(configJSON),
		"options_json": string(optionsJSON),
		"candidates":   candidates,
	}, &resp); err != nil {
		return nil, 0, err
	}
	decoded, err := base64.StdEncoding.DecodeString(resp.ConfigB64)
	if err != nil {
		return nil, 0, err
	}
	return decoded, resp.Managed, nil
}

func ProxyDetails(configJSON []byte) (map[string]string, error) {
	var resp struct {
		Details map[string]string `json:"details"`
	}
	if err := invokeJSON("proxy_details", map[string]any{
		"config_b64": base64.StdEncoding.EncodeToString(configJSON),
	}, &resp); err != nil {
		return nil, err
	}
	if resp.Details == nil {
		resp.Details = map[string]string{}
	}
	return resp.Details, nil
}

type SystemProxyInfo struct {
	Found        bool
	Address      string
	SupportSOCKS bool
	UpdatedJSON  []byte
}

func SystemProxyOp(configJSON []byte, take bool) (*SystemProxyInfo, error) {
	var resp struct {
		Found        bool   `json:"found"`
		Address      string `json:"address"`
		SupportSOCKS bool   `json:"support_socks"`
		ConfigB64    string `json:"config_b64"`
	}
	if err := invokeJSON("system_proxy_op", map[string]any{
		"config_b64": base64.StdEncoding.EncodeToString(configJSON),
		"take":       take,
	}, &resp); err != nil {
		return nil, err
	}
	var updated []byte
	if take && resp.ConfigB64 != "" {
		decoded, err := base64.StdEncoding.DecodeString(resp.ConfigB64)
		if err != nil {
			return nil, err
		}
		updated = decoded
	}
	return &SystemProxyInfo{
		Found:        resp.Found,
		Address:      resp.Address,
		SupportSOCKS: resp.SupportSOCKS,
		UpdatedJSON:  updated,
	}, nil
}

func DropAutoRedirect(configJSON []byte) ([]byte, error) {
	var resp struct {
		ConfigB64 string `json:"config_b64"`
	}
	if err := invokeJSON("drop_auto_redirect", map[string]any{
		"config_b64": base64.StdEncoding.EncodeToString(configJSON),
	}, &resp); err != nil {
		return nil, err
	}
	return base64.StdEncoding.DecodeString(resp.ConfigB64)
}

// ============================================================================
// Subsystem 2: Admin BG Service Control, Secrets, Elevation & h2c Client
// ============================================================================

func ServiceControl(action, executable, owner string) (int, string) {
	var resp struct {
		Code    int    `json:"code"`
		Message string `json:"message"`
	}
	err := invokeJSON("service_ctl", map[string]any{
		"action":     action,
		"executable": executable,
		"owner":      owner,
	}, &resp)
	if err != nil {
		return 3, fmt.Sprintf("Error: %v", err)
	}
	return resp.Code, resp.Message
}

func TryDispatchServiceCLI(args []string) (int, bool) {
	var resp struct {
		Handled bool `json:"handled"`
		Code    int  `json:"code"`
	}
	if err := invokeJSON("service_cli", map[string]any{"args": args}, &resp); err != nil {
		return 0, false
	}
	return resp.Code, resp.Handled
}

func EnsureControlSecret(owner string) (string, error) {
	var resp struct {
		Secret string `json:"secret"`
	}
	if err := invokeJSON("ensure_secret", map[string]any{"owner": owner}, &resp); err != nil {
		return "", err
	}
	return resp.Secret, nil
}

func LoadControlSecret() (string, error) {
	var resp struct {
		Secret string `json:"secret"`
	}
	if err := invokeJSON("load_secret", nil, &resp); err != nil {
		return "", err
	}
	return resp.Secret, nil
}

func WriteRunningBinaryStamp(buildID string) error {
	return invokeJSON[struct{}]("write_stamp", map[string]any{"build_id": buildID}, nil)
}

func ReadBinaryStamp() (string, error) {
	var resp struct {
		BuildID string `json:"build_id"`
	}
	if err := invokeJSON("read_stamp", nil, &resp); err != nil {
		return "", err
	}
	return resp.BuildID, nil
}

func SameBuild(expected string) (bool, error) {
	var resp struct {
		Same bool `json:"same"`
	}
	if err := invokeJSON("same_build", map[string]any{"expected": expected}, &resp); err != nil {
		return false, err
	}
	return resp.Same, nil
}

func ConnectFromFile(path string) error {
	return invokeJSON[struct{}]("connect_from_file", map[string]any{"path": path}, nil)
}

func DisconnectAdminBg() error {
	return invokeJSON[struct{}]("disconnect_admin_bg", nil, nil)
}

type AdminBgStartParams struct {
	ConfigContent          string
	ConfigName             string
	SettingsJSON           string
	Resources              map[string][]byte
	IPv6                   bool
	ServerPort             int32
	ServerUsername         string
	ServerPassword         string
	StrictRoute            bool
	EndpointIndependentNat bool
	Stack                  string
	DisableMemoryLimit     bool
	OwnerPID               int32
	ProxyOnly              bool
}

func ActivateAdminBgService(p AdminBgStartParams) error {
	resB64 := make(map[string]string, len(p.Resources))
	for k, v := range p.Resources {
		resB64[k] = base64.StdEncoding.EncodeToString(v)
	}
	return invokeJSON[struct{}]("activate_admin_bg", map[string]any{
		"config_content":           p.ConfigContent,
		"config_name":              p.ConfigName,
		"settings_json":            p.SettingsJSON,
		"resources_b64":            resB64,
		"ipv6":                     p.IPv6,
		"server_port":              p.ServerPort,
		"server_username":          p.ServerUsername,
		"server_password":          p.ServerPassword,
		"strict_route":             p.StrictRoute,
		"endpoint_independent_nat": p.EndpointIndependentNat,
		"stack":                    p.Stack,
		"disable_memory_limit":     p.DisableMemoryLimit,
		"owner_pid":                p.OwnerPID,
		"proxy_only":               p.ProxyOnly,
	}, nil)
}

func DeactivateAdminBgService() error {
	return invokeJSON[struct{}]("deactivate_admin_bg", nil, nil)
}

func ExitAdminBgService() (bool, error) {
	var resp struct {
		Exited bool `json:"exited"`
	}
	if err := invokeJSON("exit_admin_bg", nil, &resp); err != nil {
		return false, err
	}
	return resp.Exited, nil
}

func IsAdmin() bool {
	var resp struct {
		Admin bool `json:"admin"`
	}
	if err := invokeJSON("is_admin", nil, &resp); err != nil {
		return false
	}
	return resp.Admin
}

func TunAllowed() bool {
	var resp struct {
		Allowed bool `json:"allowed"`
	}
	if err := invokeJSON("tun_allowed", nil, &resp); err != nil {
		return false
	}
	return resp.Allowed
}

func ExecuteCmd(exe string, background bool, args ...string) (string, error) {
	var resp struct {
		Output string `json:"output"`
	}
	if args == nil {
		args = []string{}
	}
	err := invokeJSON("execute_cmd", map[string]any{
		"exe":        exe,
		"background": background,
		"args":       args,
	}, &resp)
	return resp.Output, err
}

func RaiseProcessPriority(pid int32) {
	_ = invokeJSON[struct{}]("process_raise_priority", map[string]any{
		"pid": pid,
	}, nil)
}

func ProcessAlive(pid int32) bool {
	var resp struct {
		Alive bool `json:"alive"`
	}
	if err := invokeJSON("process_alive", map[string]any{
		"pid": pid,
	}, &resp); err != nil {
		return false
	}
	return resp.Alive
}

type HostLogEntry struct {
	Level   string `json:"level"`
	Message string `json:"message"`
}

func PrepareRouterHost() ([]HostLogEntry, map[string]string) {
	var resp struct {
		Logs  []HostLogEntry    `json:"logs"`
		Saved map[string]string `json:"saved"`
	}
	if err := invokeJSON("prepare_router_host", nil, &resp); err != nil {
		return nil, nil
	}
	return resp.Logs, resp.Saved
}

func RestoreRouterHost(saved map[string]string) {
	var req any
	if len(saved) > 0 {
		req = map[string]any{"saved": saved}
	}
	_ = invokeJSON[struct{}]("restore_router_host", req, nil)
}

func RestoreSystemProxyDarwin(address string) error {
	return invokeJSON[struct{}]("restore_system_proxy_darwin", map[string]any{
		"address": address,
	}, nil)
}

func RestoreSystemProxy(address string) error {
	return invokeJSON[struct{}]("restore_system_proxy", map[string]any{
		"address": address,
	}, nil)
}

func GenerateCertificatePair() (certPEM []byte, keyPEM []byte, err error) {
	var resp struct {
		CertificateB64 string `json:"certificate_b64"`
		PrivateKeyB64  string `json:"private_key_b64"`
	}
	if err := invokeJSON("cert_generate_pair", nil, &resp); err != nil {
		return nil, nil, err
	}
	certPEM, err = base64.StdEncoding.DecodeString(resp.CertificateB64)
	if err != nil {
		return nil, nil, err
	}
	keyPEM, err = base64.StdEncoding.DecodeString(resp.PrivateKeyB64)
	if err != nil {
		return nil, nil, err
	}
	return certPEM, keyPEM, nil
}

func CertificateHasLoopbackSAN(certPEM []byte) bool {
	var resp struct {
		OkSAN bool `json:"ok_san"`
	}
	if err := invokeJSON("cert_has_loopback_san", map[string]any{
		"cert_b64": base64.StdEncoding.EncodeToString(certPEM),
	}, &resp); err != nil {
		return false
	}
	return resp.OkSAN
}

func GenerateCertificateFile(baseDir, certPath, keyPath string, skipIfExist bool) error {
	return invokeJSON[struct{}]("cert_generate_file", map[string]any{
		"base_dir":      baseDir,
		"cert_path":     certPath,
		"key_path":      keyPath,
		"skip_if_exist": skipIfExist,
	}, nil)
}

type KVEntry struct {
	Name string
	Data []byte
}

func KVGet(baseDir, table, id string) ([]byte, error) {
	var resp struct {
		DataB64 string `json:"data_b64"`
	}
	if err := invokeJSON("kv_get", map[string]any{
		"base_dir": baseDir,
		"table":    table,
		"id":       id,
	}, &resp); err != nil {
		return nil, err
	}
	return base64.StdEncoding.DecodeString(resp.DataB64)
}

func KVAll(baseDir, table string) ([]KVEntry, error) {
	var resp struct {
		Items []struct {
			Name    string `json:"name"`
			DataB64 string `json:"data_b64"`
		} `json:"items"`
	}
	if err := invokeJSON("kv_all", map[string]any{
		"base_dir": baseDir,
		"table":    table,
	}, &resp); err != nil {
		return nil, err
	}
	out := make([]KVEntry, 0, len(resp.Items))
	for _, it := range resp.Items {
		raw, err := base64.StdEncoding.DecodeString(it.DataB64)
		if err != nil {
			return nil, err
		}
		out = append(out, KVEntry{Name: it.Name, Data: raw})
	}
	return out, nil
}

type KVPutItem struct {
	ID   string
	Data []byte
}

func KVPutBatch(baseDir, table string, entries []KVPutItem) error {
	wire := make([]map[string]any, 0, len(entries))
	for _, it := range entries {
		wire = append(wire, map[string]any{
			"id":       it.ID,
			"data_b64": base64.StdEncoding.EncodeToString(it.Data),
		})
	}
	return invokeJSON[struct{}]("kv_put_batch", map[string]any{
		"base_dir": baseDir,
		"table":    table,
		"entries":  wire,
	}, nil)
}

func KVDeleteBatch(baseDir, table string, ids []string) error {
	if ids == nil {
		ids = []string{}
	}
	return invokeJSON[struct{}]("kv_delete_batch", map[string]any{
		"base_dir": baseDir,
		"table":    table,
		"ids":      ids,
	}, nil)
}

type HostInterfaceSummary struct {
	Name string `json:"name"`
	Up   bool   `json:"up"`
	IPv4 int    `json:"ipv4"`
	IPv6 int    `json:"ipv6"`
}

func GetLANIP() (string, error) {
	var resp struct {
		IP string `json:"ip"`
	}
	if err := invokeJSON("get_lan_ip", nil, &resp); err != nil {
		return "127.0.0.1", err
	}
	if resp.IP == "" {
		return "127.0.0.1", nil
	}
	return resp.IP, nil
}

func HostHasIPv4() bool {
	var resp struct {
		HasIPv4 bool `json:"has_ipv4"`
	}
	if err := invokeJSON("host_has_ipv4", nil, &resp); err != nil {
		// Match original fallback: when interfaces cannot be listed, assume IPv4 is present.
		return true
	}
	return resp.HasIPv4
}

func HostInterfacesSummary() []HostInterfaceSummary {
	var resp struct {
		Interfaces []HostInterfaceSummary `json:"interfaces"`
	}
	if err := invokeJSON("host_interfaces_summary", nil, &resp); err != nil {
		return nil
	}
	return resp.Interfaces
}

func ControlDataDir() string {
	var resp struct {
		Dir string `json:"dir"`
	}
	if err := invokeJSON("control_data_dir", nil, &resp); err != nil {
		return ""
	}
	return resp.Dir
}

func RoutedVPNInterface() string {
	var resp struct {
		Interface string `json:"interface"`
	}
	if err := invokeJSON("routed_vpn_interface", nil, &resp); err != nil {
		return ""
	}
	return resp.Interface
}

func WriteResources(directory string, resources map[string][]byte) error {
	resB64 := make(map[string]string, len(resources))
	for k, v := range resources {
		resB64[k] = base64.StdEncoding.EncodeToString(v)
	}
	return invokeJSON[struct{}]("write_resources", map[string]any{
		"directory":     directory,
		"resources_b64": resB64,
	}, nil)
}

// ============================================================================
// Subsystem 3: Cloudflare WARP Provisioning & Endpoint Randomizer
// ============================================================================

type WarpWireguardData struct {
	PrivateKey       string `json:"private-key,omitempty"`
	LocalAddressIPv4 string `json:"local-address-ipv4,omitempty"`
	LocalAddressIPv6 string `json:"local-address-ipv6,omitempty"`
	PeerPublicKey    string `json:"peer-public-key,omitempty"`
	ClientID         string `json:"client-id,omitempty"`
}

func GenerateWarpInfo(license, oldAccountID, oldAccessToken string) (accountID, accessToken, logStr string, cfg WarpWireguardData, err error) {
	var resp struct {
		AccountID   string            `json:"account_id"`
		AccessToken string            `json:"access_token"`
		Log         string            `json:"log"`
		Config      WarpWireguardData `json:"config"`
	}
	err = invokeJSON("warp_info", map[string]any{
		"license":          license,
		"old_account_id":   oldAccountID,
		"old_access_token": oldAccessToken,
	}, &resp)
	return resp.AccountID, resp.AccessToken, resp.Log, resp.Config, err
}

func GenerateWarpAccountJSON(licenseKey, accountID, accessToken string) (string, error) {
	var resp struct {
		JSON string `json:"json"`
	}
	err := invokeJSON("warp_account_json", map[string]any{
		"license":      licenseKey,
		"account_id":   accountID,
		"access_token": accessToken,
	}, &resp)
	return resp.JSON, err
}

func GenerateWarpSingboxJSON(cfg WarpWireguardData, host string, port uint16, noise any) ([]byte, error) {
	var resp struct {
		JSON string `json:"json"`
	}
	err := invokeJSON("warp_singbox_json", map[string]any{
		"config": cfg,
		"host":   host,
		"port":   port,
		"noise":  noise,
	}, &resp)
	if err != nil {
		return nil, err
	}
	return []byte(resp.JSON), nil
}

func RandomWarpEndpoint(v4, v6 bool) (netip.AddrPort, error) {
	var resp struct {
		Addr string `json:"addr"`
	}
	if err := invokeJSON("warp_random_endpoint", map[string]any{"v4": v4, "v6": v6}, &resp); err != nil {
		return netip.AddrPort{}, err
	}
	return netip.ParseAddrPort(resp.Addr)
}

// ============================================================================
// Subsystem 4: Diagnostics Scrubbing & Zip Export
// ============================================================================

func SanitizeConfigJSON(content []byte) []byte {
	var resp struct {
		Valid   bool   `json:"valid"`
		JSONB64 string `json:"json_b64"`
	}
	if err := invokeJSON("sanitize_config_json", content, &resp); err != nil || !resp.Valid {
		return nil
	}
	decoded, err := base64.StdEncoding.DecodeString(resp.JSONB64)
	if err != nil {
		return nil
	}
	return decoded
}

type CrashReportEntry struct {
	Name      string `json:"name"`
	CrashedAt string `json:"crashed_at"`
	Source    string `json:"source"`
	IsCrash   bool   `json:"is_crash"`
}

func ListCrashReports(workingPath string, liveFiles []string) ([]CrashReportEntry, error) {
	var resp struct {
		Reports []CrashReportEntry `json:"reports"`
	}
	err := invokeJSON("list_crash_reports", map[string]any{
		"working_path": workingPath,
		"live_files":   liveFiles,
	}, &resp)
	return resp.Reports, err
}

func AppRelativePath(path string) string {
	var resp struct {
		Path string `json:"path"`
	}
	if err := invokeJSON("app_relative_path", []byte(path), &resp); err != nil {
		return path
	}
	return resp.Path
}

func AddAppSummary(metadata map[string]any, appInfo []byte) {
	if len(appInfo) == 0 {
		return
	}
	var resp struct {
		Metadata map[string]json.RawMessage `json:"metadata"`
	}
	err := invokeJSON("add_app_summary", map[string]any{
		"metadata":     metadata,
		"app_info_b64": base64.StdEncoding.EncodeToString(appInfo),
	}, &resp)
	if err != nil {
		return
	}
	for k, v := range resp.Metadata {
		if _, exists := metadata[k]; !exists {
			metadata[k] = v
		}
	}
}

func ReportName(workingPath, stamp string, inline, copyOfLast bool) string {
	var resp struct {
		Name string `json:"name"`
	}
	if err := invokeJSON("report_name", map[string]any{
		"working_path": workingPath,
		"stamp":        stamp,
		"inline":       inline,
		"copy_of_last": copyOfLast,
	}, &resp); err != nil {
		return "hiddify-" + stamp + ".zip"
	}
	return resp.Name
}

type ExportDiagnosticsInput struct {
	WorkingPath        string
	TempPath           string
	DestinationPath    string
	Inline             bool
	GenericFiles       map[string][]byte
	ExtraFiles         map[string][]byte
	Mode               string
	OS                 string
	Arch               string
	CoreVersion        string
	CoreCommit         string
	GoVersion          string
	CoreState          string
	NetworkDiagnostics any
	LiveCrashFiles     []string
}

func ExportDiagnostics(in ExportDiagnosticsInput) (string, bool, error) {
	genericB64 := make(map[string]string, len(in.GenericFiles))
	for k, v := range in.GenericFiles {
		genericB64[k] = base64.StdEncoding.EncodeToString(v)
	}
	extraB64 := make(map[string]string, len(in.ExtraFiles))
	for k, v := range in.ExtraFiles {
		extraB64[k] = base64.StdEncoding.EncodeToString(v)
	}
	var resp struct {
		Path      string `json:"path"`
		Encrypted bool   `json:"encrypted"`
	}
	err := invokeJSON("export_diagnostics", map[string]any{
		"working_path":        in.WorkingPath,
		"temp_path":           in.TempPath,
		"destination_path":    in.DestinationPath,
		"inline":              in.Inline,
		"generic_files_b64":   genericB64,
		"extra_files_b64":     extraB64,
		"mode":                in.Mode,
		"os":                  in.OS,
		"arch":                in.Arch,
		"core_version":        in.CoreVersion,
		"core_commit":         in.CoreCommit,
		"go_version":          in.GoVersion,
		"core_state":          in.CoreState,
		"network_diagnostics": in.NetworkDiagnostics,
		"live_crash_files":    in.LiveCrashFiles,
	}, &resp)
	return resp.Path, resp.Encrypted, err
}

func CreateSanitizedZipArchive(source, destination string) error {
	return invokeJSON[struct{}]("create_zip_archive", map[string]any{
		"source":      source,
		"destination": destination,
	}, nil)
}
