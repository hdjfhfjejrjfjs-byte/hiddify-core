/* Internal Rust `hiddify-core-ffi` C-ABI declarations for `HiddifyAppleBridge.m`. */

#ifndef HIDDIFY_APPLE_BRIDGE_INTERNAL_H
#define HIDDIFY_APPLE_BRIDGE_INTERNAL_H

#include <stdbool.h>
#include <stdint.h>

#ifdef __cplusplus
extern "C" {
#endif

typedef struct {
    void* ctx;
    void (*release_ctx)(void* ctx);
    bool (*under_network_extension)(void* ctx);
    bool (*include_all_networks)(void* ctx);
    bool (*use_auto_detect_control)(void* ctx);
    bool (*auto_detect_control)(void* ctx, int32_t fd, char** err_out);
    bool (*open_tun)(void* ctx, const char* tun_json, int32_t* fd_out, char** err_out);
    void (*clear_dns_cache)(void* ctx);
    bool (*start_default_interface_monitor)(void* ctx, uintptr_t listener_id, char** err_out);
    bool (*close_default_interface_monitor)(void* ctx, char** err_out);
    char* (*get_interfaces_json)(void* ctx, char** err_out);
    char* (*find_connection_owner_json)(void* ctx, int32_t ip_protocol, const char* src_addr, int32_t src_port, const char* dst_addr, int32_t dst_port, char** err_out);
    char* (*read_wifi_state_json)(void* ctx);
    bool (*send_notification)(void* ctx, const char* notif_json, char** err_out);
} HiddifyApplePlatformCallbacks;

typedef struct {
    const char* base_path;
    const char* working_dir;
    const char* temp_dir;
    const char* listen;
    const char* secret;
    bool debug;
    long mode;
    bool fix_android_stack;
    int64_t memory_limit;
    bool low_memory;
    const char* app_version;
    const char* app_marketing_version;
} HiddifyMobileSetupOptionsC;

typedef struct {
    const char* base_path;
    const char* working_path;
    const char* temp_path;
    const char* config_content;
    const char* config_name;
    const char* settings_json;
    const char* secret;
    int32_t port;
    bool disable_memory_limit;
    bool proxy_only;
    bool native_tun;
} HiddifyTunnelOptionsC;

extern void freeString(char* str);
extern void hiddify_apple_interface_listener_update(uintptr_t listener_id, const char* interface_name, int32_t interface_index, bool is_expensive, bool is_constrained);
extern void hiddify_apple_interface_listener_path(uintptr_t listener_id, const char* network_path);

extern bool hiddify_apple_mobile_setup(const HiddifyMobileSetupOptionsC* opts, const HiddifyApplePlatformCallbacks* platform_cb, char** err_out);
extern void hiddify_apple_mobile_cancel_start(void);
extern bool hiddify_apple_mobile_start(const char* config_path, const char* config_content, char** err_out);
extern bool hiddify_apple_mobile_stop(char** err_out);
extern void hiddify_apple_mobile_close(long mode);
extern void hiddify_apple_mobile_pause(void);
extern void hiddify_apple_mobile_wake(void);
extern uint8_t* hiddify_apple_mobile_get_server_public_key(uintptr_t* out_len);
extern bool hiddify_apple_mobile_add_client_public_key(const uint8_t* data, uintptr_t len, char** err_out);
extern void hiddify_apple_mobile_set_stopped_listener(void* ctx, void (*cb)(void*, int32_t, const char*), void (*release_fn)(void*));

extern bool hiddify_apple_tunnel_apply(const HiddifyTunnelOptionsC* opts, const HiddifyApplePlatformCallbacks* platform_cb, char** err_out);
extern bool hiddify_apple_tunnel_start(const HiddifyTunnelOptionsC* opts, const HiddifyApplePlatformCallbacks* platform_cb, char** err_out);
extern bool hiddify_apple_tunnel_stop(char** err_out);
extern void hiddify_apple_tunnel_pause(void);
extern void hiddify_apple_tunnel_wake(void);
extern char* hiddify_apple_tunnel_find_connection_owner(int32_t ip_protocol, const char* source_address, int32_t source_port, char** err_out);

extern void hiddify_apple_libbox_set_memory_limit(bool enabled);
extern int32_t hiddify_apple_libbox_get_tunnel_fd(void);
extern char* hiddify_apple_libbox_version(void);
extern bool hiddify_apple_libbox_standalone_select_outbound(const char* group_tag, const char* outbound_tag, char** err_out);
extern bool hiddify_apple_libbox_standalone_url_test(const char* group_tag, char** err_out);

#ifdef __cplusplus
}
#endif

#endif /* HIDDIFY_APPLE_BRIDGE_INTERNAL_H */
