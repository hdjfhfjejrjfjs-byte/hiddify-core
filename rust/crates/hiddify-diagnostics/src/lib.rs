pub mod archive;
pub mod sanitize;

pub use archive::{
    add_app_summary, app_relative_path, copy_log_tail, copy_newest_reports,
    create_sanitized_zip_archive, default_live_crash_files, export_diagnostics, list_crash_reports,
    report_name, report_number, report_time, CrashReportInfo, ExportDiagnosticsParams,
};
pub use sanitize::{is_sensitive_config_key, sanitize_config_json, sanitize_report_text};

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::{json, Map, Value};
    use std::collections::BTreeMap;
    use std::fs;
    use std::io::Read;
    use std::time::{SystemTime, UNIX_EPOCH};
    use zip::ZipArchive;

    fn temp_dir(tag: &str) -> std::path::PathBuf {
        let nanos = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_nanos();
        let dir = std::env::temp_dir().join(format!("hiddify-diag-test-{tag}-{nanos}"));
        fs::create_dir_all(&dir).unwrap();
        dir
    }

    #[test]
    fn test_sanitize_config_json_and_report_text() {
        let cfg = br#"{"outbounds":[{"type":"vless","server":"my.server.com","server_port":443,"listen":"127.0.0.1","listen_port":2080,"uuid":"0a1b2c3d-1111-2222-3333-444455556666"}]}"#;
        let out = String::from_utf8(sanitize_config_json(cfg).unwrap()).unwrap();
        assert!(out.contains(r#""server": "<redacted>""#));
        assert!(out.contains(r#""uuid": "<redacted>""#));
        assert!(out.contains(r#""server_port": 443"#));
        assert!(out.contains(r#""listen": "127.0.0.1""#));
        assert!(out.contains(r#""listen_port": 2080"#));
        assert!(out.ends_with('\n'));
        assert!(sanitize_config_json(b"{not json").is_none());

        let log = b"10:01:22 INFO connect vless://u@1.2.3.4:443 to my.example.com and [2001:db8::1]:443 password=secret123 github.com/sagernet/sing-box configuration.json";
        let scrubbed = String::from_utf8(sanitize_report_text(log)).unwrap();
        assert!(scrubbed.contains("10:01:22")); // timestamp preserved
        assert!(!scrubbed.contains("1.2.3.4"));
        assert!(scrubbed.contains("<link>"));
        assert!(scrubbed.contains("<domain>.com"));
        assert!(scrubbed.contains("<ipv6>"));
        assert!(scrubbed.contains("password=<redacted>"));
        assert!(scrubbed.contains("github.com/sagernet/sing-box"));
        assert!(scrubbed.contains("configuration.json"));
    }

    #[test]
    fn test_export_diagnostics_end_to_end() {
        let working = temp_dir("work");
        let temp = temp_dir("tmp");
        fs::create_dir_all(working.join("crash_reports/2026-10-30T10-00-00")).unwrap();
        fs::write(
            working.join("crash_reports/2026-10-30T10-00-00/go.log"),
            "panic: boom at 1.2.3.4\n",
        )
        .unwrap();
        fs::create_dir_all(working.join("data")).unwrap();
        fs::write(
            working.join("data/current-config.json"),
            r#"{"server":"secret.example.com","server_port":443}"#,
        )
        .unwrap();

        let mut extra = BTreeMap::new();
        extra.insert("app-logs.txt".to_string(), b"token=mysecret\n".to_vec());

        let (zip_path, encrypted) = export_diagnostics(&ExportDiagnosticsParams {
            working_path: working.clone(),
            temp_path: temp.clone(),
            extra_files: extra,
            mode: "GRPC_NORMAL".to_string(),
            os: "darwin".to_string(),
            arch: "arm64".to_string(),
            network_diagnostics: json!({"coreRunning": false}),
            ..Default::default()
        })
        .unwrap();
        assert!(!encrypted);

        let file = fs::File::open(&zip_path).unwrap();
        let mut archive = ZipArchive::new(file).unwrap();
        let mut found_cfg = false;
        for i in 0..archive.len() {
            let mut f = archive.by_index(i).unwrap();
            if f.name().ends_with("sensitive/config.json") {
                let mut s = String::new();
                f.read_to_string(&mut s).unwrap();
                assert!(!s.contains("secret.example.com"));
                assert!(s.contains(r#""server_port": 443"#));
                found_cfg = true;
            }
        }
        assert!(found_cfg);

        let mut meta = Map::new();
        meta.insert("os".to_string(), Value::String("darwin".to_string()));
        add_app_summary(
            &mut meta,
            br#"{"app":{"version":"5.9.1"},"proxies":[1],"os":"ignored"}"#,
        );
        assert_eq!(meta["os"], "darwin");
        assert_eq!(meta["app"]["version"], "5.9.1");
        assert!(!meta.contains_key("proxies"));

        let _ = fs::remove_dir_all(&working);
        let _ = fs::remove_dir_all(&temp);
    }
}
