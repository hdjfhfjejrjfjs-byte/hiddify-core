//! Crash report scanning, log tailing, report numbering, metadata assembly, and sanitized Zip
//! archive generation (`v2/hcore/diagnostics.go` and `libbox.CreateZipArchive`).

use crate::sanitize::{
    sanitize_config_json, sanitize_report_text, sensitive_report_file, text_report_file,
};
use chrono::{DateTime, NaiveDateTime, SecondsFormat, Utc};
use regex::Regex;
use serde::{Deserialize, Serialize};
use serde_json::{Map, Value};
use std::collections::BTreeMap;
use std::fs::{self, File};
use std::io::{Seek, SeekFrom, Write};
use std::path::{Path, PathBuf};
use std::sync::OnceLock;
use zip::write::SimpleFileOptions;
use zip::{CompressionMethod, ZipWriter};

pub const MAX_DIAGNOSTICS_REPORTS: usize = 5;
pub const MAX_DIAGNOSTICS_LOG_SIZE: u64 = 2 << 20; // 2 MiB
pub const REPORT_NUMBER_FILE: &str = "diagnostics-number";
pub const SENSITIVE_DIRECTORY: &str = "sensitive";

const REPORT_DIRECTORIES: &[&str] = &["crash_reports", "oom_reports", "power_reports"];
const APP_SUMMARY_SECTIONS: &[&str] = &[
    "app",
    "system",
    "connection",
    "profiles",
    "core",
    "settings",
];

const DEFAULT_SETUP_MODES: &[&str] = &[
    "OLD",
    "GRPC_NORMAL",
    "GRPC_BACKGROUND",
    "GRPC_NORMAL_INSECURE",
    "GRPC_BACKGROUND_INSECURE",
];

pub fn default_live_crash_files() -> Vec<String> {
    let mut files: Vec<String> = DEFAULT_SETUP_MODES
        .iter()
        .map(|m| format!("data/stderr{m}.log"))
        .collect();
    for extra in [
        "stderr.log",
        "stderr2.log",
        "CrashReport-.log",
        "network_extension_error.log",
    ] {
        files.push(extra.to_string());
    }
    files
}

#[derive(Debug, Clone, Default, Serialize, Deserialize, PartialEq, Eq)]
pub struct CrashReportInfo {
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub name: String,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub source: String,
    #[serde(rename = "crashed_at", default, skip_serializing_if = "String::is_empty")]
    pub crashed_at: String,
    #[serde(rename = "is_crash", default, skip_serializing_if = "is_false")]
    pub is_crash: bool,
}

fn is_false(b: &bool) -> bool {
    !*b
}

fn crash_marker_regex() -> &'static Regex {
    static RE: OnceLock<Regex> = OnceLock::new();
    RE.get_or_init(|| {
        Regex::new(r"(?m)^(panic: |fatal error: |runtime: |SIG[A-Z]+: |\[signal )|goroutine \d+ \[")
            .expect("valid crashMarker regex")
    })
}

pub fn report_time(name: &str) -> String {
    if name.len() < 19 {
        return String::new();
    }
    match NaiveDateTime::parse_from_str(&name[..19], "%Y-%m-%dT%H-%M-%S") {
        Ok(ndt) => ndt.and_utc().to_rfc3339_opts(SecondsFormat::Secs, true),
        Err(_) => String::new(),
    }
}

/// Exact port of `listCrashReports` in `v2/hcore/diagnostics.go`.
pub fn list_crash_reports(working_path: &Path, live_files_override: Option<&[String]>) -> Vec<CrashReportInfo> {
    let mut reports = Vec::new();
    let marker = crash_marker_regex();

    for directory in &REPORT_DIRECTORIES[..2] {
        let dir_path = working_path.join(directory);
        let Ok(entries) = fs::read_dir(&dir_path) else {
            continue;
        };
        let mut dir_names: Vec<String> = entries
            .filter_map(|e| e.ok())
            .filter(|e| e.file_type().map(|t| t.is_dir()).unwrap_or(false))
            .map(|e| e.file_name().to_string_lossy().into_owned())
            .collect();
        dir_names.sort();
        for entry_name in dir_names {
            let log_bytes = fs::read(dir_path.join(&entry_name).join("go.log")).unwrap_or_default();
            let log_str = String::from_utf8_lossy(&log_bytes);
            let is_crash = *directory == "oom_reports" || marker.is_match(&log_str);
            reports.push(CrashReportInfo {
                crashed_at: report_time(&entry_name),
                name: entry_name,
                source: (*directory).to_string(),
                is_crash,
            });
        }
    }

    let default_live = default_live_crash_files();
    let live_list = live_files_override.unwrap_or(&default_live);
    for name in live_list {
        let path = working_path.join(name);
        let Ok(content) = fs::read(&path) else {
            continue;
        };
        let text = String::from_utf8_lossy(&content);
        if text.trim().is_empty() {
            continue;
        }
        let crashed_at = fs::metadata(&path)
            .ok()
            .and_then(|m| m.modified().ok())
            .map(|st| {
                let dt: DateTime<Utc> = st.into();
                dt.to_rfc3339_opts(SecondsFormat::Secs, true)
            })
            .unwrap_or_default();
        reports.push(CrashReportInfo {
            name: name.clone(),
            source: name.clone(),
            crashed_at,
            is_crash: marker.is_match(&text),
        });
    }

    reports.sort_by(|a, b| a.crashed_at.cmp(&b.crashed_at));
    reports
}

/// Exact port of `appRelativePath` in `v2/hcore/diagnostics.go`.
pub fn app_relative_path(path: &str) -> String {
    let normalized = path.replace('\\', "/");
    let trimmed = normalized.trim_end_matches('/');
    if trimmed.is_empty() {
        return ".".to_string();
    }
    let parts: Vec<&str> = trimmed.split('/').collect();
    for (i, part) in parts.iter().enumerate() {
        if part.to_ascii_lowercase().contains("hiddify") {
            return parts[i..].join("/");
        }
    }
    parts.last().copied().unwrap_or(trimmed).to_string()
}

/// Exact port of `addAppSummary` in `v2/hcore/diagnostics.go`.
pub fn add_app_summary(metadata: &mut Map<String, Value>, app_info: &[u8]) {
    if app_info.is_empty() {
        return;
    }
    let Ok(Value::Object(info)) = serde_json::from_slice::<Value>(app_info) else {
        return;
    };
    for section in APP_SUMMARY_SECTIONS {
        if !metadata.contains_key(*section) {
            if let Some(val) = info.get(*section) {
                metadata.insert((*section).to_string(), val.clone());
            }
        }
    }
}

pub fn report_number(working_path: &Path, next: bool) -> usize {
    let path = working_path.join(REPORT_NUMBER_FILE);
    let mut last = fs::read_to_string(&path)
        .ok()
        .and_then(|s| s.trim().parse::<usize>().ok())
        .unwrap_or(0);
    if !next && last > 0 {
        return last;
    }
    last += 1;
    let _ = fs::write(&path, last.to_string());
    last
}

/// Exact port of `reportName` in `v2/hcore/diagnostics.go`.
pub fn report_name(working_path: &Path, stamp: &str, inline: bool, copy_of_last: bool) -> String {
    if inline {
        return format!("hiddify-{stamp}.zip");
    }
    let mut name = format!("hiddify-{:03}", report_number(working_path, !copy_of_last));
    if copy_of_last {
        name.push_str("-unencrypted");
    }
    name.push_str(".zip");
    name
}

pub fn copy_log_tail(source: &Path, destination: &Path) {
    let Ok(mut file) = File::open(source) else {
        return;
    };
    let Ok(meta) = file.metadata() else {
        return;
    };
    let size = meta.len();
    if size == 0 {
        return;
    }
    if size > MAX_DIAGNOSTICS_LOG_SIZE {
        let _ = file.seek(SeekFrom::Start(size - MAX_DIAGNOSTICS_LOG_SIZE));
    }
    if let Some(parent) = destination.parent() {
        let _ = fs::create_dir_all(parent);
    }
    let Ok(mut target) = File::create(destination) else {
        return;
    };
    if size > MAX_DIAGNOSTICS_LOG_SIZE {
        let _ = writeln!(
            target,
            "... the last {} bytes of {} ...",
            MAX_DIAGNOSTICS_LOG_SIZE, size
        );
    }
    let _ = std::io::copy(&mut file, &mut target);
}

fn copy_directory(source: &Path, destination: &Path) {
    let Ok(entries) = fs::read_dir(source) else {
        return;
    };
    let mut sorted: Vec<_> = entries.filter_map(|e| e.ok()).collect();
    sorted.sort_by_key(|e| e.file_name());
    for entry in sorted {
        let path = entry.path();
        let target = destination.join(entry.file_name());
        if path.is_dir() {
            let _ = fs::create_dir_all(&target);
            copy_directory(&path, &target);
        } else {
            copy_log_tail(&path, &target);
        }
    }
}

pub fn copy_newest_reports(source: &Path, destination: &Path) {
    let Ok(entries) = fs::read_dir(source) else {
        return;
    };
    let mut names: Vec<String> = entries
        .filter_map(|e| e.ok())
        .filter(|e| e.file_type().map(|t| t.is_dir()).unwrap_or(false))
        .map(|e| e.file_name().to_string_lossy().into_owned())
        .collect();
    names.sort();
    let start = names.len().saturating_sub(MAX_DIAGNOSTICS_REPORTS);
    for name in &names[start..] {
        copy_directory(&source.join(name), &destination.join(name));
    }
}

fn write_app_files(directory: &Path, files: &BTreeMap<String, Vec<u8>>) {
    if files.is_empty() {
        return;
    }
    let _ = fs::create_dir_all(directory);
    for (name, content) in files {
        let base = Path::new(name)
            .file_name()
            .and_then(|s| s.to_str())
            .unwrap_or(name);
        let _ = fs::write(directory.join(base), content);
    }
}

fn walk_into_zip<W: Write + Seek>(
    zip: &mut ZipWriter<W>,
    base_dir: &Path,
    current_dir: &Path,
    root_name: &str,
) -> Result<(), String> {
    let entries = fs::read_dir(current_dir).map_err(|e| e.to_string())?;
    let mut sorted: Vec<_> = entries.filter_map(|e| e.ok()).collect();
    sorted.sort_by_key(|e| e.file_name());
    for entry in sorted {
        let path = entry.path();
        let rel = path
            .strip_prefix(base_dir)
            .map_err(|e| e.to_string())?
            .to_string_lossy()
            .replace('\\', "/");
        if rel.is_empty() || rel == "." {
            continue;
        }
        let archive_path = format!("{root_name}/{rel}");
        if path.is_dir() {
            let dir_opts =
                SimpleFileOptions::default().compression_method(CompressionMethod::Stored);
            zip.add_directory(format!("{archive_path}/"), dir_opts)
                .map_err(|e| e.to_string())?;
            walk_into_zip(zip, base_dir, &path, root_name)?;
        } else {
            let fname = entry.file_name().to_string_lossy().into_owned();
            if sensitive_report_file(&fname) {
                continue;
            }
            let raw = fs::read(&path).map_err(|e| e.to_string())?;
            let out_bytes = if text_report_file(&fname) {
                sanitize_report_text(&raw)
            } else {
                raw
            };
            let file_opts =
                SimpleFileOptions::default().compression_method(CompressionMethod::Deflated);
            zip.start_file(archive_path, file_opts)
                .map_err(|e| e.to_string())?;
            zip.write_all(&out_bytes).map_err(|e| e.to_string())?;
        }
    }
    Ok(())
}

/// Pure-Rust port of `libbox.CreateZipArchive(sourcePath, destinationPath, false)`.
pub fn create_sanitized_zip_archive(source_path: &Path, destination_path: &Path) -> Result<(), String> {
    if !source_path.is_dir() {
        return Err(format!(
            "source path {} is not a directory",
            source_path.display()
        ));
    }
    if let Some(parent) = destination_path.parent() {
        if !parent.as_os_str().is_empty() {
            fs::create_dir_all(parent).map_err(|e| e.to_string())?;
        }
    }
    let root_name = source_path
        .file_name()
        .and_then(|s| s.to_str())
        .unwrap_or("diagnostics");
    let dest_file = File::create(destination_path).map_err(|e| e.to_string())?;
    let mut zip = ZipWriter::new(dest_file);
    walk_into_zip(&mut zip, source_path, source_path, root_name)?;
    zip.finish().map_err(|e| e.to_string())?;
    Ok(())
}

#[derive(Debug, Clone, Default)]
pub struct ExportDiagnosticsParams {
    pub working_path: PathBuf,
    pub temp_path: PathBuf,
    pub destination_path: String,
    pub inline: bool,
    pub generic_files: BTreeMap<String, Vec<u8>>,
    pub extra_files: BTreeMap<String, Vec<u8>>,
    pub mode: String,
    pub os: String,
    pub arch: String,
    pub core_version: String,
    pub core_commit: String,
    pub go_version: String,
    pub core_state: String,
    pub network_diagnostics: Value,
    pub live_crash_files: Option<Vec<String>>,
}

/// Exact port of `exportDiagnostics` in `v2/hcore/diagnostics.go`.
pub fn export_diagnostics(params: &ExportDiagnosticsParams) -> Result<(String, bool), String> {
    let now = Utc::now();
    let stamp = now.format("%Y-%m-%dT%H-%M-%S").to_string();
    let staging = params.temp_path.join(format!("diagnostics-{stamp}"));
    fs::create_dir_all(&staging)
        .map_err(|e| format!("create the diagnostics directory: {e}"))?;

    let result = (|| -> Result<(String, bool), String> {
        // 1. writeGenericFiles
        copy_newest_reports(
            &params.working_path.join("crash_reports"),
            &staging.join("crash_reports"),
        );
        for mode in DEFAULT_SETUP_MODES {
            let fname = format!("goroutines-{}.previous.txt", mode.to_ascii_lowercase());
            copy_log_tail(
                &params.working_path.join("data").join(&fname),
                &staging.join("goroutines").join(&fname),
            );
        }
        write_app_files(&staging.join("app"), &params.generic_files);

        // 2. writeSensitiveFiles
        let sensitive = staging.join(SENSITIVE_DIRECTORY);
        for rep_dir in ["oom_reports", "power_reports"] {
            copy_newest_reports(&params.working_path.join(rep_dir), &sensitive.join(rep_dir));
        }
        let default_live = default_live_crash_files();
        let live_files = params
            .live_crash_files
            .as_deref()
            .unwrap_or(&default_live);
        for name in live_files {
            copy_log_tail(
                &params.working_path.join(name),
                &sensitive.join("logs").join(name.replace('/', "-")),
            );
        }
        copy_log_tail(
            &params.working_path.join("data").join("box.log"),
            &sensitive.join("logs").join("box.log"),
        );
        let _ = fs::create_dir_all(&sensitive);
        let mut net_bytes = serde_json::to_vec_pretty(&params.network_diagnostics)
            .unwrap_or_else(|_| b"{}".to_vec());
        net_bytes.push(b'\n');
        let _ = fs::write(sensitive.join("network.json"), net_bytes);

        if let Ok(cfg_bytes) = fs::read(params.working_path.join("data").join("current-config.json"))
        {
            if let Some(sanitized) = sanitize_config_json(&cfg_bytes) {
                let _ = fs::create_dir_all(&sensitive);
                let _ = fs::write(sensitive.join("config.json"), sanitized);
            }
        }
        write_app_files(&sensitive.join("app"), &params.extra_files);

        // 3. metadata.json
        let reports = list_crash_reports(&params.working_path, params.live_crash_files.as_deref());
        let reports_val = serde_json::to_value(&reports).unwrap_or(Value::Null);
        let working_str = params.working_path.to_string_lossy();
        let mut metadata = Map::new();
        metadata.insert("arch".to_string(), Value::String(params.arch.clone()));
        metadata.insert(
            "coreCommit".to_string(),
            Value::String(params.core_commit.clone()),
        );
        metadata.insert(
            "coreState".to_string(),
            Value::String(params.core_state.clone()),
        );
        metadata.insert(
            "coreVersion".to_string(),
            Value::String(params.core_version.clone()),
        );
        metadata.insert("encrypted".to_string(), Value::Bool(false));
        metadata.insert(
            "exportedAt".to_string(),
            Value::String(now.to_rfc3339_opts(SecondsFormat::Secs, true)),
        );
        metadata.insert(
            "goVersion".to_string(),
            Value::String(params.go_version.clone()),
        );
        metadata.insert("mode".to_string(), Value::String(params.mode.clone()));
        metadata.insert("os".to_string(), Value::String(params.os.clone()));
        metadata.insert("reports".to_string(), reports_val);
        metadata.insert(
            "workingPath".to_string(),
            Value::String(app_relative_path(&working_str)),
        );
        if let Some(app_info) = params.extra_files.get("app-info.json") {
            add_app_summary(&mut metadata, app_info);
        }
        let mut meta_bytes = serde_json::to_vec_pretty(&Value::Object(metadata))
            .map_err(|e| e.to_string())?;
        meta_bytes.push(b'\n');
        let _ = fs::write(staging.join("metadata.json"), meta_bytes);

        let destination = if params.destination_path.is_empty() {
            params
                .temp_path
                .join(report_name(
                    &params.working_path,
                    &stamp,
                    params.inline,
                    false,
                ))
                .to_string_lossy()
                .into_owned()
        } else {
            params.destination_path.clone()
        };

        create_sanitized_zip_archive(&staging, Path::new(&destination))
            .map_err(|e| format!("zip the diagnostics: {e}"))?;
        Ok((destination, false))
    })();

    let _ = fs::remove_dir_all(&staging);
    result
}
