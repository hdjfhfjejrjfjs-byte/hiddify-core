//! Zero-external-dependency cross-platform libcore builder and Android SDK/NDK/gomobile locator.
//!
//! 100% behavioral port of `cmd/internal/build_libcore/main.go` and `cmd/internal/build_shared/sdk.go`.

use std::cmp::Ordering;
use std::collections::BTreeMap;
use std::env;
use std::fs;
use std::path::{Path, PathBuf};
use std::process::{self, Command, Stdio};

const LIB_NAME: &str = "hiddify-core";
const PINNED_NDK_VERSION: &str = "26.1.10909125";

const SHARED_FLAGS: &[&str] = &["-trimpath", "-ldflags", "-s -w"];

const SHARED_TAGS: &[&str] = &[
    "with_gvisor",
    "with_quic",
    "with_wireguard",
    "with_ech",
    "with_utls",
    "with_clash_api",
    "with_grpc",
];

const IOS_TAGS: &[&str] = &["with_dhcp", "with_low_memory", "with_conntrack"];

const SDK_SEARCH_TEMPLATES: &[&str] = &[
    "$ANDROID_HOME",
    "$HOME/Android/Sdk",
    "$HOME/.local/lib/android/sdk",
    "$HOME/Library/Android/sdk",
];

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CommandSpec {
    pub program: String,
    pub args: Vec<String>,
    pub envs: BTreeMap<String, String>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SdkConfig {
    pub sdk_path: PathBuf,
    pub ndk_path: PathBuf,
    pub llvm_bin_dir: PathBuf,
}

fn go_os_name() -> &'static str {
    if cfg!(target_os = "macos") {
        "darwin"
    } else if cfg!(target_os = "windows") {
        "windows"
    } else if cfg!(target_os = "linux") {
        "linux"
    } else {
        env::consts::OS
    }
}

fn path_list_separator() -> char {
    if cfg!(windows) {
        ';'
    } else {
        ':'
    }
}

/// Expands `$VAR` and `${VAR}` placeholders like Go's `os.ExpandEnv`.
pub fn expand_env_with<F>(input: &str, lookup: F) -> String
where
    F: Fn(&str) -> Option<String>,
{
    let bytes = input.as_bytes();
    let mut out = String::with_capacity(input.len());
    let mut i = 0;
    while i < bytes.len() {
        if bytes[i] != b'$' || i + 1 >= bytes.len() {
            let ch = input[i..].chars().next().unwrap();
            out.push(ch);
            i += ch.len_utf8();
            continue;
        }
        if bytes[i + 1] == b'{' {
            if let Some(rel_end) = input[i + 2..].find('}') {
                let name = &input[i + 2..i + 2 + rel_end];
                if let Some(val) = lookup(name) {
                    out.push_str(&val);
                }
                i += 2 + rel_end + 1;
                continue;
            }
        }
        let start = i + 1;
        let mut end = start;
        while end < bytes.len() && (bytes[end].is_ascii_alphanumeric() || bytes[end] == b'_') {
            end += 1;
        }
        if end > start {
            let name = &input[start..end];
            if let Some(val) = lookup(name) {
                out.push_str(&val);
            }
            i = end;
        } else {
            out.push('$');
            i += 1;
        }
    }
    out
}

/// Compares NDK version directory names in descending numeric segment order (matching `sdk.go`).
pub fn compare_ndk_versions_desc(a: &str, b: &str) -> Ordering {
    let a_parts: Vec<i64> = a.split('.').map(|s| s.parse::<i64>().unwrap_or(0)).collect();
    let b_parts: Vec<i64> = b.split('.').map(|s| s.parse::<i64>().unwrap_or(0)).collect();
    let common = a_parts.len().min(b_parts.len());
    for k in 0..common {
        if a_parts[k] != b_parts[k] {
            return b_parts[k].cmp(&a_parts[k]);
        }
    }
    b_parts.len().cmp(&a_parts.len()).then_with(|| b.cmp(a))
}

pub fn find_ndk_in_sdk(sdk_path: &Path) -> Option<PathBuf> {
    let pinned = sdk_path.join("ndk").join(PINNED_NDK_VERSION);
    if pinned.exists() {
        return Some(pinned);
    }
    let ndk_root = sdk_path.join("ndk");
    let entries = fs::read_dir(&ndk_root).ok()?;
    let mut names: Vec<String> = entries
        .filter_map(|e| e.ok())
        .filter_map(|e| e.file_name().into_string().ok())
        .collect();
    if names.is_empty() {
        return None;
    }
    names.sort_by(|a, b| compare_ndk_versions_desc(a, b));
    for name in names {
        let candidate = ndk_root.join(&name);
        if candidate.exists() {
            return Some(candidate);
        }
    }
    None
}

pub fn find_sdk_with<F>(lookup: F, host_goos: &str) -> Result<SdkConfig, String>
where
    F: Fn(&str) -> Option<String>,
{
    let mut found_sdk: Option<PathBuf> = None;
    for template in SDK_SEARCH_TEMPLATES {
        let expanded = expand_env_with(template, &lookup);
        if expanded.trim().is_empty() {
            continue;
        }
        let candidate = PathBuf::from(&expanded);
        if candidate.join("licenses").join("android-sdk-license").exists() {
            found_sdk = Some(candidate);
            break;
        }
    }
    let sdk_path = found_sdk.ok_or_else(|| "android SDK not found".to_string())?;
    let ndk_path = find_ndk_in_sdk(&sdk_path).ok_or_else(|| "android NDK not found".to_string())?;
    let llvm_bin_dir = ndk_path
        .join("toolchains")
        .join("llvm")
        .join("prebuilt")
        .join(format!("{host_goos}-x86_64"))
        .join("bin");
    Ok(SdkConfig {
        sdk_path,
        ndk_path,
        llvm_bin_dir,
    })
}

fn default_gopath() -> Option<PathBuf> {
    if let Ok(gp) = env::var("GOPATH") {
        let trimmed = gp.trim();
        if !trimmed.is_empty() {
            return Some(PathBuf::from(trimmed));
        }
    }
    if let Ok(output) = Command::new("go").args(["env", "GOPATH"]).output() {
        if output.status.success() {
            let text = String::from_utf8_lossy(&output.stdout);
            let trimmed = text.trim();
            if !trimmed.is_empty() {
                return Some(PathBuf::from(trimmed));
            }
        }
    }
    let home = env::var("HOME").or_else(|_| env::var("USERPROFILE")).ok()?;
    if home.trim().is_empty() {
        return None;
    }
    Some(PathBuf::from(home).join("go"))
}

pub fn check_gomobile_in(gopath: &Path, is_windows_host: bool) -> Result<PathBuf, String> {
    let go_bin = gopath.join("bin");
    if is_windows_host {
        if !go_bin.join("gobind.exe").exists() {
            return Err("missing gomobile.exe installation".to_string());
        }
    } else if !go_bin.join("gobind").exists() {
        return Err("missing gomobile installation".to_string());
    }
    Ok(go_bin)
}

fn gomobile_executable(go_bin: &Path, is_windows_host: bool) -> String {
    let bin_name = if is_windows_host { "gomobile.exe" } else { "gomobile" };
    go_bin.join(bin_name).to_string_lossy().into_owned()
}

fn desktop_base_envs() -> BTreeMap<String, String> {
    let mut envs = BTreeMap::new();
    envs.insert("CGO_ENABLED".to_string(), "1".to_string());
    envs.insert("buildmode".to_string(), "c-shared".to_string());
    envs
}

fn join_bin(file: &str) -> String {
    if cfg!(windows) {
        format!("bin\\{file}")
    } else {
        format!("bin/{file}")
    }
}

pub fn plan_windows_command() -> CommandSpec {
    let mut envs = desktop_base_envs();
    envs.insert("GOOS".to_string(), "windows".to_string());
    envs.insert("GOARCH".to_string(), "amd64".to_string());
    envs.insert("CC".to_string(), "x86_64-w64-mingw32-gcc".to_string());

    let mut args = vec!["build".to_string()];
    args.extend(SHARED_FLAGS.iter().map(|s| (*s).to_string()));
    args.push("-tags".to_string());
    args.push(SHARED_TAGS.join(","));
    args.push("-o".to_string());
    args.push(join_bin(&format!("{LIB_NAME}.dll")));
    args.push("./custom".to_string());

    CommandSpec {
        program: "go".to_string(),
        args,
        envs,
    }
}

pub fn plan_linux_command() -> CommandSpec {
    let mut envs = desktop_base_envs();
    envs.insert("GOOS".to_string(), "linux".to_string());
    envs.insert("GOARCH".to_string(), "amd64".to_string());

    let mut args = vec!["build".to_string()];
    args.extend(SHARED_FLAGS.iter().map(|s| (*s).to_string()));
    args.push("-tags".to_string());
    args.push(SHARED_TAGS.join(","));
    args.push("-o".to_string());
    args.push(join_bin(&format!("{LIB_NAME}.so")));
    args.push("./custom".to_string());

    CommandSpec {
        program: "go".to_string(),
        args,
        envs,
    }
}

pub fn plan_macos_commands() -> Vec<CommandSpec> {
    let mut all_tags: Vec<&str> = SHARED_TAGS.to_vec();
    all_tags.extend_from_slice(IOS_TAGS);
    let joined_tags = all_tags.join(",");

    let mut specs = Vec::with_capacity(3);
    let mut lib_paths = Vec::with_capacity(2);

    for arch in ["amd64", "arm64"] {
        let mut envs = desktop_base_envs();
        envs.insert("GOOS".to_string(), "darwin".to_string());
        envs.insert("GOARCH".to_string(), arch.to_string());
        envs.insert("CGO_CFLAGS".to_string(), "-mmacosx-version-min=10.11".to_string());
        envs.insert("CGO_LDFLAGS".to_string(), "-mmacosx-version-min=10.11".to_string());

        let out = join_bin(&format!("{LIB_NAME}-{arch}.dylib"));
        lib_paths.push(out.clone());

        let mut args = vec!["build".to_string()];
        args.extend(SHARED_FLAGS.iter().map(|s| (*s).to_string()));
        args.push("-tags".to_string());
        args.push(joined_tags.clone());
        args.push("-o".to_string());
        args.push(out);
        args.push("./custom".to_string());

        specs.push(CommandSpec {
            program: "go".to_string(),
            args,
            envs,
        });
    }

    let mut lipo_args = vec!["-create".to_string()];
    lipo_args.extend(lib_paths);
    lipo_args.push("-output".to_string());
    lipo_args.push(join_bin(&format!("{LIB_NAME}.dylib")));

    specs.push(CommandSpec {
        program: "lipo".to_string(),
        args: lipo_args,
        envs: BTreeMap::new(),
    });
    specs
}

pub fn plan_android_command(go_bin: &Path, sdk: &SdkConfig, current_path: &str, is_windows_host: bool) -> CommandSpec {
    let mut envs = BTreeMap::new();
    let sdk_str = sdk.sdk_path.to_string_lossy().into_owned();
    let ndk_str = sdk.ndk_path.to_string_lossy().into_owned();
    let llvm_str = sdk.llvm_bin_dir.to_string_lossy().into_owned();
    let sep = path_list_separator();
    let new_path = if current_path.is_empty() {
        llvm_str
    } else {
        format!("{current_path}{sep}{llvm_str}")
    };

    envs.insert("ANDROID_HOME".to_string(), sdk_str.clone());
    envs.insert("ANDROID_SDK_HOME".to_string(), sdk_str);
    envs.insert("ANDROID_NDK_HOME".to_string(), ndk_str.clone());
    envs.insert("NDK".to_string(), ndk_str);
    envs.insert("PATH".to_string(), new_path);

    let mut args = vec![
        "bind".to_string(),
        "-v".to_string(),
        "-androidapi".to_string(),
        "21".to_string(),
        "-javapkg=io.nekohasekai".to_string(),
        "-libname=box".to_string(),
        "-target=android".to_string(),
    ];
    args.extend(SHARED_FLAGS.iter().map(|s| (*s).to_string()));
    args.push("-tags".to_string());
    args.push(SHARED_TAGS.join(","));
    args.push("-o".to_string());
    args.push(join_bin(&format!("{LIB_NAME}.aar")));
    args.push("github.com/sagernet/sing-box/experimental/libbox".to_string());
    args.push("./mobile".to_string());

    CommandSpec {
        program: gomobile_executable(go_bin, is_windows_host),
        args,
        envs,
    }
}

pub fn plan_ios_command(go_bin: &Path, is_windows_host: bool) -> (CommandSpec, PathBuf) {
    let mut all_tags: Vec<&str> = SHARED_TAGS.to_vec();
    all_tags.extend_from_slice(IOS_TAGS);
    let output_str = join_bin("Libhcore.xcframework");
    let output_path = PathBuf::from(&output_str);

    let mut args = vec![
        "bind".to_string(),
        "-v".to_string(),
        "-libname=box".to_string(),
        "-target".to_string(),
        "ios,iossimulator,tvos,tvossimulator,macos".to_string(),
    ];
    args.extend(SHARED_FLAGS.iter().map(|s| (*s).to_string()));
    args.push("-tags".to_string());
    args.push(all_tags.join(","));
    args.push("-o".to_string());
    args.push(output_str);
    args.push("github.com/sagernet/sing-box/experimental/libbox".to_string());
    args.push("./mobile".to_string());

    (
        CommandSpec {
            program: gomobile_executable(go_bin, is_windows_host),
            args,
            envs: BTreeMap::new(),
        },
        output_path,
    )
}

pub fn parse_target_args<I, S>(args: I) -> Result<Option<String>, String>
where
    I: IntoIterator<Item = S>,
    S: AsRef<str>,
{
    let mut target = "android".to_string();
    let mut iter = args.into_iter();
    while let Some(raw) = iter.next() {
        let arg = raw.as_ref();
        match arg {
            "-h" | "--help" => return Ok(None),
            "-target" | "--target" => {
                let val = iter
                    .next()
                    .ok_or_else(|| format!("flag needs an argument: {arg}"))?;
                target = val.as_ref().to_string();
            }
            _ if arg.starts_with("-target=") => {
                target = arg["-target=".len()..].to_string();
            }
            _ if arg.starts_with("--target=") => {
                target = arg["--target=".len()..].to_string();
            }
            _ if arg.starts_with('-') => {
                return Err(format!("flag provided but not defined: {arg}"));
            }
            _ => {}
        }
    }
    Ok(Some(target))
}

fn run_spec(spec: &CommandSpec) -> Result<(), String> {
    let mut cmd = Command::new(&spec.program);
    cmd.args(&spec.args)
        .stdout(Stdio::inherit())
        .stderr(Stdio::inherit());
    for (k, v) in &spec.envs {
        cmd.env(k, v);
    }
    let status = cmd
        .status()
        .map_err(|e| format!("failed to execute {}: {e}", spec.program))?;
    if !status.success() {
        return Err(format!(
            "command `{} {}` exited with status {}",
            spec.program,
            spec.args.join(" "),
            status
        ));
    }
    Ok(())
}

fn print_usage() {
    eprintln!("Usage of build_libcore:");
    eprintln!("  -target string");
    eprintln!("    \ttarget platform (default \"android\")");
}

fn fatal(msg: &str) -> ! {
    eprintln!("{msg}");
    process::exit(1);
}

fn main() {
    let target = match parse_target_args(env::args().skip(1)) {
        Ok(Some(t)) => t,
        Ok(None) => {
            print_usage();
            return;
        }
        Err(e) => {
            eprintln!("{e}");
            print_usage();
            process::exit(2);
        }
    };

    match target.as_str() {
        "windows" => {
            if let Err(e) = run_spec(&plan_windows_command()) {
                fatal(&e);
            }
        }
        "linux" => {
            if let Err(e) = run_spec(&plan_linux_command()) {
                fatal(&e);
            }
        }
        "macos" => {
            for spec in plan_macos_commands() {
                if let Err(e) = run_spec(&spec) {
                    fatal(&e);
                }
            }
        }
        "android" => {
            let gopath = default_gopath().unwrap_or_else(|| fatal("GOPATH not found"));
            let go_bin = check_gomobile_in(&gopath, cfg!(windows)).unwrap_or_else(|e| fatal(&e));
            let sdk = find_sdk_with(|k| env::var(k).ok(), go_os_name()).unwrap_or_else(|e| fatal(&e));
            let cur_path = env::var("PATH").unwrap_or_default();
            let spec = plan_android_command(&go_bin, &sdk, &cur_path, cfg!(windows));
            if let Err(e) = run_spec(&spec) {
                fatal(&e);
            }
        }
        "ios" => {
            let gopath = default_gopath().unwrap_or_else(|| fatal("GOPATH not found"));
            let go_bin = check_gomobile_in(&gopath, cfg!(windows)).unwrap_or_else(|e| fatal(&e));
            let (spec, out_dir) = plan_ios_command(&go_bin, cfg!(windows));
            if let Err(e) = run_spec(&spec) {
                fatal(&e);
            }
            if let Err(e) = fs::copy("Info.plist", out_dir.join("Info.plist")) {
                fatal(&format!("copy Info.plist: {e}"));
            }
        }
        _ => {
            // Original `switch target` silently exits 0 for unknown target names.
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::atomic::{AtomicU64, Ordering as AtomicOrdering};
    use std::time::{SystemTime, UNIX_EPOCH};

    static COUNTER: AtomicU64 = AtomicU64::new(0);

    fn temp_test_dir(prefix: &str) -> PathBuf {
        let nanos = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_nanos();
        let seq = COUNTER.fetch_add(1, AtomicOrdering::SeqCst);
        let dir = env::temp_dir().join(format!("hiddify_build_libcore_{prefix}_{nanos}_{seq}"));
        fs::create_dir_all(&dir).unwrap();
        dir
    }

    #[test]
    fn test_expand_env_matches_go_expand_env() {
        let out = expand_env_with("$HOME/Library/Android/${SDK_SUBDIR}/$MISSING", |k| match k {
            "HOME" => Some("/Users/dev".to_string()),
            "SDK_SUBDIR" => Some("sdk".to_string()),
            _ => None,
        });
        assert_eq!(out, "/Users/dev/Library/Android/sdk/");
    }

    #[test]
    fn test_ndk_semver_descending_sort_and_pinned_priority() {
        let root = temp_test_dir("ndk");
        fs::create_dir_all(root.join("licenses")).unwrap();
        fs::write(root.join("licenses").join("android-sdk-license"), "ok").unwrap();
        for ver in ["25.2.9519653", "27.0.12077973", "26.3.11579264"] {
            fs::create_dir_all(root.join("ndk").join(ver)).unwrap();
        }

        // Without pinned 26.1.10909125, picks highest numeric NDK (27.0.12077973).
        let picked = find_ndk_in_sdk(&root).unwrap();
        assert_eq!(picked, root.join("ndk").join("27.0.12077973"));

        // With pinned 26.1.10909125 present, prefers pinned version just like sdk.go.
        fs::create_dir_all(root.join("ndk").join(PINNED_NDK_VERSION)).unwrap();
        let pinned = find_ndk_in_sdk(&root).unwrap();
        assert_eq!(pinned, root.join("ndk").join(PINNED_NDK_VERSION));

        let sdk = find_sdk_with(
            |k| {
                if k == "ANDROID_HOME" {
                    Some(root.to_string_lossy().into_owned())
                } else {
                    None
                }
            },
            "darwin",
        )
        .unwrap();
        assert_eq!(sdk.sdk_path, root);
        assert_eq!(
            sdk.llvm_bin_dir,
            root.join("ndk")
                .join(PINNED_NDK_VERSION)
                .join("toolchains/llvm/prebuilt/darwin-x86_64/bin")
        );

        let _ = fs::remove_dir_all(&root);
    }

    #[test]
    fn test_gomobile_check_unix_and_windows() {
        let gp = temp_test_dir("gopath");
        fs::create_dir_all(gp.join("bin")).unwrap();

        assert_eq!(
            check_gomobile_in(&gp, false).unwrap_err(),
            "missing gomobile installation"
        );
        assert_eq!(
            check_gomobile_in(&gp, true).unwrap_err(),
            "missing gomobile.exe installation"
        );

        fs::write(gp.join("bin").join("gobind"), b"#!/bin/sh\n").unwrap();
        assert_eq!(check_gomobile_in(&gp, false).unwrap(), gp.join("bin"));

        fs::write(gp.join("bin").join("gobind.exe"), b"MZ").unwrap();
        assert_eq!(check_gomobile_in(&gp, true).unwrap(), gp.join("bin"));

        let _ = fs::remove_dir_all(&gp);
    }

    #[test]
    fn test_flag_parsing_and_target_command_plans() {
        assert_eq!(
            parse_target_args(Vec::<&str>::new()).unwrap(),
            Some("android".to_string())
        );
        assert_eq!(
            parse_target_args(["-target", "macos"]).unwrap(),
            Some("macos".to_string())
        );
        assert_eq!(
            parse_target_args(["-target=windows"]).unwrap(),
            Some("windows".to_string())
        );
        assert_eq!(
            parse_target_args(["--target=ios"]).unwrap(),
            Some("ios".to_string())
        );
        assert_eq!(parse_target_args(["--help"]).unwrap(), None);

        let win = plan_windows_command();
        assert_eq!(win.program, "go");
        assert_eq!(win.envs.get("GOOS").map(String::as_str), Some("windows"));
        assert_eq!(win.envs.get("CC").map(String::as_str), Some("x86_64-w64-mingw32-gcc"));
        assert!(win.args.contains(&"./custom".to_string()));

        let mac = plan_macos_commands();
        assert_eq!(mac.len(), 3);
        assert_eq!(mac[0].envs.get("GOARCH").map(String::as_str), Some("amd64"));
        assert_eq!(mac[1].envs.get("GOARCH").map(String::as_str), Some("arm64"));
        assert_eq!(mac[2].program, "lipo");
        assert!(mac[0].args.iter().any(|a| a.contains("with_low_memory")));

        let (ios, out_dir) = plan_ios_command(Path::new("/go/bin"), false);
        assert_eq!(ios.program, "/go/bin/gomobile");
        assert_eq!(out_dir, PathBuf::from(join_bin("Libhcore.xcframework")));
        assert!(ios.args.contains(&"ios,iossimulator,tvos,tvossimulator,macos".to_string()));
    }
}
