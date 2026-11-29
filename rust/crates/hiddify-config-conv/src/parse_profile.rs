//! Unified profile format detection and conversion pipeline, consolidating
//! `v2/config/parser.go:parseConfigContent` into a single Rust pass.
//!
//! Preserves exact precedence and error semantics:
//! 1. JSON (with `//`, `#`, `/* ... */` comment stripping matching `sing/common/json.NewCommentFilter`)
//!    or YAML (`parse_yaml_config`)
//! 2. Unstructured text -> share links (`V2rayParser`)
//! 3. Structured docs -> Sing-box (`SingboxParser`) -> Clash (`ClashParser`, terminal if matched)
//!    -> Xray JSON (`XrayJsonParser`, terminal if matched) -> share-links fallback (`V2rayParser`)
//!    -> original Sing-box error.

use crate::clash::{clash_yaml_to_singbox_json, parse_yaml_config, ClashParseResult};
use crate::ray2sing::ray_to_singbox_json;
use crate::singbox_norm::normalize_singbox_config;
use crate::xray::xray_json_value_to_share_links;
use serde::{Deserialize, Serialize};
use serde_json::Value;

/// One converted sing-box JSON candidate (or terminal parser error) to be validated by Go's `patchConfigStr`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ProfileCandidate {
    /// Parser name matching Go logs & error wrappers:
    /// `"SingboxParser"`, `"ClashParser"`, `"XrayJsonParser"`, or `"V2rayParser"`.
    pub parser: String,
    /// Converted sing-box JSON ready for `option.Options.UnmarshalJSONContext`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub singbox_json: Option<String>,
    /// Pre-validation conversion error (e.g. `[ClashParser] ...`, `[XrayJsonParser] ...`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub error: Option<String>,
    /// If true, Go stops and returns this candidate's result/error without trying later fallbacks
    /// (matches Clash `isClash` and Xray `ok` short-circuit behavior in `v2/config/parser.go`).
    #[serde(default)]
    pub terminal: bool,
}

/// Complete single-FFI-call result for `parseConfigContent`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ProfileParsePlan {
    pub candidates: Vec<ProfileCandidate>,
    /// Returned when unstructured text fails share-link parsing (`"unable to determine config format"`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub fatal_error: Option<String>,
    /// Recorded when `normalize_singbox_config` failed, so Go can return it if all fallbacks fail.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub singbox_error: Option<String>,
}

/// 1:1 Rust port of `github.com/sagernet/sing/common/json.NewCommentFilter`.
/// Strips `#` line comments, `//` line comments, and `/* ... */` multiline comments
/// while preserving `\n` inside comments and ignoring comment markers inside single/double quotes.
pub fn strip_json_comments(input: &[u8]) -> Vec<u8> {
    #[derive(Clone, Copy, PartialEq, Eq)]
    enum State {
        Content,
        Escape,
        DoubleQuote,
        DoubleQuoteEscape,
        SingleQuote,
        SingleQuoteEscape,
        Comment,
        Slash,
        MultilineComment,
        MultilineCommentStar,
    }

    let mut out = Vec::with_capacity(input.len());
    let mut state = State::Content;

    for &x in input {
        match state {
            State::Content => match x {
                b'"' => {
                    state = State::DoubleQuote;
                    out.push(x);
                }
                b'\'' => {
                    state = State::SingleQuote;
                    out.push(x);
                }
                b'\\' => state = State::Escape,
                b'#' => state = State::Comment,
                b'/' => state = State::Slash,
                _ => out.push(x),
            },
            State::Escape => {
                state = State::Content;
                out.push(b'\\');
                out.push(x);
            }
            State::DoubleQuote => match x {
                b'"' => {
                    state = State::Content;
                    out.push(x);
                }
                b'\\' => state = State::DoubleQuoteEscape,
                _ => out.push(x),
            },
            State::DoubleQuoteEscape => {
                state = State::DoubleQuote;
                out.push(b'\\');
                out.push(x);
            }
            State::SingleQuote => match x {
                b'\'' => {
                    state = State::Content;
                    out.push(x);
                }
                b'\\' => state = State::SingleQuoteEscape,
                _ => out.push(x),
            },
            State::SingleQuoteEscape => {
                state = State::SingleQuote;
                out.push(b'\\');
                out.push(x);
            }
            State::Comment => {
                if x == b'\n' {
                    state = State::Content;
                    out.push(b'\n');
                }
            }
            State::Slash => match x {
                b'/' => state = State::Comment,
                b'*' => state = State::MultilineComment,
                _ => {
                    state = State::Content;
                    out.push(b'/');
                    out.push(x);
                }
            },
            State::MultilineComment => match x {
                b'*' => state = State::MultilineCommentStar,
                b'\n' => out.push(b'\n'),
                _ => {}
            },
            State::MultilineCommentStar => match x {
                b'/' => state = State::Content,
                b'*' => {}
                b'\n' => {
                    state = State::MultilineComment;
                    out.push(b'\n');
                }
                _ => state = State::MultilineComment,
            },
        }
    }

    if state == State::Slash {
        out.push(b'/');
    }
    out
}

/// Decodes the first JSON value from comment-stripped bytes, matching `json.NewDecoder(SJ.NewCommentFilter(...)).Decode`.
fn decode_json_with_comments(content: &[u8]) -> Option<Value> {
    let stripped = strip_json_comments(content);
    let mut stream = serde_json::Deserializer::from_slice(&stripped).into_iter::<Value>();
    match stream.next() {
        Some(Ok(val)) => Some(val),
        _ => None,
    }
}

/// Heuristic check for whether a structured JSON/YAML value can possibly pass sing-box's
/// `option.Options.UnmarshalJSONContext` after `normalize_singbox_config`.
///
/// Used ONLY as an optimization to skip futile `SingboxParser` trial on unambiguous Clash or Xray
/// documents; any object with `"type"`, `"outbounds"` containing a `"type"` entry, `"endpoints"`
/// containing a `"type"` entry, or array of `"type"` objects still tries `SingboxParser` first.
fn looks_like_singbox(val: &Value) -> bool {
    let has_typed_entries = |v: &Value| -> bool {
        v.as_array().is_some_and(|arr| {
            arr.iter()
                .any(|item| item.as_object().and_then(|m| m.get("type")).and_then(Value::as_str).is_some())
        })
    };
    match val {
        Value::Object(map) => {
            if map.get("type").and_then(Value::as_str).is_some() {
                return true;
            }
            if map.get("outbounds").is_some_and(has_typed_entries) {
                return true;
            }
            if map.get("endpoints").is_some_and(has_typed_entries) {
                return true;
            }
            false
        }
        Value::Array(arr) => {
            !arr.is_empty()
                && arr.iter().all(|item| {
                    item.as_object()
                        .and_then(|m| m.get("type"))
                        .and_then(Value::as_str)
                        .is_some()
                })
        }
        _ => false,
    }
}

fn has_clash_proxies_key(val: &Value) -> bool {
    val.as_object()
        .and_then(|m| m.get("proxies"))
        .is_some_and(Value::is_array)
}

/// Parses and detects profile format in a single Rust pass, returning an ordered plan of
/// sing-box JSON candidates for Go's `patchConfigStr` validation.
pub fn parse_profile(
    content: &[u8],
    use_xray_when_possible: bool,
    full_config: bool,
) -> ProfileParsePlan {
    let structured = decode_json_with_comments(content).or_else(|| parse_yaml_config(content));

    let Some(structured) = structured else {
        let text = String::from_utf8_lossy(content);
        return match ray_to_singbox_json(&text, use_xray_when_possible) {
            Ok(singbox_json) => ProfileParsePlan {
                candidates: vec![ProfileCandidate {
                    parser: "V2rayParser".to_string(),
                    singbox_json: Some(singbox_json),
                    error: None,
                    terminal: true,
                }],
                fatal_error: None,
                singbox_error: None,
            },
            Err(_) => ProfileParsePlan {
                candidates: Vec::new(),
                fatal_error: Some("unable to determine config format".to_string()),
                singbox_error: None,
            },
        };
    };

    let singbox_likely = looks_like_singbox(&structured);
    let clash_likely = has_clash_proxies_key(&structured);

    // Fast path for unambiguous Clash YAML / JSON (no sing-box outbounds/endpoints/type):
    // original parser.go wrapped the doc into {"outbounds":[doc]}, failed UnmarshalJSONContext,
    // then matched ClashParser and returned its result/error immediately.
    if !singbox_likely && clash_likely {
        match clash_yaml_to_singbox_json(content) {
            ClashParseResult::Converted(singbox_json) => {
                return ProfileParsePlan {
                    candidates: vec![ProfileCandidate {
                        parser: "ClashParser".to_string(),
                        singbox_json: Some(singbox_json),
                        error: None,
                        terminal: true,
                    }],
                    fatal_error: None,
                    singbox_error: None,
                };
            }
            ClashParseResult::Error(err) => {
                return ProfileParsePlan {
                    candidates: vec![ProfileCandidate {
                        parser: "ClashParser".to_string(),
                        singbox_json: None,
                        error: Some(err),
                        terminal: true,
                    }],
                    fatal_error: None,
                    singbox_error: None,
                };
            }
            ClashParseResult::NotClash => {}
        }
    }

    // Fast path for unambiguous Xray JSON (outbounds use "protocol", not sing-box "type"):
    if !singbox_likely {
        let (links, matched) = xray_json_value_to_share_links(&structured);
        if matched {
            return match ray_to_singbox_json(&links, use_xray_when_possible) {
                Ok(singbox_json) => ProfileParsePlan {
                    candidates: vec![ProfileCandidate {
                        parser: "XrayJsonParser".to_string(),
                        singbox_json: Some(singbox_json),
                        error: None,
                        terminal: true,
                    }],
                    fatal_error: None,
                    singbox_error: None,
                },
                Err(err) => ProfileParsePlan {
                    candidates: vec![ProfileCandidate {
                        parser: "XrayJsonParser".to_string(),
                        singbox_json: None,
                        error: Some(format!("[XrayJsonParser] {err}")),
                        terminal: true,
                    }],
                    fatal_error: None,
                    singbox_error: None,
                },
            };
        }
    }

    // General path (Sing-box first, followed by exact fallback precedence if Go rejects Sing-box).
    let mut candidates = Vec::new();
    let mut singbox_error = None;

    match normalize_singbox_config(structured.clone(), full_config) {
        Ok(singbox_json) => {
            candidates.push(ProfileCandidate {
                parser: "SingboxParser".to_string(),
                singbox_json: Some(singbox_json),
                error: None,
                terminal: false,
            });
        }
        Err(err) => {
            singbox_error = Some(err);
        }
    }

    // Clash fallback (only possible when top-level "proxies" array exists)
    if clash_likely {
        match clash_yaml_to_singbox_json(content) {
            ClashParseResult::Converted(singbox_json) => {
                candidates.push(ProfileCandidate {
                    parser: "ClashParser".to_string(),
                    singbox_json: Some(singbox_json),
                    error: None,
                    terminal: true,
                });
                return ProfileParsePlan {
                    candidates,
                    fatal_error: None,
                    singbox_error,
                };
            }
            ClashParseResult::Error(err) => {
                candidates.push(ProfileCandidate {
                    parser: "ClashParser".to_string(),
                    singbox_json: None,
                    error: Some(err),
                    terminal: true,
                });
                return ProfileParsePlan {
                    candidates,
                    fatal_error: None,
                    singbox_error,
                };
            }
            ClashParseResult::NotClash => {}
        }
    }

    // Xray JSON fallback (e.g. hybrid doc that had sing-box keys too)
    if singbox_likely {
        let (links, matched) = xray_json_value_to_share_links(&structured);
        if matched {
            match ray_to_singbox_json(&links, use_xray_when_possible) {
                Ok(singbox_json) => {
                    candidates.push(ProfileCandidate {
                        parser: "XrayJsonParser".to_string(),
                        singbox_json: Some(singbox_json),
                        error: None,
                        terminal: true,
                    });
                }
                Err(err) => {
                    candidates.push(ProfileCandidate {
                        parser: "XrayJsonParser".to_string(),
                        singbox_json: None,
                        error: Some(format!("[XrayJsonParser] {err}")),
                        terminal: true,
                    });
                }
            }
            return ProfileParsePlan {
                candidates,
                fatal_error: None,
                singbox_error,
            };
        }
    }

    // Share-links fallback when structured normalization failed or input is not clearly sing-box
    // (e.g., JSON string/number/commented share links).
    if singbox_error.is_some() || !singbox_likely {
        let text = String::from_utf8_lossy(content);
        if let Ok(singbox_json) = ray_to_singbox_json(&text, use_xray_when_possible) {
            candidates.push(ProfileCandidate {
                parser: "V2rayParser".to_string(),
                singbox_json: Some(singbox_json),
                error: None,
                terminal: false,
            });
        }
    }

    ProfileParsePlan {
        candidates,
        fatal_error: None,
        singbox_error,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_strip_json_comments_matches_sing_comment_filter() {
        let raw = br#"#profile-title: test
// leading line comment
{
  /* block comment
     spanning lines */
  "url": "https://example.com/#frag//not-comment/*no*/",
  "single": 'keep // # /* inside single quotes */',
  "escaped": "quote \" // still string",
  "type": "direct" // trailing comment
}
"#;
        let stripped = strip_json_comments(raw);
        let text = String::from_utf8(stripped).unwrap();
        assert!(!text.contains("profile-title"));
        assert!(!text.contains("leading line comment"));
        assert!(!text.contains("spanning lines"));
        assert!(text.contains("https://example.com/#frag//not-comment/*no*/"));
        assert!(text.contains("keep // # /* inside single quotes */"));
        assert!(text.contains(r#"quote \" // still string"#));
    }

    #[test]
    fn test_parse_profile_single_pass_formats() {
        // 1. Commented Sing-box JSON
        let sb = br#"# sub header
        {
          // comment
          "outbounds": [{"type": "direct", "tag": "d"}]
        }"#;
        let plan = parse_profile(sb, false, false);
        assert_eq!(plan.candidates.len(), 1);
        assert_eq!(plan.candidates[0].parser, "SingboxParser");
        assert!(plan.candidates[0].singbox_json.is_some());
        assert!(plan.fatal_error.is_none());

        // 2. Clash YAML fast path
        let clash = br#"
proxies:
  - name: "Node1"
    type: socks5
    server: 1.2.3.4
    port: 1080
"#;
        let plan = parse_profile(clash, false, false);
        assert_eq!(plan.candidates.len(), 1);
        assert_eq!(plan.candidates[0].parser, "ClashParser");
        assert!(plan.candidates[0].terminal);
        assert!(plan.candidates[0].singbox_json.is_some());

        // 3. Clash empty proxies returns terminal Clash error
        let empty_clash = b"proxies: []\n";
        let plan = parse_profile(empty_clash, false, false);
        assert_eq!(plan.candidates.len(), 1);
        assert_eq!(plan.candidates[0].parser, "ClashParser");
        assert!(plan.candidates[0].terminal);
        assert_eq!(
            plan.candidates[0].error.as_deref(),
            Some("[ClashParser] no outbounds found")
        );

        // 4. Xray JSON fast path
        let xray = br#"{"outbounds":[{"protocol":"vless","tag":"X1","settings":{"vnext":[{"address":"x.example.com","port":443,"users":[{"id":"12345678-abcd-abcd-abcd-123456789abc","encryption":"none"}]}]}}]}"#;
        let plan = parse_profile(xray, false, false);
        assert_eq!(plan.candidates.len(), 1);
        assert_eq!(plan.candidates[0].parser, "XrayJsonParser");
        assert!(plan.candidates[0].terminal);
        assert!(plan.candidates[0].singbox_json.is_some());

        // 5. Unstructured share link
        let link = b"vless://12345678-abcd-abcd-abcd-123456789abc@example.com:443?encryption=none#L1";
        let plan = parse_profile(link, false, false);
        assert_eq!(plan.candidates.len(), 1);
        assert_eq!(plan.candidates[0].parser, "V2rayParser");
        assert!(plan.candidates[0].singbox_json.is_some());

        // 6. Unrecognized unstructured garbage
        let bad = b"not a valid config at all @@@";
        let plan = parse_profile(bad, false, false);
        assert!(plan.candidates.is_empty());
        assert_eq!(
            plan.fatal_error.as_deref(),
            Some("unable to determine config format")
        );

        // 7. Leading JSON scalar followed by share link falls back to V2rayParser
        let json_scalar_then_link = b"123\nvless://12345678-abcd-abcd-abcd-123456789abc@example.com:443?encryption=none#Fallback";
        let plan = parse_profile(json_scalar_then_link, false, false);
        assert!(plan.singbox_error.is_some());
        assert_eq!(plan.candidates.len(), 1);
        assert_eq!(plan.candidates[0].parser, "V2rayParser");
        assert!(plan.candidates[0].singbox_json.is_some());
    }
}
