use std::path::Path;

use base64::Engine as _;
use hiddify_service_ctl::kv_store::{KvError, kv_get, kv_put_batch};
use serde::{Deserialize, Serialize};
use serde_json::Value;

const TABLE_NAME: &str = "AppSettings";

#[derive(Debug, Clone)]
pub enum SettingValue {
    Nil,
    Bytes(Vec<u8>),
    String(String),
    Bool(bool),
    Int64(i64),
    Json(Value),
}

#[derive(Serialize, Deserialize)]
struct AppSettingsWire {
    id: String,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    r#type: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    value: Option<Value>,
}

#[derive(Debug)]
pub enum SettingsError {
    NotFound,
    InvalidValue(String),
    StoreError(String),
}

impl std::fmt::Display for SettingsError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::NotFound => write!(f, "not found"),
            Self::InvalidValue(e) => write!(f, "invalid stored value: {e}"),
            Self::StoreError(e) => write!(f, "store error: {e}"),
        }
    }
}

pub fn get_setting(working_dir: &Path, id: &str) -> Result<SettingValue, SettingsError> {
    let raw = match kv_get(working_dir, TABLE_NAME, id) {
        Ok(bytes) => bytes,
        Err(KvError::NotFound(_)) => return Err(SettingsError::NotFound),
        Err(KvError::Store(e)) => return Err(SettingsError::StoreError(e)),
    };
    let wire: AppSettingsWire =
        serde_json::from_slice(&raw).map_err(|e| SettingsError::InvalidValue(e.to_string()))?;
    match wire.r#type.as_str() {
        "nil" => Ok(SettingValue::Nil),
        "bytes" => {
            let b64 = wire
                .value
                .and_then(|v| v.as_str().map(str::to_string))
                .ok_or_else(|| SettingsError::InvalidValue("expected base64 string".into()))?;
            let decoded = base64::engine::general_purpose::STANDARD
                .decode(b64.as_bytes())
                .map_err(|e| SettingsError::InvalidValue(e.to_string()))?;
            Ok(SettingValue::Bytes(decoded))
        }
        "string" => {
            let s = wire
                .value
                .and_then(|v| v.as_str().map(str::to_string))
                .unwrap_or_default();
            Ok(SettingValue::String(s))
        }
        "bool" => {
            let b = wire.value.and_then(|v| v.as_bool()).unwrap_or(false);
            Ok(SettingValue::Bool(b))
        }
        "int64" => {
            let n = wire.value.and_then(|v| v.as_i64()).unwrap_or(0);
            Ok(SettingValue::Int64(n))
        }
        _ => Ok(wire.value.map_or(SettingValue::Nil, SettingValue::Json)),
    }
}

pub fn get_string_setting(working_dir: &Path, id: &str) -> Option<String> {
    match get_setting(working_dir, id).ok()? {
        SettingValue::String(s) => Some(s),
        SettingValue::Json(Value::String(s)) => Some(s),
        _ => None,
    }
}

pub fn get_bool_setting(working_dir: &Path, id: &str) -> Option<bool> {
    match get_setting(working_dir, id).ok()? {
        SettingValue::Bool(b) => Some(b),
        SettingValue::Json(Value::Bool(b)) => Some(b),
        _ => None,
    }
}

pub fn put_settings(working_dir: &Path, items: &[(&str, SettingValue)]) -> Result<(), String> {
    let mut batch = Vec::with_capacity(items.len());
    for (id, val) in items {
        let wire = match val {
            SettingValue::Nil => AppSettingsWire {
                id: (*id).to_string(),
                r#type: "nil".to_string(),
                value: None,
            },
            SettingValue::Bytes(b) => AppSettingsWire {
                id: (*id).to_string(),
                r#type: "bytes".to_string(),
                value: Some(Value::String(
                    base64::engine::general_purpose::STANDARD.encode(b),
                )),
            },
            SettingValue::String(s) => AppSettingsWire {
                id: (*id).to_string(),
                r#type: "string".to_string(),
                value: Some(Value::String(s.clone())),
            },
            SettingValue::Bool(b) => AppSettingsWire {
                id: (*id).to_string(),
                r#type: "bool".to_string(),
                value: Some(Value::Bool(*b)),
            },
            SettingValue::Int64(n) => AppSettingsWire {
                id: (*id).to_string(),
                r#type: "int64".to_string(),
                value: Some(Value::Number((*n).into())),
            },
            SettingValue::Json(v) => AppSettingsWire {
                id: (*id).to_string(),
                r#type: "any".to_string(),
                value: Some(v.clone()),
            },
        };
        let data = serde_json::to_vec(&wire).map_err(|e| e.to_string())?;
        batch.push(((*id).to_string(), data));
    }
    kv_put_batch(working_dir, TABLE_NAME, &batch).map_err(|e| e.to_wire_string())
}
