package hcommon

import (
	"encoding/base64"
	"encoding/json"
)

type AppSettings struct {
	Id    string
	Value any
}

type appSettingsJSON struct {
	Id    string          `json:"id"`
	Type  string          `json:"type,omitempty"`
	Value json.RawMessage `json:"value,omitempty"`
}

func (s AppSettings) MarshalJSON() ([]byte, error) {
	env := appSettingsJSON{Id: s.Id}
	switch v := s.Value.(type) {
	case nil:
		env.Type = "nil"
	case []byte:
		env.Type = "bytes"
		raw, err := json.Marshal(base64.StdEncoding.EncodeToString(v))
		if err != nil {
			return nil, err
		}
		env.Value = raw
	case string:
		env.Type = "string"
		raw, err := json.Marshal(v)
		if err != nil {
			return nil, err
		}
		env.Value = raw
	case bool:
		env.Type = "bool"
		raw, err := json.Marshal(v)
		if err != nil {
			return nil, err
		}
		env.Value = raw
	case int:
		env.Type = "int64"
		raw, err := json.Marshal(int64(v))
		if err != nil {
			return nil, err
		}
		env.Value = raw
	case int64:
		env.Type = "int64"
		raw, err := json.Marshal(v)
		if err != nil {
			return nil, err
		}
		env.Value = raw
	default:
		env.Type = "any"
		raw, err := json.Marshal(v)
		if err != nil {
			return nil, err
		}
		env.Value = raw
	}
	return json.Marshal(env)
}

func (s *AppSettings) UnmarshalJSON(data []byte) error {
	var env appSettingsJSON
	if err := json.Unmarshal(data, &env); err != nil {
		return err
	}
	s.Id = env.Id
	switch env.Type {
	case "nil":
		s.Value = nil
	case "bytes":
		var b64 string
		if err := json.Unmarshal(env.Value, &b64); err != nil {
			return err
		}
		decoded, err := base64.StdEncoding.DecodeString(b64)
		if err != nil {
			return err
		}
		s.Value = decoded
	case "string":
		var str string
		if err := json.Unmarshal(env.Value, &str); err != nil {
			return err
		}
		s.Value = str
	case "bool":
		var b bool
		if err := json.Unmarshal(env.Value, &b); err != nil {
			return err
		}
		s.Value = b
	case "int64":
		var n int64
		if err := json.Unmarshal(env.Value, &n); err != nil {
			return err
		}
		s.Value = n
	default:
		if len(env.Value) > 0 {
			var v any
			if err := json.Unmarshal(env.Value, &v); err != nil {
				return err
			}
			s.Value = v
		}
	}
	return nil
}
