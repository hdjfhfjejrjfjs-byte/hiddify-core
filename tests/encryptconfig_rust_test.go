package tests

import (
	"crypto/rand"
	"encoding/base64"
	"os"
	"os/exec"
	"path/filepath"
	"testing"

	"github.com/sagernet/sing-box/hiddify/secret"
)

func TestRustEncryptConfigCompatibleWithSingBoxSecret(t *testing.T) {
	keyBytes := make([]byte, 32)
	if _, err := rand.Read(keyBytes); err != nil {
		t.Fatal(err)
	}
	keyB64 := base64.StdEncoding.EncodeToString(keyBytes)

	manifest, err := filepath.Abs("../cmd/internal/encryptconfig/Cargo.toml")
	if err != nil {
		t.Fatal(err)
	}

	for _, tc := range []struct {
		name     string
		envVal   string
		expected string
	}{
		{
			name:     "raw_json",
			envVal:   ` {"SponsorId":"HiddifyTest","PropagationChannelId":"ABC"} `,
			expected: `{"SponsorId":"HiddifyTest","PropagationChannelId":"ABC"}`,
		},
		{
			name:     "base64_json",
			envVal:   base64.StdEncoding.EncodeToString([]byte(`{"SponsorId":"FromBase64"}`)),
			expected: `{"SponsorId":"FromBase64"}`,
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			cmd := exec.Command("cargo", "run", "--quiet", "--release", "--manifest-path", manifest)
			cmd.Env = append(os.Environ(),
				"PATH="+os.Getenv("HOME")+"/.cargo/bin:"+os.Getenv("PATH"),
				"HIDDIFY_SECRET_KEY="+keyB64,
				"PSIPHON_CONFIG="+tc.envVal,
			)
			out, err := cmd.CombinedOutput()
			if err != nil {
				t.Fatalf("rust encryptconfig failed: %v (%s)", err, string(out))
			}
			plaintext, ok := secret.TryDecryptWithKey(keyB64, string(out))
			if !ok {
				t.Fatalf("sing-box secret.TryDecryptWithKey rejected rust ciphertext: %s", string(out))
			}
			if string(plaintext) != tc.expected {
				t.Fatalf("decrypted mismatch: got %q, want %q", string(plaintext), tc.expected)
			}
		})
	}
}
