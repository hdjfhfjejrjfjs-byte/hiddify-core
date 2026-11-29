//go:build !cgo || !((darwin && (amd64 || arm64)) || (ios && (amd64 || arm64)) || (android && (arm64 || arm || amd64 || 386)) || (windows && amd64) || (linux && (amd64 || arm64)))

package rustbridge

import (
	"bytes"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
)

func helperExecutable() (string, error) {
	binName := "hiddify-core-rs"
	if runtime.GOOS == "windows" {
		binName += ".exe"
	}
	if envBin := os.Getenv("HIDDIFY_CORE_RS_BIN"); envBin != "" {
		return envBin, nil
	}
	if exe, err := os.Executable(); err == nil {
		candidate := filepath.Join(filepath.Dir(exe), binName)
		if _, statErr := os.Stat(candidate); statErr == nil {
			return candidate, nil
		}
	}
	if pathBin, err := exec.LookPath(binName); err == nil {
		return pathBin, nil
	}
	return "", fmt.Errorf("rustbridge (!cgo): %s helper not found", binName)
}

func rawCall(op string, req []byte) ([]byte, error) {
	bin, err := helperExecutable()
	if err != nil {
		return nil, err
	}
	cmd := exec.Command(bin, "call", op)
	cmd.Stdin = bytes.NewReader(req)
	var stdout, stderr bytes.Buffer
	cmd.Stdout = &stdout
	cmd.Stderr = &stderr
	if runErr := cmd.Run(); runErr != nil {
		return nil, fmt.Errorf("rustbridge (!cgo) %q failed: %w (%s)", op, runErr, stderr.String())
	}
	return stdout.Bytes(), nil
}
