package hcore

import (
	"context"
	"fmt"
	"os"
	"path/filepath"
	"runtime"
	"runtime/pprof"
	"slices"
	"strings"
	"time"

	"github.com/hiddify/hiddify-core/internal/rustbridge"
	"github.com/hiddify/hiddify-core/v2/hcommon/constants"
	E "github.com/sagernet/sing/common/exceptions"
)

var liveCrashFiles = append(setupStderrFiles(),
	"stderr.log", "stderr2.log", "CrashReport-.log", "network_extension_error.log",
)

func setupStderrFiles() []string {
	modes := make([]int32, 0, len(SetupMode_name))
	for mode := range SetupMode_name {
		modes = append(modes, mode)
	}
	slices.Sort(modes)
	files := make([]string, 0, len(modes))
	for _, mode := range modes {
		files = append(files, "data/stderr"+SetupMode_name[mode]+".log")
	}
	return files
}

const goroutineSnapshotInterval = time.Minute

func goroutineSnapshotPath(workingPath string, mode SetupMode) string {
	return filepath.Join(workingPath, "data", fmt.Sprintf("goroutines-%s.txt", strings.ToLower(mode.String())))
}

func goroutinePreviousPath(workingPath string, mode SetupMode) string {
	return filepath.Join(workingPath, "data", fmt.Sprintf("goroutines-%s.previous.txt", strings.ToLower(mode.String())))
}

func keepPreviousGoroutineSnapshot(workingPath string, mode SetupMode) {
	snapshot := goroutineSnapshotPath(workingPath, mode)
	if _, err := os.Stat(snapshot); err != nil {
		return
	}
	os.Rename(snapshot, goroutinePreviousPath(workingPath, mode))
}

func writeGoroutineSnapshots(ctx context.Context, workingPath string, mode SetupMode) {
	ticker := time.NewTicker(goroutineSnapshotInterval)
	defer ticker.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-ticker.C:
		}
		if !slices.Contains(running, static.CoreState) {
			continue
		}
		os.MkdirAll(filepath.Join(workingPath, "data"), 0o755)
		os.WriteFile(goroutineSnapshotPath(workingPath, mode), []byte(time.Now().UTC().Format(time.RFC3339)+"\n\n"+goroutineDump()), 0o644)
	}
}

func goroutineDump() string {
	var dump strings.Builder
	pprof.Lookup("goroutine").WriteTo(&dump, 1)
	return dump.String()
}

func listCrashReports(workingPath string) []*CrashReport {
	entries, err := rustbridge.ListCrashReports(workingPath, liveCrashFiles)
	if err != nil {
		return nil
	}
	reports := make([]*CrashReport, 0, len(entries))
	for _, e := range entries {
		reports = append(reports, &CrashReport{
			Name:      e.Name,
			CrashedAt: e.CrashedAt,
			Source:    e.Source,
			IsCrash:   e.IsCrash,
		})
	}
	return reports
}

func addAppSummary(metadata map[string]any, appInfo []byte) {
	rustbridge.AddAppSummary(metadata, appInfo)
}

func appRelativePath(path string) string {
	return rustbridge.AppRelativePath(path)
}

func reportName(workingPath, stamp string, inline, copyOfLast bool) string {
	return rustbridge.ReportName(workingPath, stamp, inline, copyOfLast)
}

func (s *CoreService) ExportDiagnostics(ctx context.Context, req *ExportDiagnosticsRequest) (*ExportDiagnosticsResponse, error) {
	path, encrypted, err := exportDiagnostics(sWorkingPath, sTempPath, req)
	if err != nil {
		return nil, err
	}
	response := &ExportDiagnosticsResponse{Path: path, Encrypted: encrypted}
	if req.Inline {
		response.Content, err = os.ReadFile(path)
		if err != nil {
			return nil, E.Cause(err, "read the diagnostics zip")
		}
	}
	return response, nil
}

func exportDiagnostics(workingPath, tempPath string, req *ExportDiagnosticsRequest) (string, bool, error) {
	if req == nil {
		req = &ExportDiagnosticsRequest{}
	}
	path, encrypted, err := rustbridge.ExportDiagnostics(rustbridge.ExportDiagnosticsInput{
		WorkingPath:        workingPath,
		TempPath:           tempPath,
		DestinationPath:    req.DestinationPath,
		Inline:             req.Inline,
		GenericFiles:       req.GenericFiles,
		ExtraFiles:         req.ExtraFiles,
		Mode:               sSetupMode.String(),
		OS:                 runtime.GOOS,
		Arch:               runtime.GOARCH,
		CoreVersion:        constants.Version,
		CoreCommit:         constants.Commit(),
		GoVersion:          runtime.Version(),
		CoreState:          static.CoreState.String(),
		NetworkDiagnostics: networkDiagnostics(),
		LiveCrashFiles:     liveCrashFiles,
	})
	if err != nil {
		return "", false, E.Cause(err, "export diagnostics")
	}
	return path, encrypted, nil
}
