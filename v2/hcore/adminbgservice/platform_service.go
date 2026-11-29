package adminbgservice

import (
	"fmt"
	"log"
	"net"
	"os"
	"path/filepath"
	"runtime"

	"github.com/hiddify/hiddify-core/internal/rustbridge"
	"github.com/hiddify/hiddify-core/v2/hcore"
	"github.com/hiddify/hiddify-core/v2/hcore/adminbg"
	"github.com/hiddify/hiddify-core/v2/hcore/hprocess"
	"google.golang.org/grpc"
)

type hiddifyNext struct {
	adminBg *hiddifyAdminBG
	secret  string
	server  *grpc.Server
}

var port int = 18020

func allowAdminBgMethod(method string) error {
	switch method {
	case HiddifyAdminBG_Start_FullMethodName, HiddifyAdminBG_Reload_FullMethodName, HiddifyAdminBG_Restart_FullMethodName,
		HiddifyAdminBG_Stop_FullMethodName, HiddifyAdminBG_Status_FullMethodName,
		HiddifyAdminBG_Exit_FullMethodName:
		return nil
	}
	return adminbg.AllowCoreMethod(method)
}

func CleanupLeftovers() {
	_, work := fullCoreDirectories()
	hcore.CleanupLeftovers(work, func(_ hcore.LogLevel, message string) { log.Print(message) })
}

func (m *hiddifyNext) StartAdminBgGrpcServer(listenAddressG string) (*grpc.Server, error) {
	CleanupLeftovers()
	lis, err := net.Listen("tcp", listenAddressG)
	if err != nil {
		log.Printf("failed to listen: %v", err)
		return nil, err
	}
	var serverOptions []grpc.ServerOption
	if m.secret != "" {
		serverOptions = adminbg.ServerOptions(m.secret, allowAdminBgMethod)
	}
	s := grpc.NewServer(serverOptions...)
	m.adminBg = &hiddifyAdminBG{}
	m.server = s
	RegisterHiddifyAdminBGServer(s, m.adminBg)
	if m.secret != "" {
		adminbg.RegisterControl(s)
	}

	log.Printf("Server listening on %s", listenAddressG)
	go func() {
		if err := s.Serve(lis); err != nil {
			log.Printf("failed to serve: %v", err)
		}
		log.Printf("Server stopped")
	}()
	return s, nil
}

func (m *hiddifyNext) startDaemon() error {
	if err := WriteRunningBinaryStamp(); err != nil {
		return fmt.Errorf("record tunnel binary stamp: %w", err)
	}
	if secret, err := LoadControlSecret(); err == nil {
		m.secret = secret
	} else if os.IsNotExist(err) {
		log.Printf("tunnel control secret missing; gRPC is unauthenticated until reinstall")
	} else {
		return err
	}
	_, err := m.StartAdminBgGrpcServer(fmt.Sprintf("127.0.0.1:%d", port))
	return err
}

func (m *hiddifyNext) stopDaemon() {
	if m.adminBg != nil {
		_, _ = m.adminBg.Stop(nil, nil)
	}
	if m.server != nil {
		m.server.Stop()
	}
}

func getCurrentExecutableDirectory() string {
	executablePath, err := os.Executable()
	if err != nil {
		return ""
	}
	return filepath.Dir(executablePath)
}

func serviceDataDirectory() string {
	if runtime.GOOS != "darwin" {
		return controlDataDir()
	}
	return dataDirectoryFor(getCurrentExecutableDirectory())
}

func dataDirectoryFor(directory string) string {
	if filepath.Base(directory) == "MacOS" && filepath.Base(filepath.Dir(directory)) == "Contents" &&
		filepath.Ext(filepath.Dir(filepath.Dir(directory))) == ".app" {
		return filepath.Join(filepath.Dir(filepath.Dir(filepath.Dir(directory))), "data")
	}
	return directory
}

func installOwner() string {
	if owner := os.Getenv("HIDDIFY_ADMIN_BG_OWNER"); owner != "" {
		return owner
	}
	if owner := os.Getenv("HIDDIFY_TUNNEL_OWNER"); owner != "" {
		return owner
	}
	if owner := os.Getenv("USERNAME"); owner != "" {
		return owner
	}
	return os.Getenv("USER")
}

func osServiceName() string {
	return "HiddifyAdminBG"
}

func StartAdminBgService(goArg string) (int, string) {
	if len(goArg) > 0 && goArg != "run" {
		exe, _ := os.Executable()
		return rustbridge.ServiceControl(goArg, exe, installOwner())
	}

	dataDirectory := serviceDataDirectory()
	if err := os.MkdirAll(dataDirectory, 0o755); err != nil {
		return 3, fmt.Sprintf("Error: %v", err)
	}
	if err := os.Chdir(dataDirectory); err != nil {
		return 3, fmt.Sprintf("Error: %v", err)
	}
	hprocess.RaisePriority()

	prg := &hiddifyNext{}
	if err := runDaemonHost(prg); err != nil {
		log.Printf("Error: %v", err)
		return 3, fmt.Sprintf("Error: %v", err)
	}
	return 0, ""
}
