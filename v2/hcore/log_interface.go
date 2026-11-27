package hcore

import (
	"os"

	daemon "github.com/sagernet/sing-box/daemon"
	"github.com/sagernet/sing-box/log"
)

var _ log.PlatformWriter = (*LogInterface)(nil)

type LogInterface struct{}

func (h *LogInterface) ServiceStop() error {
	return nil
}

func (h *LogInterface) ServiceReload() error {
	return nil
}

func (h *LogInterface) SystemProxyStatus() (*daemon.SystemProxyStatus, error) {
	return nil, nil
}

func (h *LogInterface) SetSystemProxyEnabled(enabled bool) error {
	return nil
}

func (h *LogInterface) TriggerNativeCrash() error {
	return nil
}

func (h *LogInterface) ConnectSSHAgent() (int32, error) {
	return 0, os.ErrInvalid
}

func (h *LogInterface) WriteDebugMessage(message string) {
	h.WriteMessage(log.LevelDebug, message)
}

func (h *LogInterface) WriteMessage(level log.Level, message string) {
	// Must not call Log: it writes to the sing-box logger, whose platform
	// writer calls back here in debug mode, recursing forever.
	publishLog(convertLogLevel(level), LogType_SERVICE, message)
}

func convertLogLevel(level log.Level) LogLevel {
	switch level {
	case log.LevelDebug:
		return LogLevel_DEBUG
	case log.LevelInfo:
		return LogLevel_INFO
	case log.LevelWarn:
		return LogLevel_WARNING
	case log.LevelError:
		return LogLevel_ERROR
	case log.LevelFatal:
		return LogLevel_FATAL
	}
	return LogLevel(log.LevelDebug)
}
