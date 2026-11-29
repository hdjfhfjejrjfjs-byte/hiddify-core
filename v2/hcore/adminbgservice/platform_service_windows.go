//go:build windows

package adminbgservice

import (
	"os"
	"os/signal"
	"syscall"

	"golang.org/x/sys/windows/svc"
)

type windowsServiceHandler struct {
	prg *hiddifyNext
}

func (h *windowsServiceHandler) Execute(_ []string, r <-chan svc.ChangeRequest, changes chan<- svc.Status) (bool, uint32) {
	const cmdsAccepted = svc.AcceptStop | svc.AcceptShutdown
	changes <- svc.Status{State: svc.StartPending}
	if err := h.prg.startDaemon(); err != nil {
		return false, 1
	}
	changes <- svc.Status{State: svc.Running, Accepts: cmdsAccepted}
	for c := range r {
		switch c.Cmd {
		case svc.Interrogate:
			changes <- c.CurrentStatus
		case svc.Stop, svc.Shutdown:
			changes <- svc.Status{State: svc.StopPending}
			h.prg.stopDaemon()
			return false, 0
		}
	}
	return false, 0
}

func runDaemonHost(prg *hiddifyNext) error {
	if isSvc, err := svc.IsWindowsService(); err == nil && isSvc {
		return svc.Run(osServiceName(), &windowsServiceHandler{prg: prg})
	}
	if err := prg.startDaemon(); err != nil {
		return err
	}
	sigCh := make(chan os.Signal, 1)
	signal.Notify(sigCh, os.Interrupt, syscall.SIGTERM)
	<-sigCh
	prg.stopDaemon()
	return nil
}
