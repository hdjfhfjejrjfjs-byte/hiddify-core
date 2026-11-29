//go:build !windows

package adminbgservice

import (
	"os"
	"os/signal"
	"syscall"
)

func runDaemonHost(prg *hiddifyNext) error {
	if err := prg.startDaemon(); err != nil {
		return err
	}
	sigCh := make(chan os.Signal, 1)
	signal.Notify(sigCh, syscall.SIGINT, syscall.SIGTERM)
	<-sigCh
	prg.stopDaemon()
	return nil
}
