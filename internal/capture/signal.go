package capture

import (
	"os"
	"os/signal"
	"syscall"
)

func installSignals() {
	ch := make(chan os.Signal, 1)
	signal.Notify(ch, syscall.SIGUSR1)
	go func() {
		for range ch {
			sigusr1.Store(true)
		}
	}()
}
