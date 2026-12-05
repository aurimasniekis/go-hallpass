package main

import (
	"context"
	"io"
	"os"
	"os/signal"
	"path/filepath"
	"syscall"

	"github.com/aurimasniekis/go-hallpass/internal/app"
)

func serveCommand() *command {
	return &command{name: "serve", summary: "run the gateway (SSH front end, data plane, background workers)", run: runServe}
}

func runServe(ctx context.Context, args []string, _, stderr io.Writer) error {
	// SIGHUP reloads the egress configuration (ADR-0069). Subscribe before anything else so an early signal neither
	// kills the process nor is lost; the buffer of one collapses a burst into one more reload.
	hup := make(chan os.Signal, 1)
	signal.Notify(hup, syscall.SIGHUP)
	defer signal.Stop(hup)
	fs := newFlagSet("serve", stderr)
	path := configFlag(fs)
	if err := parseFlags(fs, args); err != nil {
		return err
	}
	cfgPath := *path
	if cfgPath != "" {
		if abs, err := filepath.Abs(cfgPath); err == nil {
			cfgPath = abs
		}
	}
	a, err := openApp(ctx, *path, app.WithReloadSource(cfgPath, os.Environ()), app.WithReloadSignals(hup))
	if err != nil {
		return &exitError{code: 1, err: err}
	}
	defer a.Close()
	if err := a.Serve(ctx, nil); err != nil {
		return &exitError{code: 1, err: err}
	}
	return nil
}
