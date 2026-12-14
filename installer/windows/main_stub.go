//go:build !windows

package main

import (
	"encoding/json"
	"flag"
	"fmt"
	"os"
)

func main() {
	selfCheck := flag.Bool("self-check", false, "run embedded key self-check")
	headless := flag.Bool("headless", false, "run action without GUI")
	action := flag.String("action", "install", "install|update|repair|uninstall")
	installDir := flag.String("install-dir", "", "target install directory")
	launcherDir := flag.String("launcher-dir", "", "target launcher directory")
	manifestFile := flag.String("manifest-file", "", "local signed manifest file")
	archiveFile := flag.String("archive-file", "", "local agent.tar.gz archive")
	reportFile := flag.String("report-file", "", "optional JSON report output path")
	skipNodeCheck := flag.Bool("skip-node-check", false, "skip node.exe check for offline tests")
	flag.Parse()

	opts := ActionOptions{
		Action:        *action,
		InstallDir:    *installDir,
		LauncherDir:   *launcherDir,
		ManifestFile:  *manifestFile,
		ArchiveFile:   *archiveFile,
		SkipNodeCheck: *skipNodeCheck,
	}
	if *selfCheck {
		opts.Action = "self-check"
	} else if !*headless {
		fmt.Fprintln(os.Stderr, "GUI wizard is built for Windows (GOOS=windows). Use --self-check or --headless on Linux.")
		os.Exit(2)
	}
	report := RunAction(opts)
	raw, _ := json.MarshalIndent(report, "", "  ")
	if *reportFile != "" {
		_ = os.WriteFile(*reportFile, raw, 0o600)
	}
	fmt.Println(string(raw))
	if !report.OK {
		os.Exit(1)
	}
}
