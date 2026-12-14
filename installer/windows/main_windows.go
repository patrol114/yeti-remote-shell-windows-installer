//go:build windows

package main

import (
	"encoding/json"
	"flag"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"syscall"
	"unsafe"
)

var (
	user32               = syscall.NewLazyDLL("user32.dll")
	gdi32                = syscall.NewLazyDLL("gdi32.dll")
	kernel32             = syscall.NewLazyDLL("kernel32.dll")
	comctl32             = syscall.NewLazyDLL("comctl32.dll")
	procRegisterClassExW = user32.NewProc("RegisterClassExW")
	procCreateWindowExW  = user32.NewProc("CreateWindowExW")
	procDefWindowProcW   = user32.NewProc("DefWindowProcW")
	procShowWindow       = user32.NewProc("ShowWindow")
	procUpdateWindow     = user32.NewProc("UpdateWindow")
	procGetMessageW      = user32.NewProc("GetMessageW")
	procTranslateMessage = user32.NewProc("TranslateMessage")
	procDispatchMessageW = user32.NewProc("DispatchMessageW")
	procPostQuitMessage  = user32.NewProc("PostQuitMessage")
	procSendMessageW     = user32.NewProc("SendMessageW")
	procSetWindowTextW   = user32.NewProc("SetWindowTextW")
	procEnableWindow     = user32.NewProc("EnableWindow")
	procLoadIconW        = user32.NewProc("LoadIconW")
	procLoadCursorW      = user32.NewProc("LoadCursorW")
	procGetModuleHandleW = kernel32.NewProc("GetModuleHandleW")
	procCreateSolidBrush = gdi32.NewProc("CreateSolidBrush")
	procCreateFontW      = gdi32.NewProc("CreateFontW")
	procSetTextColor     = gdi32.NewProc("SetTextColor")
	procSetBkColor       = gdi32.NewProc("SetBkColor")
	procInitCommonCtrls  = comctl32.NewProc("InitCommonControlsEx")
)

const (
	wsOverlappedWindow = 0x00CF0000
	wsMaximizeBox      = 0x00010000
	wsTabStop          = 0x00010000
	wsThickFrame       = 0x00040000
	wsChild            = 0x40000000
	wsVisible          = 0x10000000
	wsVScroll          = 0x00200000
	wsBorder           = 0x00800000
	esMultiline        = 0x0004
	esAutoVScroll      = 0x0040
	esReadOnly         = 0x0800
	bsPushButton       = 0x0000
	wmDestroy          = 0x0002
	wmCommand          = 0x0111
	wmCtlColorStatic   = 0x0138
	wmCtlColorEdit     = 0x0133
	wmSetFont          = 0x0030
	wmUser             = 0x0400
	pbmSetRange32      = wmUser + 6
	pbmSetPos          = wmUser + 2
	swShowDefault      = 10
	idcArrow           = 32512
	idiApplication     = 32512
	idBtnInstall       = 1001
	idBtnRepair        = 1002
	idBtnUninstall     = 1003
	idBtnSetup         = 1004
	idBtnClose         = 1005
)

type wndClassExW struct {
	cbSize        uint32
	style         uint32
	lpfnWndProc   uintptr
	cbClsExtra    int32
	cbWndExtra    int32
	hInstance     syscall.Handle
	hIcon         syscall.Handle
	hCursor       syscall.Handle
	hbrBackground syscall.Handle
	lpszMenuName  *uint16
	lpszClassName *uint16
	hIconSm       syscall.Handle
}

type msgStruct struct {
	hwnd    syscall.Handle
	message uint32
	wParam  uintptr
	lParam  uintptr
	time    uint32
	pt      struct{ x, y int32 }
}

type initCommonControlsExStruct struct {
	dwSize uint32
	dwICC  uint32
}

var (
	mainHwnd     syscall.Handle
	logHwnd      syscall.Handle
	progressHwnd syscall.Handle
	btnInstall   syscall.Handle
	btnRepair    syscall.Handle
	btnUninstall syscall.Handle
	btnSetup     syscall.Handle
	bgBrush      syscall.Handle
	cardBrush    syscall.Handle
	uiFont       syscall.Handle
	monoFont     syscall.Handle
	lastLauncher string
	logLines     []string
	busy         bool
)

func utf16Ptr(s string) *uint16 {
	p, _ := syscall.UTF16PtrFromString(s)
	return p
}

func defaultDirs() (string, string) {
	localAppData := os.Getenv("LOCALAPPDATA")
	if localAppData == "" {
		home, _ := os.UserHomeDir()
		localAppData = filepath.Join(home, "AppData", "Local")
	}
	return filepath.Join(localAppData, "YetiRemoteShell"), filepath.Join(localAppData, "Programs", "YetiRemoteShell")
}

func appendGuiLog(line string) {
	logLines = append(logLines, line)
	text := strings.Join(logLines, "\r\n")
	if logHwnd != 0 {
		procSetWindowTextW.Call(uintptr(logHwnd), uintptr(unsafe.Pointer(utf16Ptr(text))))
	}
}

func setButtonsEnabled(enabled bool) {
	val := uintptr(0)
	if enabled {
		val = 1
	}
	for _, h := range []syscall.Handle{btnInstall, btnRepair, btnUninstall} {
		if h != 0 {
			procEnableWindow.Call(uintptr(h), val)
		}
	}
}

func runGuiAction(action string) {
	if busy {
		return
	}
	busy = true
	setButtonsEnabled(false)
	installDir, launcherDir := defaultDirs()
	appendGuiLog(fmt.Sprintf("--- Starting %s ---", action))
	procSendMessageW.Call(uintptr(progressHwnd), pbmSetPos, 10, 0)

	go func() {
		report := RunAction(ActionOptions{
			Action:      action,
			InstallDir:  installDir,
			LauncherDir: launcherDir,
			OnLog: func(step, total int, message string) {
				pct := uintptr((step * 100) / total)
				procSendMessageW.Call(uintptr(progressHwnd), pbmSetPos, pct, 0)
				appendGuiLog(fmt.Sprintf("[%d/%d] %s", step, total, message))
			},
		})
		if report.OK {
			lastLauncher = report.LauncherPath
			procSendMessageW.Call(uintptr(progressHwnd), pbmSetPos, 100, 0)
			if btnSetup != 0 && lastLauncher != "" {
				procEnableWindow.Call(uintptr(btnSetup), 1)
			}
		} else {
			appendGuiLog("[ERROR] " + report.Error)
		}
		busy = false
		setButtonsEnabled(true)
	}()
}

func wndProc(hwnd syscall.Handle, msg uint32, wParam, lParam uintptr) uintptr {
	switch msg {
	case wmCtlColorStatic:
		// Jasny tekst na ciemnym tle granatowym Yeti Remote Shell (#08111f).
		procSetTextColor.Call(wParam, 0x00F0E8E2)
		procSetBkColor.Call(wParam, 0x001F1108)
		return uintptr(bgBrush)
	case wmCtlColorEdit:
		// Dziennik kroków na karcie #0f1d33 z jasnym tekstem.
		procSetTextColor.Call(wParam, 0x00DCE6D4)
		procSetBkColor.Call(wParam, 0x00331D0F)
		return uintptr(cardBrush)
	case wmCommand:
		id := wParam & 0xFFFF
		switch id {
		case idBtnInstall:
			runGuiAction("install")
			return 0
		case idBtnRepair:
			runGuiAction("repair")
			return 0
		case idBtnUninstall:
			runGuiAction("uninstall")
			return 0
		case idBtnSetup:
			if lastLauncher != "" {
				_ = exec.Command("cmd.exe", "/c", "start", "", lastLauncher, "setup").Start()
			}
			return 0
		case idBtnClose:
			procPostQuitMessage.Call(0)
			return 0
		}
	case wmDestroy:
		procPostQuitMessage.Call(0)
		return 0
	}
	ret, _, _ := procDefWindowProcW.Call(uintptr(hwnd), uintptr(msg), wParam, lParam)
	return ret
}

func main() {
	selfCheck := flag.Bool("self-check", false, "run embedded key self-check")
	headless := flag.Bool("headless", false, "run action without GUI")
	action := flag.String("action", "install", "install|update|repair|uninstall")
	installDirFlag := flag.String("install-dir", "", "target install directory")
	launcherDirFlag := flag.String("launcher-dir", "", "target launcher directory")
	manifestFile := flag.String("manifest-file", "", "local signed manifest file")
	archiveFile := flag.String("archive-file", "", "local agent.tar.gz archive")
	reportFile := flag.String("report-file", "", "optional JSON report output path")
	skipNodeCheck := flag.Bool("skip-node-check", false, "skip node.exe check for offline tests")
	flag.Parse()

	if *selfCheck || *headless {
		installDir, launcherDir := defaultDirs()
		if *installDirFlag != "" {
			installDir = *installDirFlag
		}
		if *launcherDirFlag != "" {
			launcherDir = *launcherDirFlag
		}
		act := *action
		if *selfCheck {
			act = "self-check"
		}
		report := RunAction(ActionOptions{
			Action:        act,
			InstallDir:    installDir,
			LauncherDir:   launcherDir,
			ManifestFile:  *manifestFile,
			ArchiveFile:   *archiveFile,
			SkipNodeCheck: *skipNodeCheck,
		})
		raw, _ := json.MarshalIndent(report, "", "  ")
		if *reportFile != "" {
			_ = os.WriteFile(*reportFile, raw, 0o600)
		}
		fmt.Println(string(raw))
		if !report.OK {
			os.Exit(1)
		}
		return
	}

	icc := initCommonControlsExStruct{dwSize: uint32(unsafe.Sizeof(initCommonControlsExStruct{})), dwICC: 0x00000020}
	procInitCommonCtrls.Call(uintptr(unsafe.Pointer(&icc)))

	hInstRaw, _, _ := procGetModuleHandleW.Call(0)
	hInst := syscall.Handle(hInstRaw)
	bgBrushRaw, _, _ := procCreateSolidBrush.Call(0x001F1108)   // BGR dla #08111f
	cardBrushRaw, _, _ := procCreateSolidBrush.Call(0x00331D0F) // BGR dla #0f1d33
	bgBrush = syscall.Handle(bgBrushRaw)
	cardBrush = syscall.Handle(cardBrushRaw)
	uiFontRaw, _, _ := procCreateFontW.Call(uintptr(^uint32(15)+1), 0, 0, 0, 400, 0, 0, 0, 1, 0, 0, 5, 0, uintptr(unsafe.Pointer(utf16Ptr("Segoe UI"))))
	monoFontRaw, _, _ := procCreateFontW.Call(uintptr(^uint32(13)+1), 0, 0, 0, 400, 0, 0, 0, 1, 0, 0, 5, 0, uintptr(unsafe.Pointer(utf16Ptr("Consolas"))))
	uiFont = syscall.Handle(uiFontRaw)
	monoFont = syscall.Handle(monoFontRaw)

	iconRaw, _, _ := procLoadIconW.Call(0, idiApplication)
	cursorRaw, _, _ := procLoadCursorW.Call(0, idcArrow)
	className := utf16Ptr("YetiRemoteShellSetupWindow")

	wc := wndClassExW{
		cbSize:        uint32(unsafe.Sizeof(wndClassExW{})),
		lpfnWndProc:   syscall.NewCallback(wndProc),
		hInstance:     hInst,
		hIcon:         syscall.Handle(iconRaw),
		hIconSm:       syscall.Handle(iconRaw),
		hCursor:       syscall.Handle(cursorRaw),
		hbrBackground: bgBrush,
		lpszClassName: className,
	}
	procRegisterClassExW.Call(uintptr(unsafe.Pointer(&wc)))

	style := uintptr((wsOverlappedWindow &^ wsMaximizeBox) &^ wsThickFrame)
	hwndRaw, _, _ := procCreateWindowExW.Call(
		0,
		uintptr(unsafe.Pointer(className)),
		uintptr(unsafe.Pointer(utf16Ptr("Yeti Remote Shell — Windows Setup (Preview)"))),
		style,
		120, 120, 640, 440,
		0, 0, uintptr(hInst), 0,
	)
	mainHwnd = syscall.Handle(hwndRaw)

	createCtrl := func(cls, title string, st uintptr, x, y, w, h, id uintptr, font syscall.Handle) syscall.Handle {
		raw, _, _ := procCreateWindowExW.Call(
			0, uintptr(unsafe.Pointer(utf16Ptr(cls))), uintptr(unsafe.Pointer(utf16Ptr(title))),
			st, x, y, w, h, uintptr(mainHwnd), id, uintptr(hInst), 0,
		)
		if font != 0 {
			procSendMessageW.Call(raw, wmSetFont, uintptr(font), 1)
		}
		return syscall.Handle(raw)
	}

	createCtrl("STATIC", "Yeti Remote Shell — Device Agent Installer (Preview)", wsChild|wsVisible, 20, 16, 580, 24, 0, uiFont)
	createCtrl("STATIC", "Verifies Ed25519 manifest and archive SHA-256 before installing. Preserves existing pairing.", wsChild|wsVisible, 20, 42, 580, 22, 0, uiFont)

	btnInstall = createCtrl("BUTTON", "Install / Update", wsChild|wsVisible|bsPushButton|wsTabStop, 20, 76, 140, 34, idBtnInstall, uiFont)
	btnRepair = createCtrl("BUTTON", "Repair", wsChild|wsVisible|bsPushButton|wsTabStop, 172, 76, 100, 34, idBtnRepair, uiFont)
	btnUninstall = createCtrl("BUTTON", "Uninstall", wsChild|wsVisible|bsPushButton|wsTabStop, 284, 76, 100, 34, idBtnUninstall, uiFont)
	btnSetup = createCtrl("BUTTON", "Launch Pairing", wsChild|wsVisible|bsPushButton|wsTabStop, 396, 76, 128, 34, idBtnSetup, uiFont)
	procEnableWindow.Call(uintptr(btnSetup), 0)
	createCtrl("BUTTON", "Close", wsChild|wsVisible|bsPushButton|wsTabStop, 536, 76, 72, 34, idBtnClose, uiFont)

	progressHwnd = createCtrl("msctls_progress32", "", wsChild|wsVisible, 20, 124, 588, 18, 0, 0)
	procSendMessageW.Call(uintptr(progressHwnd), pbmSetRange32, 0, 100)

	logHwnd = createCtrl("EDIT", "Ready. Choose Install / Update, Repair, or Uninstall.\r\nRecommended stable Windows option remains install.ps1.", wsChild|wsVisible|wsBorder|wsVScroll|esMultiline|esAutoVScroll|esReadOnly, 20, 154, 588, 228, 0, monoFont)
	createCtrl("STATIC", "by patrol114", wsChild|wsVisible, 20, 394, 588, 18, 0, uiFont)

	procShowWindow.Call(uintptr(mainHwnd), swShowDefault)
	procUpdateWindow.Call(uintptr(mainHwnd))

	var m msgStruct
	for {
		ret, _, _ := procGetMessageW.Call(uintptr(unsafe.Pointer(&m)), 0, 0, 0)
		if int32(ret) <= 0 {
			break
		}
		procTranslateMessage.Call(uintptr(unsafe.Pointer(&m)))
		procDispatchMessageW.Call(uintptr(unsafe.Pointer(&m)))
	}
}
