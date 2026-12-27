//go:build windows

package main

import (
	"context"
	"errors"
	"os"
	"runtime"
	"sync"
	"syscall"
	"unsafe"

	"github.com/lxn/win"
	"golang.org/x/sys/windows"

	"github.com/Loki-616MU/aethermesh/cmd/internal/api"
)

const (
	msgIcon  = win.WM_APP + 1 // mouse events on the icon
	msgState = win.WM_APP + 2 // the watcher has a new state

	menuStatus = 1
	menuOpen   = 2
	menuQuit   = 3
)

func utf16(s string) *uint16 {
	p, err := windows.UTF16PtrFromString(s)
	if err != nil {
		p, _ = windows.UTF16PtrFromString("AetherMesh")
	}
	return p
}

// fatal uses a dialog because a windowsgui program has no console.
func fatal(err error) {
	win.MessageBox(0, utf16(err.Error()), utf16("AetherMesh"), win.MB_ICONERROR|win.MB_OK)
	os.Exit(1)
}

type tray struct {
	hwnd           win.HWND
	client         *api.Client
	taskbarCreated uint32

	mu      sync.Mutex // guards state and alert, written by the watcher
	current state
	alert   bool
}

func run(ctx context.Context, client *api.Client, _ bool) error {
	// One icon per user session.
	mutex, err := windows.CreateMutex(nil, false, utf16(`Local\AetherMeshTray`))
	if errors.Is(err, windows.ERROR_ALREADY_EXISTS) {
		return nil
	}
	if err == nil {
		defer windows.CloseHandle(mutex)
	}

	// A window's messages arrive only on the thread that created it.
	runtime.LockOSThread()
	defer runtime.UnlockOSThread()

	t := &tray{client: client, current: state{offline, "Connecting"}}
	// Explorer broadcasts this after a restart, when the icon must be re-added.
	t.taskbarCreated = win.RegisterWindowMessage(utf16("TaskbarCreated"))
	instance := win.GetModuleHandle(nil)
	class := win.WNDCLASSEX{LpfnWndProc: syscall.NewCallback(t.windowProc), HInstance: instance, LpszClassName: utf16("AetherMeshTray")}
	class.CbSize = uint32(unsafe.Sizeof(class))
	if win.RegisterClassEx(&class) == 0 {
		return errors.New("cannot register the tray window class")
	}
	// A hidden top-level window: message-only windows get no broadcasts.
	t.hwnd = win.CreateWindowEx(0, class.LpszClassName, utf16("AetherMesh"), 0, 0, 0, 0, 0, 0, 0, instance, nil)
	if t.hwnd == 0 {
		return errors.New("cannot create the tray window")
	}
	// This may fail at logon if Explorer is not up yet; TaskbarCreated follows.
	t.notify(win.NIM_ADD, false)

	ctx, cancel := context.WithCancel(ctx)
	defer cancel()
	go watchHealth(ctx, client, pollInterval, func(s state, alert bool) {
		t.mu.Lock()
		t.current, t.alert = s, t.alert || alert
		t.mu.Unlock()
		win.PostMessage(t.hwnd, msgState, 0, 0)
	})
	context.AfterFunc(ctx, func() { win.PostMessage(t.hwnd, win.WM_CLOSE, 0, 0) })

	var msg win.MSG
	for win.GetMessage(&msg, 0, 0, 0) > 0 {
		win.TranslateMessage(&msg)
		win.DispatchMessage(&msg)
	}
	return nil
}

func (t *tray) windowProc(hwnd win.HWND, msg uint32, wParam, lParam uintptr) uintptr {
	switch msg {
	case msgIcon:
		switch uint32(lParam) {
		case win.WM_LBUTTONUP:
			t.open()
		case win.WM_RBUTTONUP:
			t.menu()
		}
		return 0
	case msgState:
		t.mu.Lock()
		alert := t.alert
		t.alert = false
		t.mu.Unlock()
		t.notify(win.NIM_MODIFY, alert)
		return 0
	case win.WM_CLOSE:
		win.DestroyWindow(hwnd)
		return 0
	case win.WM_DESTROY:
		t.notify(win.NIM_DELETE, false)
		win.PostQuitMessage(0)
		return 0
	case t.taskbarCreated:
		if msg != 0 {
			t.notify(win.NIM_ADD, false)
			return 0
		}
	}
	return win.DefWindowProc(hwnd, msg, wParam, lParam)
}

func (t *tray) state() state {
	t.mu.Lock()
	defer t.mu.Unlock()
	return t.current
}

func (t *tray) notify(action uint32, alert bool) {
	s := t.state()
	icon := map[health]uintptr{healthy: win.IDI_SHIELD, degraded: win.IDI_WARNING, offline: win.IDI_ERROR}[s.health]
	data := win.NOTIFYICONDATA{
		HWnd: t.hwnd, UID: 1, UFlags: win.NIF_MESSAGE | win.NIF_ICON | win.NIF_TIP,
		UCallbackMessage: msgIcon, HIcon: win.LoadIcon(0, win.MAKEINTRESOURCE(icon)),
	}
	data.CbSize = uint32(unsafe.Sizeof(data))
	copyUTF16(data.SzTip[:], "AetherMesh: "+s.text)
	if alert {
		data.UFlags |= win.NIF_INFO
		data.DwInfoFlags = win.NIIF_INFO
		if s.health != healthy {
			data.DwInfoFlags = win.NIIF_WARNING
		}
		copyUTF16(data.SzInfoTitle[:], "AetherMesh")
		copyUTF16(data.SzInfo[:], s.text)
	}
	win.Shell_NotifyIcon(action, &data)
}

// copyUTF16 truncates s to fit dst with its terminating zero.
func copyUTF16(dst []uint16, s string) {
	u, err := windows.UTF16FromString(s)
	if err != nil {
		return
	}
	copy(dst[:len(dst)-1], u)
}

func (t *tray) open() {
	win.ShellExecute(t.hwnd, utf16("open"), utf16(t.client.URL()), nil, nil, win.SW_SHOWNORMAL)
}

func (t *tray) menu() {
	menu := win.CreatePopupMenu()
	if menu == 0 {
		return
	}
	defer win.DestroyMenu(menu)
	for i, item := range []struct {
		id    uint32
		text  string
		state uint32
	}{
		{menuStatus, t.state().text, win.MFS_DISABLED},
		{menuOpen, "Open dashboard", win.MFS_DEFAULT},
		{menuQuit, "Quit", win.MFS_ENABLED},
	} {
		info := win.MENUITEMINFO{FMask: win.MIIM_ID | win.MIIM_STATE | win.MIIM_STRING, WID: item.id, FState: item.state, DwTypeData: utf16(item.text)}
		info.CbSize = uint32(unsafe.Sizeof(info))
		win.InsertMenuItem(menu, uint32(i), true, &info)
	}
	var at win.POINT
	win.GetCursorPos(&at)
	// Both calls are needed for the menu to close when the user clicks elsewhere.
	win.SetForegroundWindow(t.hwnd)
	choice := win.TrackPopupMenu(menu, win.TPM_RETURNCMD|win.TPM_NONOTIFY|win.TPM_RIGHTBUTTON, at.X, at.Y, 0, t.hwnd, nil)
	win.PostMessage(t.hwnd, win.WM_NULL, 0, 0)
	switch choice {
	case menuOpen:
		t.open()
	case menuQuit:
		win.DestroyWindow(t.hwnd)
	}
}
