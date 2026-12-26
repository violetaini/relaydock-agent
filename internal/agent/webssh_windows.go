package agent

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"sync"
	"unsafe"

	"golang.org/x/sys/windows"
)

var webSSHConPTY = windows.NewLazySystemDLL("kernel32.dll").NewProc("CreatePseudoConsole")

func protectDefaultWebSSHConfig(string) {}

func windowsWebSSHPowerShell() (string, string) {
	if webSSHConPTY.Find() != nil {
		return "", "windows_conpty_unavailable"
	}
	systemDir, err := windows.GetSystemDirectory()
	if err != nil {
		return "", "windows_powershell_unavailable"
	}
	path := filepath.Join(systemDir, "WindowsPowerShell", "v1.0", "powershell.exe")
	if info, err := os.Stat(path); err != nil || !info.Mode().IsRegular() {
		return "", "windows_powershell_unavailable"
	}
	return path, ""
}

func webSSHWorkerDiagnostic(string) (bool, string) {
	_, reason := windowsWebSSHPowerShell()
	return reason == "", reason
}

func webSSHOperatorEnabledCached(configPath string) bool {
	return webSSHOperatorEnabled(configPath)
}

func webSSHOperatorEnabled(configPath string) bool {
	if configPath == "" {
		return false
	}
	base := filepath.Dir(configPath)
	directory, err := openWindowsWebSSHPolicyPath(base, true)
	if err != nil {
		return false
	}
	defer windows.CloseHandle(directory)
	handle, err := openWindowsWebSSHPolicyPath(filepath.Join(base, "webssh.yaml"), false)
	if err != nil {
		return false
	}
	file := os.NewFile(uintptr(handle), "webssh.yaml")
	defer file.Close()
	content, err := io.ReadAll(io.LimitReader(file, 4097))
	return err == nil && len(content) <= 4096 && decodeWebSSHPolicy(bytes.NewReader(content))
}

func openWindowsWebSSHPolicyPath(path string, directory bool) (windows.Handle, error) {
	name, err := windows.UTF16PtrFromString(path)
	if err != nil {
		return 0, err
	}
	access := uint32(windows.READ_CONTROL)
	flags := uint32(windows.FILE_FLAG_OPEN_REPARSE_POINT)
	if directory {
		flags |= windows.FILE_FLAG_BACKUP_SEMANTICS
	} else {
		access |= windows.GENERIC_READ
	}
	handle, err := windows.CreateFile(name, access, windows.FILE_SHARE_READ|windows.FILE_SHARE_WRITE, nil, windows.OPEN_EXISTING, flags, 0)
	if err != nil {
		return 0, err
	}
	var info windows.ByHandleFileInformation
	if windows.GetFileInformationByHandle(handle, &info) == nil &&
		info.FileAttributes&windows.FILE_ATTRIBUTE_REPARSE_POINT == 0 &&
		(info.FileAttributes&windows.FILE_ATTRIBUTE_DIRECTORY != 0) == directory && windowsWebSSHPrivateACL(handle) {
		return handle, nil
	}
	_ = windows.CloseHandle(handle)
	return 0, errors.New("untrusted Windows WebSSH policy path")
}

func windowsWebSSHPrivateACL(handle windows.Handle) bool {
	descriptor, err := windows.GetSecurityInfo(handle, windows.SE_FILE_OBJECT, windows.OWNER_SECURITY_INFORMATION|windows.DACL_SECURITY_INFORMATION)
	if err != nil {
		return false
	}
	trusted := func(sid *windows.SID) bool {
		return sid != nil && (sid.IsWellKnown(windows.WinLocalSystemSid) || sid.IsWellKnown(windows.WinBuiltinAdministratorsSid))
	}
	owner, _, err := descriptor.Owner()
	if err != nil || !trusted(owner) {
		return false
	}
	acl, _, err := descriptor.DACL()
	if err != nil || acl == nil {
		return false
	}
	for i := uint32(0); i < uint32(acl.AceCount); i++ {
		var ace *windows.ACCESS_ALLOWED_ACE
		if windows.GetAce(acl, i, &ace) != nil || ace.Header.AceType != windows.ACCESS_ALLOWED_ACE_TYPE ||
			!trusted((*windows.SID)(unsafe.Pointer(&ace.SidStart))) {
			return false
		}
	}
	return true
}

type windowsWebSSHTerminal struct {
	input   *os.File
	output  *os.File
	job     windows.Handle
	console windows.Handle
	mu      sync.Mutex
}

func startWebSSHWorker(ctx context.Context, _ string, configPath string) (webSSHTerminal, error) {
	if ctx.Err() != nil || !webSSHOperatorEnabled(configPath) {
		return nil, errors.New("Windows terminal worker unavailable")
	}
	shell, reason := windowsWebSSHPowerShell()
	if reason != "" {
		return nil, fmt.Errorf("Windows terminal worker unavailable: %s", reason)
	}
	return startWindowsWebSSHTerminal(shell)
}

func startWindowsWebSSHTerminal(shell string) (terminal *windowsWebSSHTerminal, resultErr error) {
	worker := &windowsWebSSHTerminal{}
	defer func() {
		if resultErr != nil {
			_ = worker.Close()
		}
	}()
	var inputRead, inputWrite, outputRead, outputWrite windows.Handle
	if err := windows.CreatePipe(&inputRead, &inputWrite, nil, 0); err != nil {
		return nil, err
	}
	defer windows.CloseHandle(inputRead)
	worker.input = os.NewFile(uintptr(inputWrite), "webssh-input")
	if err := windows.CreatePipe(&outputRead, &outputWrite, nil, 0); err != nil {
		return nil, err
	}
	defer windows.CloseHandle(outputWrite)
	worker.output = os.NewFile(uintptr(outputRead), "webssh-output")
	if err := windows.CreatePseudoConsole(windows.Coord{X: 80, Y: 24}, inputRead, outputWrite, 0, &worker.console); err != nil {
		return nil, err
	}
	job, err := windows.CreateJobObject(nil, nil)
	if err != nil {
		return nil, err
	}
	worker.job = job
	limits := windows.JOBOBJECT_EXTENDED_LIMIT_INFORMATION{}
	limits.BasicLimitInformation.LimitFlags = windows.JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE
	if _, err := windows.SetInformationJobObject(job, windows.JobObjectExtendedLimitInformation, uintptr(unsafe.Pointer(&limits)), uint32(unsafe.Sizeof(limits))); err != nil {
		return nil, err
	}
	attributes, err := windows.NewProcThreadAttributeList(1)
	if err != nil {
		return nil, err
	}
	defer attributes.Delete()
	if err := attributes.Update(windows.PROC_THREAD_ATTRIBUTE_PSEUDOCONSOLE, unsafe.Pointer(uintptr(worker.console)), unsafe.Sizeof(worker.console)); err != nil {
		return nil, err
	}
	startup := windows.StartupInfoEx{ProcThreadAttributeList: attributes.List()}
	startup.Cb = uint32(unsafe.Sizeof(startup))
	// Leave the standard handles empty so ConPTY supplies them even if Agent output is redirected.
	startup.Flags = windows.STARTF_USESTDHANDLES
	application := windows.StringToUTF16Ptr(shell)
	command := windows.StringToUTF16Ptr(windows.ComposeCommandLine([]string{shell, "-NoLogo", "-NoProfile"}))
	workingDir := windows.StringToUTF16Ptr(filepath.Dir(shell))
	var process windows.ProcessInformation
	flags := uint32(windows.EXTENDED_STARTUPINFO_PRESENT | windows.CREATE_SUSPENDED)
	if err := windows.CreateProcess(application, command, nil, nil, false, flags, nil, workingDir, &startup.StartupInfo, &process); err != nil {
		return nil, err
	}
	defer func() {
		if resultErr != nil {
			_ = windows.CloseHandle(process.Process)
		}
	}()
	defer windows.CloseHandle(process.Thread)
	// Assign the shell before allowing it to start any children.
	if err := windows.AssignProcessToJobObject(job, process.Process); err != nil {
		_ = windows.TerminateProcess(process.Process, 1)
		return nil, err
	}
	if _, err := windows.ResumeThread(process.Thread); err != nil {
		return nil, err
	}
	go func() {
		defer windows.CloseHandle(process.Process)
		_, _ = windows.WaitForSingleObject(process.Process, windows.INFINITE)
		_ = worker.Close()
	}()
	return worker, nil
}

func (t *windowsWebSSHTerminal) Read(p []byte) (int, error)  { return t.output.Read(p) }
func (t *windowsWebSSHTerminal) Write(p []byte) (int, error) { return t.input.Write(p) }

func (t *windowsWebSSHTerminal) Resize(cols, rows uint16) error {
	t.mu.Lock()
	defer t.mu.Unlock()
	if t.console == 0 {
		return os.ErrClosed
	}
	return windows.ResizePseudoConsole(t.console, windows.Coord{X: int16(cols), Y: int16(rows)})
}

func (t *windowsWebSSHTerminal) Close() error {
	t.mu.Lock()
	defer t.mu.Unlock()
	if t.job != 0 {
		_ = windows.CloseHandle(t.job)
		t.job = 0
	}
	// Older ConPTY versions can wait for output to be drained during shutdown.
	if t.output != nil {
		_ = t.output.Close()
	}
	if t.input != nil {
		_ = t.input.Close()
	}
	if t.console != 0 {
		windows.ClosePseudoConsole(t.console)
		t.console = 0
	}
	return nil
}
