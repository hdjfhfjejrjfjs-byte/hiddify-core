//! Cross-platform process priority / anti-throttling and liveness checks,
//! matching `v2/hcore/hprocess` (`priority_windows.go`, `priority_darwin.go`,
//! `priority_other.go`, `alive_unix.go`, `alive_other.go`).

/// Raises process priority out of background/throttled QoS bands.
///
/// When `pid <= 0` or equals the current process ID, operates on the current
/// process directly (the normal in-process CGo path). When called out-of-process
/// (`!cgo` helper mode), targets `pid` explicitly.
pub fn raise_priority(pid: i32) {
    platform::raise_priority(pid);
}

/// Reports whether the process with `pid` is still running.
pub fn process_alive(pid: i32) -> bool {
    if pid <= 0 {
        return false;
    }
    platform::process_alive(pid)
}

#[cfg(target_os = "windows")]
mod platform {
    use core::ffi::c_void;
    use core::mem::size_of;

    type Handle = *mut c_void;
    type HModule = *mut c_void;
    type FarProc = *mut c_void;
    type Dword = u32;
    type Bool = i32;

    const ABOVE_NORMAL_PRIORITY_CLASS: Dword = 0x0000_8000;
    const PROCESS_SET_INFORMATION: Dword = 0x0200;
    const PROCESS_QUERY_INFORMATION: Dword = 0x0400;

    // PROCESS_INFORMATION_CLASS::ProcessPowerThrottling
    const PROCESS_POWER_THROTTLING: Dword = 4;
    const PROCESS_POWER_THROTTLING_VERSION: Dword = 1;
    const PROCESS_POWER_THROTTLING_EXEC_SPEED: Dword = 0x1;

    #[repr(C)]
    struct ProcessPowerThrottlingState {
        version: u32,
        control_mask: u32,
        state_mask: u32,
    }

    type SetProcessInformationFn =
        unsafe extern "system" fn(Handle, Dword, *const c_void, Dword) -> Bool;

    #[link(name = "kernel32")]
    extern "system" {
        fn GetCurrentProcess() -> Handle;
        fn GetCurrentProcessId() -> Dword;
        fn OpenProcess(desired_access: Dword, inherit_handle: Bool, process_id: Dword) -> Handle;
        fn CloseHandle(object: Handle) -> Bool;
        fn SetPriorityClass(process: Handle, priority_class: Dword) -> Bool;
        fn GetModuleHandleA(module_name: *const u8) -> HModule;
        fn GetProcAddress(module: HModule, proc_name: *const u8) -> FarProc;
    }

    pub fn raise_priority(pid: i32) {
        unsafe {
            let (handle, owned) = if pid <= 0 || (pid as Dword) == GetCurrentProcessId() {
                (GetCurrentProcess(), false)
            } else {
                let h = OpenProcess(PROCESS_SET_INFORMATION, 0, pid as Dword);
                if h.is_null() {
                    return;
                }
                (h, true)
            };

            let _ = SetPriorityClass(handle, ABOVE_NORMAL_PRIORITY_CLASS);

            let kernel32 = GetModuleHandleA(b"kernel32.dll\0".as_ptr());
            if !kernel32.is_null() {
                let sym = GetProcAddress(kernel32, b"SetProcessInformation\0".as_ptr());
                if !sym.is_null() {
                    let set_proc_info: SetProcessInformationFn = core::mem::transmute(sym);
                    // ControlMask set and StateMask clear: execution speed throttling (EcoQoS) is off.
                    let state = ProcessPowerThrottlingState {
                        version: PROCESS_POWER_THROTTLING_VERSION,
                        control_mask: PROCESS_POWER_THROTTLING_EXEC_SPEED,
                        state_mask: 0,
                    };
                    let _ = set_proc_info(
                        handle,
                        PROCESS_POWER_THROTTLING,
                        &state as *const ProcessPowerThrottlingState as *const c_void,
                        size_of::<ProcessPowerThrottlingState>() as Dword,
                    );
                }
            }

            if owned {
                let _ = CloseHandle(handle);
            }
        }
    }

    pub fn process_alive(pid: i32) -> bool {
        // Equivalent to Go's `os.FindProcess(pid)` + `alive_other.go` on Windows:
        // `OpenProcess(PROCESS_QUERY_INFORMATION, false, pid)` succeeds iff the process exists.
        unsafe {
            let handle = OpenProcess(PROCESS_QUERY_INFORMATION, 0, pid as Dword);
            if handle.is_null() {
                return false;
            }
            let _ = CloseHandle(handle);
            true
        }
    }
}

#[cfg(unix)]
mod platform {
    extern "C" {
        fn kill(pid: i32, sig: i32) -> i32;
        #[cfg(target_vendor = "apple")]
        fn setpriority(which: i32, who: u32, prio: i32) -> i32;
    }

    pub fn raise_priority(pid: i32) {
        #[cfg(target_vendor = "apple")]
        {
            // PRIO_DARWIN_PROCESS (4): move out of the background QoS band so macOS
            // does not throttle socket I/O or shrink the TCP receive window.
            const PRIO_DARWIN_PROCESS: i32 = 4;
            let who = if pid <= 0 || (pid as u32) == std::process::id() {
                0u32
            } else {
                pid as u32
            };
            unsafe {
                let _ = setpriority(PRIO_DARWIN_PROCESS, who, 0);
            }
        }
        #[cfg(not(target_vendor = "apple"))]
        {
            // Linux does not lower a background process's priority on its own.
            let _ = pid;
        }
    }

    pub fn process_alive(pid: i32) -> bool {
        unsafe { kill(pid, 0) == 0 }
    }
}

#[cfg(not(any(unix, target_os = "windows")))]
mod platform {
    pub fn raise_priority(_pid: i32) {}

    pub fn process_alive(_pid: i32) -> bool {
        true
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_process_alive_self_and_invalid() {
        let self_pid = std::process::id() as i32;
        assert!(process_alive(self_pid));
        assert!(!process_alive(0));
        assert!(!process_alive(-1));
        assert!(!process_alive(i32::MAX));
    }

    #[test]
    fn test_raise_priority_current_process_safe() {
        raise_priority(0);
        raise_priority(std::process::id() as i32);
    }
}
