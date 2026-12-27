//! C ABI. Callers must supply valid, readable pointers for the declared lengths.
use mitnc_core::{Config, Guard, MitncDecision, PolicyMode};
use std::{
    cell::RefCell,
    ffi::{c_char, CStr, CString},
    panic::{catch_unwind, AssertUnwindSafe},
};

const MAX_PAYLOAD: usize = 1_048_576;
const MAX_HEADERS: usize = 128;
const MAX_STRING: usize = 8192;
thread_local! {
    static LAST: RefCell<CString> = RefCell::new(CString::new("{\"error\":\"no_decision\"}").expect("literal"));
}

#[repr(C)]
pub struct MitncHeader {
    pub key: *const c_char,
    pub value: *const c_char,
}

fn error(message: &'static str) -> i32 {
    LAST.with(|last| {
        *last.borrow_mut() =
            CString::new(format!("{{\"error\":\"{message}\"}}")).expect("static error")
    });
    -1
}

fn guard(flags: u32) -> Result<Guard, ()> {
    let mode = match flags {
        0 => PolicyMode::Enforce,
        1 => PolicyMode::Audit,
        2 => PolicyMode::Strict,
        _ => return Err(()),
    };
    let config = Config {
        mode,
        ..Config::default()
    };
    Ok(Guard::new(config))
}

fn save(decision: MitncDecision) -> i32 {
    let status = if decision.allowed { 0 } else { 77 };
    match serde_json::to_string(&decision)
        .ok()
        .and_then(|s| CString::new(s).ok())
    {
        Some(value) => {
            LAST.with(|last| *last.borrow_mut() = value);
            status
        }
        None => error("serialization_failed"),
    }
}

fn boundary(f: impl FnOnce() -> i32) -> i32 {
    catch_unwind(AssertUnwindSafe(f)).unwrap_or_else(|_| error("internal_failure"))
}

/// Check this process. Flags: 0=enforce, 1=audit, 2=strict; other values reject.
#[no_mangle]
pub extern "C" fn mitnc_check_local(mode_flags: u32) -> i32 {
    boundary(|| match guard(mode_flags) {
        Ok(guard) => save(mitnc_local::check_local(&guard)),
        Err(()) => error("invalid_flags"),
    })
}

// Bounded scanning is no replacement for the caller's valid-pointer contract.
unsafe fn string(pointer: *const c_char) -> Result<String, ()> {
    if pointer.is_null() {
        return Err(());
    }
    for length in 0..=MAX_STRING {
        // SAFETY: the C caller promises a readable NUL-terminated string.
        if unsafe { *pointer.add(length) } == 0 {
            // SAFETY: scan above found a terminator within the documented bound.
            return unsafe { CStr::from_ptr(pointer) }
                .to_str()
                .map(str::to_owned)
                .map_err(|_| ());
        }
    }
    Err(())
}

/// Check one HTTP-like request; no proxy addresses are trusted through this ABI.
///
/// # Safety
/// Non-null strings must be readable and NUL terminated within 8193 bytes.
/// Header array and payload must be readable for their declared lengths and live
/// for the call. Zero lengths permit null array/payload. Invalid non-null pointers
/// are undefined behavior; this ABI cannot validate arbitrary address ownership.
#[no_mangle]
pub unsafe extern "C" fn mitnc_check_request(
    peer_ip: *const c_char,
    headers: *const MitncHeader,
    headers_len: usize,
    payload: *const u8,
    payload_len: usize,
    mode_flags: u32,
) -> i32 {
    boundary(|| {
        if headers_len > MAX_HEADERS
            || payload_len > MAX_PAYLOAD
            || (headers_len != 0 && headers.is_null())
            || (payload_len != 0 && payload.is_null())
        {
            return error("invalid_input");
        }
        let guard = match guard(mode_flags) {
            Ok(value) => value,
            Err(()) => return error("invalid_flags"),
        };
        // SAFETY: this function inherits the documented caller pointer contract.
        let peer = match unsafe { string(peer_ip) }.ok().and_then(|s| s.parse().ok()) {
            Some(peer) => peer,
            None => return error("invalid_peer"),
        };
        let mut pairs = Vec::with_capacity(headers_len);
        for index in 0..headers_len {
            // SAFETY: nonzero array length was null-checked; caller owns allocation.
            let header = unsafe { &*headers.add(index) };
            let pair = unsafe { (string(header.key), string(header.value)) };
            match pair {
                (Ok(key), Ok(value)) => pairs.push((key, value)),
                _ => return error("invalid_header"),
            }
        }
        let body = if payload_len == 0 {
            None
        } else {
            // SAFETY: pointer and bound are validated under the caller contract.
            Some(unsafe { std::slice::from_raw_parts(payload, payload_len) })
        };
        save(guard.check_http(peer, &pairs, body))
    })
}

/// Borrow the last result on this thread. Valid until the next check on this
/// thread or thread exit. Do not free or write through this pointer.
#[no_mangle]
pub extern "C" fn mitnc_last_decision_json() -> *const c_char {
    LAST.with(|last| last.borrow().as_ptr())
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn invalid_pointers_and_flags_reject_without_dereference() {
        assert_eq!(mitnc_check_local(3), -1);
        assert_eq!(
            unsafe {
                mitnc_check_request(
                    std::ptr::null(),
                    std::ptr::null(),
                    0,
                    std::ptr::null(),
                    0,
                    0,
                )
            },
            -1
        );
        assert_eq!(
            unsafe {
                mitnc_check_request(
                    std::ptr::null(),
                    std::ptr::null(),
                    usize::MAX,
                    std::ptr::null(),
                    0,
                    0,
                )
            },
            -1
        );
    }
    #[test]
    fn request_policy_and_thread_local_result() {
        let peer = CString::new("192.0.2.1").unwrap();
        let key = CString::new("user-agent").unwrap();
        let value = CString::new("ClaudeBot").unwrap();
        let headers = [MitncHeader {
            key: key.as_ptr(),
            value: value.as_ptr(),
        }];
        assert_eq!(
            unsafe {
                mitnc_check_request(peer.as_ptr(), headers.as_ptr(), 1, std::ptr::null(), 0, 0)
            },
            77
        );
        let previous = unsafe { CStr::from_ptr(mitnc_last_decision_json()) }.to_owned();
        std::thread::spawn(|| {
            assert_eq!(mitnc_check_local(99), -1);
        })
        .join()
        .unwrap();
        assert_eq!(
            unsafe { CStr::from_ptr(mitnc_last_decision_json()) },
            previous.as_c_str()
        );
        assert_eq!(
            unsafe {
                mitnc_check_request(peer.as_ptr(), headers.as_ptr(), 1, std::ptr::null(), 0, 1)
            },
            0
        );
    }
}
