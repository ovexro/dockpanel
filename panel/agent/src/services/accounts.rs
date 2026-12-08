//! Looking up users and groups, safely from any thread.
//!
//! `getpwnam` and `getgrnam` return a pointer into one static buffer shared by
//! the whole process. In musl, which the released binaries are built with, that
//! buffer is reallocated without a lock, so two threads looking up an account at
//! the same moment corrupt the heap and the agent dies of SIGSEGV. Only the
//! `_r` forms, each call with a buffer of its own, are used here.

use std::ffi::CString;

/// A group with very many members needs more than the first guess.
const MAX_BUFFER: usize = 1 << 20;

/// Run one `get*nam_r` call, growing the buffer while it says `ERANGE`.
fn lookup<R>(mut call: impl FnMut(&mut [libc::c_char]) -> (libc::c_int, Option<R>)) -> Option<R> {
    let mut buf = vec![0 as libc::c_char; 1024];
    loop {
        match call(&mut buf) {
            (libc::ERANGE, _) if buf.len() < MAX_BUFFER => buf.resize(buf.len() * 4, 0),
            (0, found) => return found,
            _ => return None,
        }
    }
}

/// The uid and primary gid of the user called `name`.
pub fn user_ids(name: &str) -> Option<(u32, u32)> {
    let name = CString::new(name).ok()?;
    lookup(|buf| {
        let mut entry: libc::passwd = unsafe { std::mem::zeroed() };
        let mut found: *mut libc::passwd = std::ptr::null_mut();
        // SAFETY: every pointer refers to a live local of the size passed.
        let rc = unsafe {
            libc::getpwnam_r(name.as_ptr(), &mut entry, buf.as_mut_ptr(), buf.len(), &mut found)
        };
        (rc, (!found.is_null()).then_some((entry.pw_uid, entry.pw_gid)))
    })
}

/// The gid of the group called `name`.
pub fn group_id(name: &str) -> Option<u32> {
    let name = CString::new(name).ok()?;
    lookup(|buf| {
        let mut entry: libc::group = unsafe { std::mem::zeroed() };
        let mut found: *mut libc::group = std::ptr::null_mut();
        // SAFETY: every pointer refers to a live local of the size passed.
        let rc = unsafe {
            libc::getgrnam_r(name.as_ptr(), &mut entry, buf.as_mut_ptr(), buf.len(), &mut found)
        };
        (rc, (!found.is_null()).then_some(entry.gr_gid))
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn root_is_found_and_a_missing_name_is_not() {
        assert_eq!(user_ids("root"), Some((0, 0)));
        assert_eq!(group_id("root"), Some(0));
        assert_eq!(user_ids("dp-no-such-user"), None);
        assert_eq!(group_id("dp-no-such-group"), None);
        assert_eq!(user_ids("a\0b"), None);
    }

    #[test]
    fn many_threads_can_look_accounts_up_at_once() {
        std::thread::scope(|s| {
            for _ in 0..16 {
                s.spawn(|| {
                    for _ in 0..500 {
                        assert_eq!(user_ids("root"), Some((0, 0)));
                        assert_eq!(group_id("root"), Some(0));
                    }
                });
            }
        });
    }

    /// The crash needs musl and bad timing, so a glibc test run would not see
    /// the static-buffer calls come back. Read the source instead.
    #[test]
    fn nothing_calls_the_static_buffer_lookups() {
        fn rust_files(dir: &std::path::Path, out: &mut Vec<std::path::PathBuf>) {
            for entry in std::fs::read_dir(dir).unwrap() {
                let path = entry.unwrap().path();
                if path.is_dir() {
                    rust_files(&path, out);
                } else if path.extension().is_some_and(|e| e == "rs") {
                    out.push(path);
                }
            }
        }
        let mut files = Vec::new();
        rust_files(&std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("src"), &mut files);
        assert!(files.len() > 20, "source tree not found");
        let banned: Vec<String> = ["pwnam", "pwuid", "grnam", "grgid", "pwent", "grent"]
            .iter()
            .map(|f| format!("libc::get{f}("))
            .collect();
        for file in files {
            let source = std::fs::read_to_string(&file).unwrap();
            for call in &banned {
                assert!(!source.contains(call), "{} calls {call}..): use services::accounts", file.display());
            }
        }
    }
}
