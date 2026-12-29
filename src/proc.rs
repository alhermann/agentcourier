//! Which processes this one was started from. A Claude Code hook knows the process id of its session, and the
//! session's MCP server is a descendant of the same process, so the two can be matched without configuration.

const DEPTH: usize = 6;

/// Process ids of this process's ancestors, nearest first.
pub fn ancestors() -> Vec<u32> {
    let mut out = vec![];
    let mut pid = std::process::id();
    let parent = parents();
    while out.len() < DEPTH {
        match parent(pid) {
            Some(p) if p > 1 && p != pid && !out.contains(&p) => {
                out.push(p);
                pid = p;
            }
            _ => break,
        }
    }
    out
}

pub fn running(pid: u32) -> bool {
    parents()(pid).is_some()
}

#[cfg(unix)]
fn parents() -> impl Fn(u32) -> Option<u32> {
    |pid| {
        if pid == std::process::id() {
            return Some(std::os::unix::process::parent_id());
        }
        // Linux and macOS have no common system call for another process's parent; ps is on both.
        let o = std::process::Command::new("ps").args(["-o", "ppid=", "-p", &pid.to_string()]).stdin(std::process::Stdio::null()).output().ok()?;
        String::from_utf8(o.stdout).ok()?.trim().parse().ok()
    }
}

#[cfg(windows)]
fn parents() -> impl Fn(u32) -> Option<u32> {
    #[repr(C)]
    struct Entry {
        size: u32,
        usage: u32,
        pid: u32,
        heap: usize,
        module: u32,
        threads: u32,
        parent: u32,
        priority: i32,
        flags: u32,
        exe: [u16; 260],
    }
    unsafe extern "system" {
        fn CreateToolhelp32Snapshot(flags: u32, pid: u32) -> isize;
        fn Process32FirstW(h: isize, e: *mut Entry) -> i32;
        fn Process32NextW(h: isize, e: *mut Entry) -> i32;
        fn CloseHandle(h: isize) -> i32;
    }
    const PROCESSES: u32 = 2;
    let mut map = std::collections::HashMap::new();
    unsafe {
        let h = CreateToolhelp32Snapshot(PROCESSES, 0);
        if h != -1 {
            let mut e: Entry = std::mem::zeroed();
            e.size = std::mem::size_of::<Entry>() as u32;
            let mut more = Process32FirstW(h, &mut e);
            while more != 0 {
                map.insert(e.pid, e.parent);
                more = Process32NextW(h, &mut e);
            }
            CloseHandle(h);
        }
    }
    move |pid| map.get(&pid).copied()
}

#[cfg(test)]
mod tests {
    #[test]
    fn finds_the_parent() {
        // cargo (or a shell) started this test, so there is at least one ancestor, and never this process itself.
        let a = super::ancestors();
        assert!(!a.is_empty());
        assert!(!a.contains(&std::process::id()));
        assert!(super::running(a[0]) && !super::running(4_000_000_001));
    }
}
