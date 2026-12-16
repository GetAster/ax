//! Delegated systemd unit layout: empty root, supervisor/ and payload/ leaves.

use crate::contract::ResourceLimitsV1;
use std::fs::{self, OpenOptions};
use std::io;
use std::os::fd::AsRawFd;
use std::os::unix::process::CommandExt;
use std::path::{Component, Path, PathBuf};
use std::process::{Child, Command};

/// Linux identity the supervisor applies to its payload.
#[derive(Clone, Debug)]
pub struct PayloadIdentity {
    /// Numeric user ID of the payload.
    pub uid: u32,
    /// Numeric primary group ID of the payload.
    pub gid: u32,
    /// Supplementary group IDs retained by the payload.
    pub supplementary_groups: Vec<u32>,
}

/// Delegated cgroup containing the supervised payload and its descendants.
pub struct DelegatedJobCgroup {
    root: PathBuf,
    payload: PathBuf,
    initial_oom_kill: u64,
    file_bytes: Option<u64>,
}

fn unavailable(message: &'static str) -> io::Error {
    io::Error::new(io::ErrorKind::Unsupported, message)
}

fn cgroup_root_from_proc(contents: &str) -> io::Result<PathBuf> {
    let mut lines = contents.lines();
    let line = lines
        .next()
        .ok_or_else(|| unavailable("missing cgroup v2 membership"))?;
    let relative = line
        .strip_prefix("0::/")
        .ok_or_else(|| unavailable("not in a unified cgroup v2 hierarchy"))?;
    let unit_name = Path::new(relative)
        .file_name()
        .and_then(|name| name.to_str());
    if lines.next().is_some()
        || Path::new(relative)
            .components()
            .any(|c| !matches!(c, Component::Normal(_)))
        || !unit_name.is_some_and(|name| name.starts_with("ax-job-") && name.ends_with(".service"))
    {
        return Err(unavailable("ambiguous cgroup membership"));
    }
    Ok(Path::new("/sys/fs/cgroup").join(relative))
}

fn metric(path: &Path, name: &str) -> io::Result<u64> {
    let contents = fs::read_to_string(path)?;
    contents
        .lines()
        .filter_map(|line| line.split_once(' '))
        .find_map(|(key, value)| (key == name).then(|| value.parse::<u64>().ok()).flatten())
        .ok_or_else(|| io::Error::new(io::ErrorKind::InvalidData, "missing cgroup metric"))
}

fn cpu_max(millis_per_second: u32) -> io::Result<String> {
    if millis_per_second == 0 {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "zero CPU quota",
        ));
    }
    Ok(format!("{} 100000", u64::from(millis_per_second) * 100))
}

// Called after fork: use only raw syscalls and static errors.
fn apply_privilege_policy(allow_sudo: bool) -> io::Result<()> {
    if allow_sudo {
        // SAFETY: prctl with PR_GET_NO_NEW_PRIVS takes no pointer
        // arguments (the trailing arguments are ignored by the kernel),
        // so the call only reads the calling thread's no_new_privs flag.
        match unsafe { libc::prctl(libc::PR_GET_NO_NEW_PRIVS, 0, 0, 0, 0) } {
            0 => Ok(()),
            -1 => Err(io::Error::last_os_error()),
            _ => Err(io::Error::from_raw_os_error(libc::EPERM)),
        }
    // SAFETY: prctl with PR_SET_NO_NEW_PRIVS sets a per-thread flag from
    // the integer argument and takes no pointers.
    } else if unsafe { libc::prctl(libc::PR_SET_NO_NEW_PRIVS, 1, 0, 0, 0) } == 0 {
        Ok(())
    } else {
        Err(io::Error::last_os_error())
    }
}

impl DelegatedJobCgroup {
    /// Called by the per-job supervisor as the only initial process in its
    /// systemd unit. Refuses missing delegation/controllers rather than
    /// launching without the advertised cgroup guarantees.
    pub fn enter(limits: &ResourceLimitsV1) -> io::Result<Self> {
        let root = cgroup_root_from_proc(&fs::read_to_string("/proc/self/cgroup")?)?;
        if !root.join("cgroup.kill").exists() {
            return Err(unavailable("cgroup.kill is unavailable"));
        }
        let controllers = fs::read_to_string(root.join("cgroup.controllers"))?;
        for required in ["cpu", "memory", "pids"] {
            if !controllers
                .split_whitespace()
                .any(|controller| controller == required)
            {
                return Err(unavailable("required cgroup controller unavailable"));
            }
        }
        let supervisor = root.join("supervisor");
        let payload = root.join("payload");
        fs::create_dir(&supervisor)?;
        fs::create_dir(&payload)?;
        fs::write(supervisor.join("cgroup.procs"), b"0")?;
        if !fs::read_to_string(root.join("cgroup.procs"))?
            .trim()
            .is_empty()
        {
            return Err(unavailable("delegated unit root is populated"));
        }
        fs::write(root.join("cgroup.subtree_control"), b"+cpu +memory +pids")?;
        if let Some(cpu) = limits.cpu_millis_per_second {
            fs::write(payload.join("cpu.max"), cpu_max(cpu)?)?;
        }
        if let Some(memory) = limits.memory_bytes {
            fs::write(payload.join("memory.max"), memory.to_string())?;
            fs::write(payload.join("memory.swap.max"), b"0")?;
        }
        if let Some(processes) = limits.processes {
            fs::write(payload.join("pids.max"), processes.to_string())?;
        }
        fs::write(payload.join("memory.oom.group"), b"1")?;
        let initial_oom_kill = metric(&payload.join("memory.events.local"), "oom_kill")?;
        Ok(Self {
            root,
            payload,
            initial_oom_kill,
            file_bytes: limits.file_bytes,
        })
    }

    /// Move the child before exec, so no payload instruction runs in the
    /// supervisor cgroup. The open descriptor is kept alive across fork until
    /// `spawn` returns; the child writes "0" for its own PID before exec.
    pub fn spawn(
        &self,
        command: &mut Command,
        identity: PayloadIdentity,
        cwd: &Path,
        allow_sudo: bool,
    ) -> io::Result<Child> {
        // SAFETY: PR_GET_NO_NEW_PRIVS takes no pointers and only reads the
        // calling thread's flag; the trailing arguments are ignored.
        if allow_sudo && unsafe { libc::prctl(libc::PR_GET_NO_NEW_PRIVS, 0, 0, 0, 0) } == 1 {
            return Err(io::Error::new(
                io::ErrorKind::PermissionDenied,
                "allow_sudo cannot override inherited no_new_privs",
            ));
        }
        let procs = OpenOptions::new()
            .write(true)
            .open(self.payload.join("cgroup.procs"))?;
        let fd = procs.as_raw_fd();
        let file_bytes = self.file_bytes;
        use std::os::unix::ffi::OsStrExt;
        let cwd = std::ffi::CString::new(cwd.as_os_str().as_bytes())
            .map_err(|_| io::Error::new(io::ErrorKind::InvalidInput, "cwd contains NUL"))?;
        // SAFETY: pre-exec uses only raw syscalls on preexisting memory and a
        // descriptor opened in the parent. Account switching follows cgroup
        // placement, so an unprivileged payload never needs cgroup write access.
        unsafe {
            command.pre_exec(move || {
                let written = libc::write(fd, b"0".as_ptr().cast(), 1);
                if written != 1 {
                    return Err(io::Error::last_os_error());
                }
                if libc::geteuid() == 0
                    && libc::setgroups(
                        identity.supplementary_groups.len(),
                        identity.supplementary_groups.as_ptr().cast(),
                    ) != 0
                {
                    return Err(io::Error::last_os_error());
                }
                if let Some(bytes) = file_bytes {
                    let limit = libc::rlimit {
                        rlim_cur: bytes as libc::rlim_t,
                        rlim_max: bytes as libc::rlim_t,
                    };
                    if libc::setrlimit(libc::RLIMIT_FSIZE, &limit) != 0 {
                        return Err(io::Error::last_os_error());
                    }
                }
                apply_privilege_policy(allow_sudo)?;
                if (libc::geteuid() != identity.uid || libc::getegid() != identity.gid)
                    && (libc::setgid(identity.gid) != 0 || libc::setuid(identity.uid) != 0)
                {
                    return Err(io::Error::last_os_error());
                }
                // Folder access must be checked with the payload identity.
                if libc::chdir(cwd.as_ptr()) != 0 {
                    return Err(io::Error::last_os_error());
                }
                Ok(())
            });
        }
        command.spawn()
    }

    /// Send a signal to the processes currently in the payload cgroup.
    pub fn signal_payload(&self, signal: i32) -> io::Result<()> {
        for line in fs::read_to_string(self.payload.join("cgroup.procs"))?.lines() {
            let pid = line
                .parse::<i32>()
                .map_err(|_| io::Error::new(io::ErrorKind::InvalidData, "invalid cgroup PID"))?;
            // Pin process identity before signalling so PID reuse cannot make
            // the privileged supervisor signal an unrelated host process.
            use std::os::fd::{FromRawFd, OwnedFd};
            // SAFETY: the raw syscall passes only integers (the pid and a
            // flags word); pidfd_open takes no pointers, so the varargs
            // call cannot touch process memory. The kernel validates the
            // pid and returns a new descriptor or a negative error,
            // checked on the next line.
            let fd = unsafe { libc::syscall(libc::SYS_pidfd_open, pid, 0) } as i32;
            if fd < 0 {
                let error = io::Error::last_os_error();
                if error.raw_os_error() == Some(libc::ESRCH) {
                    continue;
                }
                return Err(error);
            }
            // SAFETY: fd is the descriptor pidfd_open returned above after
            // the -1 error case returned; no other Rust value owns it, so
            // ownership transfers here and the OwnedFd closes it exactly
            // once.
            let fd = unsafe { OwnedFd::from_raw_fd(fd) };
            // The payload cannot write its cgroup membership; still check it
            // after opening the pidfd to cover a PID recycled before open.
            let expected = self
                .payload
                .strip_prefix("/sys/fs/cgroup")
                .map_err(io::Error::other)?;
            let membership = match fs::read_to_string(format!("/proc/{pid}/cgroup")) {
                Ok(value) => value,
                Err(error) if error.kind() == io::ErrorKind::NotFound => continue,
                Err(error) => return Err(error),
            };
            if membership.trim() != format!("0::{}", expected.display()) {
                continue;
            }
            // SAFETY: the syscall's arguments are the live pidfd above, an
            // integer signal and a null siginfo pointer, which the kernel
            // documents as "no additional signal information"; the OwnedFd
            // stays open for the duration of the call.
            if unsafe {
                libc::syscall(
                    libc::SYS_pidfd_send_signal,
                    fd.as_raw_fd(),
                    signal,
                    std::ptr::null::<libc::siginfo_t>(),
                    0,
                )
            } != 0
            {
                let error = io::Error::last_os_error();
                // A user supervisor cannot signal a sudo-elevated descendant.
                // The hard-stop path still kills the delegated cgroup.
                if !matches!(error.raw_os_error(), Some(libc::ESRCH | libc::EPERM)) {
                    return Err(error);
                }
            }
        }
        Ok(())
    }

    /// Kill all processes remaining in the payload cgroup.
    pub fn kill_payload(&self) -> io::Result<()> {
        fs::write(self.payload.join("cgroup.kill"), b"1")
    }

    pub(crate) fn notification_files(&self, memory: bool) -> io::Result<Vec<fs::File>> {
        let mut files = vec![fs::File::open(self.payload.join("cgroup.events"))?];
        if memory {
            files.push(fs::File::open(self.payload.join("memory.events.local"))?);
        }
        for file in &mut files {
            crate::linux_wake::clear_event(file)?;
        }
        Ok(files)
    }

    /// Report whether the cgroup recorded an out-of-memory kill.
    pub fn payload_oom_killed(&self) -> io::Result<bool> {
        Ok(metric(&self.payload.join("memory.events.local"), "oom_kill")? > self.initial_oom_kill)
    }

    /// Report whether any processes remain in the payload cgroup.
    pub fn payload_empty(&self) -> io::Result<bool> {
        Ok(metric(&self.payload.join("cgroup.events"), "populated")? == 0)
    }

    /// Check that the cgroup belongs to the systemd unit for this job.
    pub fn matches_job(&self, job_id: &str) -> bool {
        self.root
            .file_name()
            .is_some_and(|name| crate::systemd_unit::matches_unit(name, job_id))
    }
}
