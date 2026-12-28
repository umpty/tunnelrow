#![expect(
    unsafe_code,
    reason = "the groups of a process can only be changed through system calls"
)]
//! A process that reads what strangers say: it owns nothing, sees no network, starts nothing and has little memory.
//!
//! [`confine`] is called by the process itself, as root and before anything else. After it there is no way back. Each
//! process gets a user of its own, so none of them can look into another one or stop it.

#[cfg(target_os = "macos")]
use crate::command::find;
use crate::command::{CommandError, run, spawn};
use nix::sys::resource::{Resource, setrlimit};
use nix::sys::signal::{Signal, kill};
use nix::unistd::{Gid, Pid, Uid, geteuid, setgid, setuid};
use std::collections::BTreeSet;
use std::io;
use std::path::Path;
use std::process::{Child, Command};
use std::sync::{Arc, Mutex, PoisonError};
use std::time::Duration;

/// The first of the users for this. Nobody hands out numbers here: not people, containers or systemd.
const FIRST: u32 = 1_952_000_000;
const USERS: u32 = 64;

static TAKEN: Mutex<BTreeSet<u32>> = Mutex::new(BTreeSet::new());

/// What a process needs besides the sockets that it is started with.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Needs {
    /// Nothing. For our own readers.
    Nothing,
    /// Libraries, certificates and other files of the system, and a small directory of its own for files. For a
    /// program of others.
    Files,
}

pub fn is_ours(user: u32) -> bool {
    (FIRST..FIRST + USERS).contains(&user)
}

/// A user for one process. It is given out again once everything that ran as this user is gone.
#[derive(Debug)]
pub struct User(u32);

impl User {
    pub fn take() -> io::Result<Self> {
        let mut taken = TAKEN.lock().unwrap_or_else(PoisonError::into_inner);
        let free = (FIRST..FIRST + USERS).find(|user| !taken.contains(user));
        let user = free.ok_or_else(|| io::Error::other("too many VPNs start at the same time"))?;
        taken.insert(user);
        Ok(Self(user))
    }

    pub fn number(&self) -> u32 {
        self.0
    }
}

impl Drop for User {
    fn drop(&mut self) {
        TAKEN
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .remove(&self.0);
    }
}

/// A process in its cage. Letting go of it ends it, with everything that it started.
#[derive(Debug)]
pub struct Caged {
    /// `None` once it is over. Only while this is locked its number surely belongs to it.
    child: Arc<Mutex<Option<Child>>>,
    user: Option<User>,
    /// Starts this program as another user, to end what that user still runs.
    program: std::path::PathBuf,
}

impl Caged {
    /// Starts a process. `command` has to be this program with the words that lead to [`confine`] for this user.
    pub fn start(command: &mut Command, user: User) -> io::Result<Self> {
        let program = command.get_program().into();
        let child = Arc::new(Mutex::new(Some(spawn(command)?)));
        #[cfg(target_os = "macos")]
        watch(Arc::clone(&child));
        Ok(Self {
            child,
            user: Some(user),
            program,
        })
    }

    /// True once it is gone by itself.
    pub fn is_gone(&self) -> bool {
        let mut child = self.child.lock().unwrap_or_else(PoisonError::into_inner);
        let gone = child
            .as_mut()
            .is_none_or(|child| child.try_wait().is_ok_and(|done| done.is_some()));
        if gone {
            *child = None;
        }
        gone
    }
}

/// More than any reader needs. On Linux the system itself keeps to such a limit.
#[cfg(target_os = "macos")]
const MOST_MEMORY: u64 = 512 << 20;

/// Bytes that a process really has. `None` when it is gone.
#[cfg(target_os = "macos")]
fn memory(process: libc::pid_t) -> Option<u64> {
    let mut usage = std::mem::MaybeUninit::<libc::rusage_info_v2>::zeroed();
    // SAFETY: for this flavor the system writes one rusage_info_v2, which `usage` has room for. All its fields are
    // numbers, for which zero is a value.
    unsafe {
        let place = usage.as_mut_ptr().cast();
        (libc::proc_pid_rusage(process, libc::RUSAGE_INFO_V2, place) == 0)
            .then(|| usage.assume_init().ri_phys_footprint)
    }
}

/// Ends a process that takes too much. macOS has limits for memory and does not keep to them.
#[cfg(target_os = "macos")]
fn watch(child: Arc<Mutex<Option<Child>>>) {
    let look = move || {
        let mut child = child.lock().unwrap_or_else(PoisonError::into_inner);
        let Some(running) = child.as_mut() else {
            return false;
        };
        let Some(memory) = libc::pid_t::try_from(running.id()).ok().and_then(memory) else {
            return false;
        };
        if memory > MOST_MEMORY {
            let _ = running.kill();
        }
        memory <= MOST_MEMORY
    };
    let _ = std::thread::Builder::new()
        .name("watch".to_owned())
        .spawn(move || {
            while look() {
                std::thread::sleep(Duration::from_millis(100));
            }
        });
}

impl Drop for Caged {
    fn drop(&mut self) {
        let child = self
            .child
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .take();
        if let Some(mut child) = child {
            let _ = child.kill();
            let _ = child.wait();
        }
        let (user, program) = (self.user.take(), std::mem::take(&mut self.program));
        // Nobody waits for this. Until it is done, the user is not given out again.
        let _ = std::thread::Builder::new()
            .name("sweep".to_owned())
            .spawn(move || {
                if let Some(user) = user {
                    sweep(&program, user.number());
                }
            });
    }
}

/// The words with which this program ends everything of a user. See [`end_all`].
pub const END: [&str; 3] = ["service", "end", "--user"];

fn sweep(program: &Path, user: u32) {
    let ended = spawn(
        Command::new(program)
            .args(END)
            .arg(user.to_string())
            .env_clear()
            .current_dir("/")
            .stdin(std::process::Stdio::null())
            .stdout(std::process::Stdio::null())
            .stderr(std::process::Stdio::null()),
    );
    let _ = ended.and_then(|mut child| child.wait());
}

/// Ends what an earlier service left behind. A process that is not hostile ends by itself when its service is gone.
pub fn sweep_all(program: &Path) {
    let users = users_with_processes().unwrap_or_default();
    for user in users.into_iter().filter(|user| is_ours(*user)) {
        sweep(program, user);
    }
}

fn users_with_processes() -> Result<BTreeSet<u32>, CommandError> {
    #[cfg(target_os = "linux")]
    if let Ok(processes) = std::fs::read_dir("/proc") {
        use std::os::unix::fs::MetadataExt;
        let users = processes.flatten().filter_map(|process| {
            process.file_name().to_str()?.parse::<u32>().ok()?;
            Some(process.metadata().ok()?.uid())
        });
        return Ok(users.collect());
    }
    let users = run("ps", &["-axo", "uid="], None)?;
    Ok(users
        .lines()
        .filter_map(|line| line.trim().parse().ok())
        .collect())
}

fn become_user(user: u32) -> io::Result<()> {
    if !is_ours(user) || !geteuid().is_root() {
        return Err(io::ErrorKind::PermissionDenied.into());
    }
    // Otherwise it keeps those of root.
    let group: libc::gid_t = user;
    // SAFETY: the pointer is to one number, as the count says, and lives until the call ends.
    if unsafe { libc::setgroups(1, &raw const group) } != 0 {
        return Err(io::Error::last_os_error());
    }
    setgid(Gid::from_raw(user))?;
    setuid(Uid::from_raw(user))?;
    let is = geteuid().as_raw() == user && nix::unistd::getuid().as_raw() == user;
    // SAFETY: with a count of zero nothing is written, and the number of groups comes back.
    let groups = unsafe { libc::getgroups(0, std::ptr::null_mut()) };
    let left = format!("the rights of root stay: user {is}, {groups} groups");
    // It has to be impossible to go back, also when the system took the number but not the rights.
    if !is || groups > 1 || setuid(Uid::from_raw(0)).is_ok() {
        return Err(io::Error::other(left));
    }
    Ok(())
}

/// Ends every process of a user of ours, by becoming that user. So it can never end anything else.
pub fn end_all(user: u32) -> io::Result<()> {
    become_user(user)?;
    // New ones can come up meanwhile. This one leaves itself out.
    for _ in 0..20 {
        if kill(Pid::from_raw(-1), Signal::SIGKILL).is_err() {
            break;
        }
        std::thread::sleep(Duration::from_millis(5));
    }
    Ok(())
}

/// Puts this very process in the cage. Only for a process with one thread that runs as root.
pub fn confine(user: u32, needs: Needs) -> io::Result<()> {
    if !is_ours(user) {
        return Err(io::ErrorKind::InvalidInput.into());
    }
    let (file, files) = match needs {
        Needs::Nothing => (0, 16),
        Needs::Files => (1 << 20, 32),
    };
    #[cfg(target_os = "linux")]
    let (memory, threads) = match needs {
        Needs::Nothing => (256 << 20, 8),
        Needs::Files => (512 << 20, 16),
    };
    for (what, most) in [
        (Resource::RLIMIT_CORE, 0),
        (Resource::RLIMIT_FSIZE, file),
        (Resource::RLIMIT_NOFILE, files),
        // macOS knows this one and does not keep to it.
        #[cfg(target_os = "linux")]
        (Resource::RLIMIT_DATA, memory),
        #[cfg(target_os = "linux")]
        (Resource::RLIMIT_NPROC, threads),
    ] {
        setrlimit(what, most, most)
            .map_err(|error| io::Error::other(format!("{what:?}: {error}")))?;
    }
    #[cfg(target_os = "linux")]
    linux::leave(user, needs)?;
    become_user(user)?;
    #[cfg(target_os = "linux")]
    linux::close_down(needs)?;
    Ok(())
}

/// The command that starts a program of others in the cage as this user, with its rights to files of the system. It
/// starts this program first, which goes in the cage with [`enter`] and becomes the other one.
pub fn command(program: &Path, user: &User) -> io::Result<Command> {
    let mut command = Command::new(std::env::current_exe()?);
    command
        .args(["service", "enter", "--user", &user.number().to_string()])
        .arg(program)
        .env_clear()
        .current_dir("/");
    Ok(command)
}

/// Goes in the cage and becomes this program. Only comes back when that fails.
pub fn enter(user: u32, program: &Path) -> io::Error {
    use std::os::unix::process::CommandExt;
    if let Err(error) = confine(user, Needs::Files) {
        return error;
    }
    #[cfg(target_os = "macos")]
    let command = sandboxed(program, Needs::Files);
    #[cfg(not(target_os = "macos"))]
    let command = Ok::<_, io::Error>(Command::new(program));
    match command {
        Ok(mut command) => {
            let error = command.env_clear().exec();
            io::Error::other(format!("{}: {error}", program.display()))
        }
        Err(error) => error,
    }
}

/// The words that put a program in the sandbox of macOS. It runs with the rights that this process has by then.
#[cfg(target_os = "macos")]
pub fn sandboxed(program: &Path, needs: Needs) -> io::Result<Command> {
    let tool = find("sandbox-exec").ok_or(io::ErrorKind::NotFound)?;
    let program = program.canonicalize().map_err(|error| {
        io::Error::other(format!(
            "{} is not for every user: {error}",
            program.display()
        ))
    })?;
    let mut profile = String::from(PROFILE);
    if needs == Needs::Files {
        profile.push_str(FILES);
    }
    let mut command = Command::new(tool);
    let mut told = std::ffi::OsString::from("program=");
    told.push(&program);
    command.args(["-p", &profile, "-D"]).arg(told).arg(program);
    Ok(command)
}

/// Nothing, but for what every program needs to start. The only program that can be started is the one it is about.
#[cfg(target_os = "macos")]
const PROFILE: &str = r#"(version 1)
(deny default)
(allow process-exec (literal (param "program")))
(allow file-read* (literal "/") (literal (param "program")) (literal "/dev/null") (literal "/dev/random") (literal "/dev/urandom") (subpath "/usr/lib") (subpath "/System/Library") (subpath "/System/Volumes/Preboot/Cryptexes"))
(allow file-read-metadata (path-ancestors (param "program")))
(allow file-write-data (literal "/dev/null"))
(allow sysctl-read)
"#;

/// Judging certificates is done by a service of the system.
#[cfg(target_os = "macos")]
const FILES: &str = r#"(allow file-read* (subpath "/usr/share") (subpath "/private/etc/ssl") (subpath "/private/var/db/mds") (subpath "/Library/Keychains"))
(allow file-read-metadata (literal "/etc") (literal "/var") (literal "/private") (literal "/private/etc"))
(allow mach-lookup (global-name "com.apple.trustd") (global-name "com.apple.trustd.agent") (global-name "com.apple.SecurityServer"))
"#;

#[cfg(target_os = "linux")]
mod linux {
    use super::Needs;
    use nix::mount::{MsFlags, mount};
    use nix::sched::{CloneFlags, unshare};
    use nix::sys::signal::Signal;
    use seccompiler::{
        BpfProgram, SeccompAction, SeccompCmpArgLen, SeccompCmpOp, SeccompCondition, SeccompFilter,
        SeccompRule, apply_filter,
    };
    use std::collections::BTreeMap;
    use std::io;

    /// Leaves the network and the other things that all programs share. A container can forbid that. The filter below
    /// then still stops every new connection.
    pub(super) fn leave(user: u32, needs: Needs) -> io::Result<()> {
        let shared = CloneFlags::CLONE_NEWNET | CloneFlags::CLONE_NEWIPC | CloneFlags::CLONE_NEWUTS;
        let _ = unshare(shared);
        let named = |what: &str, error: nix::Error| io::Error::other(format!("{what}: {error}"));
        if needs == Needs::Files {
            let none = None::<&str>;
            unshare(CloneFlags::CLONE_NEWNS)
                .map_err(|error| named("a view of its own on files", error))?;
            mount(none, "/", none, MsFlags::MS_REC | MsFlags::MS_PRIVATE, none)
                .map_err(|error| named("a view of its own on files", error))?;
            let options = format!("size=1m,mode=700,uid={user},gid={user}");
            let flags = MsFlags::MS_NOSUID | MsFlags::MS_NODEV | MsFlags::MS_NOEXEC;
            mount(none, "/tmp", Some("tmpfs"), flags, Some(options.as_str()))
                .map_err(|error| named("a /tmp of its own", error))?;
        }
        Ok(())
    }

    /// No new rights, no look from outside, an end together with the service, and only the calls that are needed.
    pub(super) fn close_down(needs: Needs) -> io::Result<()> {
        nix::sys::prctl::set_no_new_privs()?;
        nix::sys::prctl::set_dumpable(false)?;
        nix::sys::prctl::set_pdeathsig(Signal::SIGKILL)?;
        let failed = |error: &dyn std::fmt::Display| io::Error::other(error.to_string());
        for filter in filters(needs).map_err(|error| failed(&error))? {
            apply_filter(&filter).map_err(|error| failed(&error))?;
        }
        Ok(())
    }

    const WORDS: &[i64] = &[
        libc::SYS_read,
        libc::SYS_write,
        libc::SYS_readv,
        libc::SYS_writev,
        libc::SYS_recvfrom,
        libc::SYS_recvmsg,
        libc::SYS_sendto,
        libc::SYS_sendmsg,
        libc::SYS_shutdown,
        libc::SYS_getsockopt,
        libc::SYS_setsockopt,
        libc::SYS_close,
        libc::SYS_fcntl,
        libc::SYS_dup,
        libc::SYS_fstat,
        libc::SYS_ppoll,
        libc::SYS_futex,
        libc::SYS_brk,
        libc::SYS_munmap,
        libc::SYS_mremap,
        libc::SYS_madvise,
        libc::SYS_membarrier,
        libc::SYS_set_robust_list,
        libc::SYS_set_tid_address,
        libc::SYS_rseq,
        libc::SYS_sigaltstack,
        libc::SYS_rt_sigaction,
        libc::SYS_rt_sigprocmask,
        libc::SYS_rt_sigreturn,
        libc::SYS_restart_syscall,
        libc::SYS_tgkill,
        libc::SYS_gettid,
        libc::SYS_getpid,
        libc::SYS_geteuid,
        libc::SYS_getuid,
        libc::SYS_sched_yield,
        libc::SYS_sched_getaffinity,
        libc::SYS_clock_gettime,
        libc::SYS_clock_nanosleep,
        libc::SYS_nanosleep,
        libc::SYS_getrandom,
        libc::SYS_exit,
        libc::SYS_exit_group,
        // The other filter says that this one does not exist, and then `clone` is used, which shows what it makes.
        libc::SYS_clone3,
        #[cfg(target_arch = "x86_64")]
        libc::SYS_poll,
        #[cfg(target_arch = "x86_64")]
        libc::SYS_time,
    ];

    const FILES: &[i64] = &[
        libc::SYS_execve,
        libc::SYS_mmap,
        libc::SYS_mprotect,
        libc::SYS_openat,
        libc::SYS_unlinkat,
        libc::SYS_mkdirat,
        libc::SYS_pread64,
        libc::SYS_lseek,
        libc::SYS_newfstatat,
        libc::SYS_statx,
        libc::SYS_statfs,
        libc::SYS_fstatfs,
        libc::SYS_readlinkat,
        libc::SYS_faccessat,
        libc::SYS_faccessat2,
        libc::SYS_getdents64,
        libc::SYS_getcwd,
        libc::SYS_uname,
        libc::SYS_sysinfo,
        libc::SYS_umask,
        libc::SYS_getgid,
        libc::SYS_getegid,
        libc::SYS_getppid,
        libc::SYS_prlimit64,
        libc::SYS_getrusage,
        libc::SYS_pipe2,
        libc::SYS_dup3,
        libc::SYS_pselect6,
        libc::SYS_eventfd2,
        libc::SYS_epoll_create1,
        libc::SYS_epoll_ctl,
        libc::SYS_epoll_pwait,
        libc::SYS_getsockname,
        libc::SYS_getpeername,
        libc::SYS_ioctl,
        libc::SYS_prctl,
        #[cfg(target_arch = "x86_64")]
        libc::SYS_open,
        #[cfg(target_arch = "x86_64")]
        libc::SYS_stat,
        #[cfg(target_arch = "x86_64")]
        libc::SYS_lstat,
        #[cfg(target_arch = "x86_64")]
        libc::SYS_access,
        #[cfg(target_arch = "x86_64")]
        libc::SYS_readlink,
        #[cfg(target_arch = "x86_64")]
        libc::SYS_unlink,
        #[cfg(target_arch = "x86_64")]
        libc::SYS_mkdir,
        #[cfg(target_arch = "x86_64")]
        libc::SYS_rmdir,
        #[cfg(target_arch = "x86_64")]
        libc::SYS_select,
        #[cfg(target_arch = "x86_64")]
        libc::SYS_epoll_wait,
        #[cfg(target_arch = "x86_64")]
        libc::SYS_arch_prctl,
    ];

    type Found<T> = Result<T, seccompiler::BackendError>;

    /// True when the bits of `mask` in an argument are exactly `value`.
    fn bits(argument: u8, mask: u64, value: u64) -> Found<Vec<SeccompRule>> {
        let compare = SeccompCmpOp::MaskedEq(mask);
        let is = SeccompCondition::new(argument, SeccompCmpArgLen::Qword, compare, value)?;
        Ok(vec![SeccompRule::new(vec![is])?])
    }

    pub(super) fn filters(needs: Needs) -> Found<Vec<BpfProgram>> {
        let arch = std::env::consts::ARCH.try_into()?;
        let mut calls: BTreeMap<i64, Vec<SeccompRule>> =
            WORDS.iter().map(|call| (*call, Vec::new())).collect();
        let thread = u64::from(libc::CLONE_THREAD.cast_unsigned());
        let runs = u64::from(libc::PROT_EXEC.cast_unsigned());
        // Threads, but no processes.
        calls.insert(libc::SYS_clone, bits(0, thread, thread)?);
        match needs {
            Needs::Nothing => {
                // Memory that cannot be run.
                calls.insert(libc::SYS_mmap, bits(2, runs, 0)?);
                calls.insert(libc::SYS_mprotect, bits(2, runs, 0)?);
                // Naming a thread or a piece of memory.
                let mut named = bits(0, u64::MAX, 15)?;
                named.extend(bits(0, u64::MAX, 0x5356_4d41)?);
                calls.insert(libc::SYS_prctl, named);
            }
            Needs::Files => calls.extend(FILES.iter().map(|call| (*call, Vec::new()))),
        }
        let refuse = |code: i32| SeccompAction::Errno(code.cast_unsigned());
        let first = SeccompFilter::new(calls, refuse(libc::EPERM), SeccompAction::Allow, arch)?;
        let newer = BTreeMap::from([(libc::SYS_clone3, Vec::new())]);
        let second = SeccompFilter::new(newer, SeccompAction::Allow, refuse(libc::ENOSYS), arch)?;
        // The strict one goes last, because it also stops the next filter.
        Ok(vec![second.try_into()?, first.try_into()?])
    }

    #[cfg(test)]
    mod tests {
        use super::*;

        #[test]
        fn the_filters_can_be_made() {
            for needs in [Needs::Nothing, Needs::Files] {
                assert_eq!(filters(needs).unwrap().len(), 2);
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn every_process_has_a_user_of_its_own() {
        let users: Vec<User> = (0..USERS).map(|_| User::take().unwrap()).collect();
        let numbers: BTreeSet<u32> = users.iter().map(User::number).collect();
        assert_eq!(numbers.len(), USERS as usize);
        assert!(numbers.iter().all(|number| is_ours(*number)));
        User::take().unwrap_err();
        let first = users[0].number();
        drop(users);
        assert_eq!(User::take().unwrap().number(), first);
    }

    #[test]
    fn no_other_user_is_touched() {
        for user in [0, 501, 1000, FIRST - 1, FIRST + USERS] {
            confine(user, Needs::Nothing).unwrap_err();
            end_all(user).unwrap_err();
        }
        if !geteuid().is_root() {
            end_all(FIRST).unwrap_err();
        }
    }
}
