#![expect(
    unsafe_code,
    reason = "the groups and the priority of a process can only be changed through system calls"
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
/// Containers of one machine share these numbers, and with them what the system counts for each user. So every service
/// takes its users from one of these groups.
const GROUPS: u32 = 1024;

static TAKEN: Mutex<BTreeSet<u32>> = Mutex::new(BTreeSet::new());

pub fn is_ours(user: u32) -> bool {
    (FIRST..FIRST + GROUPS * USERS).contains(&user)
}

/// The first user of a service. `space` is the number of what it sees of the processes of the machine: always the same
/// outside of containers, and another one in each container.
fn first(space: u64) -> u32 {
    let group = u32::try_from(space % u64::from(GROUPS)).unwrap_or(0);
    FIRST + group * USERS
}

fn space() -> u64 {
    #[cfg(target_os = "linux")]
    if let Ok(found) = std::fs::metadata("/proc/self/ns/pid") {
        return std::os::unix::fs::MetadataExt::ino(&found);
    }
    0
}

/// A user for one process. It is given out again once everything that ran as this user is gone.
#[derive(Debug)]
pub struct User(u32);

impl User {
    pub fn take() -> io::Result<Self> {
        let mut taken = TAKEN.lock().unwrap_or_else(PoisonError::into_inner);
        let first = first(space());
        let free = (first..first + USERS).find(|user| !taken.contains(user));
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
        let caged = Self {
            child: Arc::new(Mutex::new(Some(spawn(command)?))),
            user: Some(user),
            program,
        };
        // Without somebody who watches there is no process.
        #[cfg(target_os = "macos")]
        watch(Arc::clone(&caged.child))?;
        Ok(caged)
    }

    /// Whether the system says that the cage is there, for a program of others that puts on a part of it itself. A
    /// filter that this service has from systemd holds for the program too, so it has to have more than that.
    #[cfg(target_os = "linux")]
    pub fn is_closed(&self) -> bool {
        let child = self.child.lock().unwrap_or_else(PoisonError::into_inner);
        let Some(child) = child.as_ref() else {
            return false;
        };
        let count = |process: &str| {
            let status = std::fs::read_to_string(format!("/proc/{process}/status")).ok()?;
            count_filters(&status)
        };
        match (count(&child.id().to_string()), count("self")) {
            (Some(its), Some(ours)) => its >= ours + linux::FILTERS,
            _ => false,
        }
    }

    /// Whether the system says that the sandbox is around it.
    #[cfg(target_os = "macos")]
    pub fn is_closed(&self) -> bool {
        let child = self.child.lock().unwrap_or_else(PoisonError::into_inner);
        child
            .as_ref()
            .and_then(|child| libc::pid_t::try_from(child.id()).ok())
            .is_some_and(is_sandboxed)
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

/// How many filters for calls a process has. `None` when the system does not say so, which is before Linux 5.9.
#[cfg(target_os = "linux")]
fn count_filters(status: &str) -> Option<u32> {
    let count = status
        .lines()
        .find_map(|line| line.strip_prefix("Seccomp_filters:"))?;
    count.trim().parse().ok()
}

/// Whether the system refuses this process to connect, to start another one and to write files.
#[cfg(target_os = "macos")]
fn is_sandboxed(process: libc::pid_t) -> bool {
    unsafe extern "C" {
        // From libsystem_sandbox, which every program has. More than zero is a refusal.
        fn sandbox_check(
            process: libc::pid_t,
            operation: *const libc::c_char,
            kind: libc::c_int,
            ...
        ) -> libc::c_int;
    }
    [c"network-outbound", c"process-fork", c"file-write-create"]
        .iter()
        // SAFETY: the name is a text with an end that the call only reads, and kind 0 means that nothing follows.
        .all(|operation| unsafe { sandbox_check(process, operation.as_ptr(), 0) } > 0)
}

/// The first, one that listens, and room for what a library starts.
const MOST_THREADS: u64 = 8;

/// More than any reader needs. On Linux the system itself keeps to such a limit.
#[cfg(target_os = "macos")]
const MOST_MEMORY: u64 = 512 << 20;

/// Whether a process takes more than it may. `None` when it is gone.
#[cfg(target_os = "macos")]
fn takes_too_much(process: libc::pid_t) -> Option<bool> {
    let mut usage = std::mem::MaybeUninit::<libc::rusage_info_v2>::zeroed();
    // SAFETY: for this flavor the system writes one rusage_info_v2, which `usage` has room for. All its fields are
    // numbers, for which zero is a value.
    let memory = unsafe {
        let place = usage.as_mut_ptr().cast();
        (libc::proc_pid_rusage(process, libc::RUSAGE_INFO_V2, place) == 0)
            .then(|| usage.assume_init().ri_phys_footprint)
    }?;
    let mut task = std::mem::MaybeUninit::<libc::proc_taskinfo>::zeroed();
    let size = libc::c_int::try_from(size_of::<libc::proc_taskinfo>()).ok()?;
    // SAFETY: the system writes at most `size` bytes, which is what `task` has room for. All its fields are numbers,
    // for which zero is a value.
    let threads = unsafe {
        let place = task.as_mut_ptr().cast();
        (libc::proc_pidinfo(process, libc::PROC_PIDTASKINFO, 0, place, size) == size)
            .then(|| task.assume_init().pti_threadnum)
    }?;
    Some(memory > MOST_MEMORY || u64::try_from(threads).is_ok_and(|threads| threads > MOST_THREADS))
}

/// Puts this thread before all that share their time, so that it also gets its turn when a thousand others are busy.
#[cfg(target_os = "macos")]
fn go_first() {
    // SAFETY: the structure holds only numbers, for which zero is a value. The call reads it and nothing else.
    unsafe {
        let mut how: libc::sched_param = std::mem::zeroed();
        how.sched_priority = libc::sched_get_priority_max(libc::SCHED_RR);
        libc::pthread_setschedparam(libc::pthread_self(), libc::SCHED_RR, &raw const how);
    }
}

/// Ends a process that takes too much. macOS has limits for memory and threads and does not keep to them.
#[cfg(target_os = "macos")]
fn watch(child: Arc<Mutex<Option<Child>>>) -> io::Result<()> {
    let look = move || {
        let mut child = child.lock().unwrap_or_else(PoisonError::into_inner);
        let Some(running) = child.as_mut() else {
            return false;
        };
        let process = libc::pid_t::try_from(running.id()).ok();
        match process.and_then(takes_too_much) {
            Some(false) => true,
            Some(true) => {
                let _ = running.kill();
                false
            }
            None => false,
        }
    };
    std::thread::Builder::new()
        .name("watch".to_owned())
        .spawn(move || {
            go_first();
            while look() {
                std::thread::sleep(Duration::from_millis(50));
            }
        })
        .map(drop)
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

/// Ends what an earlier service left behind, and nothing of the containers on this machine. A process that is not hostile ends by itself when its service is gone.
pub fn sweep_all(program: &Path) {
    let first = first(space());
    let users = users_with_processes().unwrap_or_default();
    for user in users.range(first..first + USERS).copied() {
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
pub fn confine(user: u32) -> io::Result<()> {
    limit(user)?;
    #[cfg(target_os = "linux")]
    linux::close_down()?;
    Ok(())
}

/// Everything of the cage that also holds for the program that this one becomes.
fn limit(user: u32) -> io::Result<()> {
    if !is_ours(user) {
        return Err(io::ErrorKind::InvalidInput.into());
    }
    for (what, most) in [
        (Resource::RLIMIT_CORE, 0),
        (Resource::RLIMIT_FSIZE, 0),
        (Resource::RLIMIT_NOFILE, 16),
        // macOS knows this one and does not keep to it.
        #[cfg(target_os = "linux")]
        (Resource::RLIMIT_DATA, 256 << 20),
        #[cfg(target_os = "linux")]
        (Resource::RLIMIT_NPROC, MOST_THREADS),
    ] {
        setrlimit(what, most, most)
            .map_err(|error| io::Error::other(format!("{what:?}: {error}")))?;
    }
    // The service and all other VPNs go first when the processor is busy.
    // SAFETY: this takes one number and changes nothing in memory.
    let _ = unsafe { libc::nice(19) };
    become_user(user)
}

/// The words with which this program becomes another one in the cage. See [`enter`].
pub const ENTER: [&str; 3] = ["service", "enter", "--user"];

/// The command that starts a program of others in the cage as this user. It starts this program first, which goes in the
/// cage and becomes the other one.
pub fn command(program: &Path, user: &User) -> io::Result<Command> {
    let mut command = Command::new(std::env::current_exe()?);
    command
        .args(ENTER)
        .arg(user.number().to_string())
        .arg(program)
        .env_clear()
        .current_dir("/");
    Ok(command)
}

/// Goes in the cage and becomes this program, which has to put on the filters itself on Linux, because it cannot start
/// with them. Only comes back when that fails.
pub fn enter(user: u32, program: &Path) -> io::Error {
    use std::os::unix::process::CommandExt;
    let command = limit(user).and_then(|()| {
        #[cfg(target_os = "macos")]
        return sandbox(program, &[PROFILE, JUDGE].concat());
        #[cfg(target_os = "linux")]
        linux::alone().map(|()| Command::new(program))
    });
    match command {
        Ok(mut command) => {
            let error = command.env_clear().exec();
            io::Error::other(format!("{}: {error}", program.display()))
        }
        Err(error) => error,
    }
}

/// What a program of others may ask of the system once it runs, as the system takes it: one text of hexadecimal digits
/// for each filter. On macOS the sandbox is around it from the start.
#[cfg(target_os = "linux")]
pub fn filters() -> io::Result<Vec<String>> {
    linux::for_others()
}

/// The command that starts this program again in the sandbox of macOS. It runs with the rights that this process has by then.
#[cfg(target_os = "macos")]
pub fn sandboxed(program: &Path) -> io::Result<Command> {
    sandbox(program, PROFILE)
}

#[cfg(target_os = "macos")]
fn sandbox(program: &Path, profile: &str) -> io::Result<Command> {
    let tool = find("sandbox-exec").ok_or(io::ErrorKind::NotFound)?;
    let program = program.canonicalize().map_err(|error| {
        io::Error::other(format!(
            "{} is not for every user: {error}",
            program.display()
        ))
    })?;
    let mut command = Command::new(tool);
    let mut told = std::ffi::OsString::from("program=");
    told.push(&program);
    command.args(["-p", profile, "-D"]).arg(told).arg(program);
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

/// Judging certificates is done by a service of the system. A browser that comes back is heard on a socket that the
/// service opened.
#[cfg(target_os = "macos")]
const JUDGE: &str = r#"(allow file-read* (subpath "/private/etc/ssl") (subpath "/private/var/db/mds") (subpath "/Library/Keychains"))
(allow file-read-metadata (literal "/etc") (literal "/var") (literal "/private") (literal "/private/etc") (literal "/Library"))
(allow mach-lookup (global-name "com.apple.trustd") (global-name "com.apple.trustd.agent") (global-name "com.apple.SecurityServer"))
(allow network-inbound (local tcp "localhost:8020"))
"#;

#[cfg(target_os = "linux")]
mod linux {
    use nix::sys::signal::Signal;
    use seccompiler::{
        BpfProgram, SeccompAction, SeccompCmpArgLen, SeccompCmpOp, SeccompCondition, SeccompFilter,
        SeccompRule, apply_filter,
    };
    use std::collections::BTreeMap;
    use std::io;

    /// No new rights, no look from outside, an end together with the service, and only the calls that are needed.
    pub(super) fn close_down() -> io::Result<()> {
        alone()?;
        for filter in filters(false).map_err(io::Error::other)? {
            apply_filter(&filter).map_err(io::Error::other)?;
        }
        Ok(())
    }

    pub(super) fn alone() -> io::Result<()> {
        nix::sys::prctl::set_no_new_privs()?;
        nix::sys::prctl::set_dumpable(false)?;
        nix::sys::prctl::set_pdeathsig(Signal::SIGKILL)?;
        Ok(())
    }

    pub(super) fn for_others() -> io::Result<Vec<String>> {
        let text = |filter: BpfProgram| {
            filter.iter().fold(String::new(), |text, one| {
                let (code, yes, no, number) = (one.code, one.jt, one.jf, one.k);
                text + &format!("{code:04x}{yes:02x}{no:02x}{number:08x}")
            })
        };
        let filters = filters(true).map_err(io::Error::other)?;
        Ok(filters.into_iter().map(text).collect())
    }

    /// How many [`for_others`] gives.
    pub(super) const FILTERS: u32 = 2;

    /// What a library asks for on top of that, all about sockets that it was given.
    const OTHERS: &[i64] = &[
        libc::SYS_accept,
        libc::SYS_accept4,
        libc::SYS_getpeername,
        libc::SYS_getsockname,
        libc::SYS_dup3,
        libc::SYS_pselect6,
        #[cfg(target_arch = "x86_64")]
        libc::SYS_dup2,
        #[cfg(target_arch = "x86_64")]
        libc::SYS_select,
    ];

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

    type Found<T> = Result<T, seccompiler::BackendError>;

    /// True when the bits of `mask` in an argument are exactly `value`.
    fn bits(argument: u8, mask: u64, value: u64) -> Found<SeccompCondition> {
        let compare = SeccompCmpOp::MaskedEq(mask);
        SeccompCondition::new(argument, SeccompCmpArgLen::Qword, compare, value)
    }

    fn filters(others: bool) -> Found<Vec<BpfProgram>> {
        let arch = std::env::consts::ARCH.try_into()?;
        let mut calls: BTreeMap<i64, Vec<SeccompRule>> =
            WORDS.iter().map(|call| (*call, Vec::new())).collect();
        let number = |bits: libc::c_int| u64::from(bits.cast_unsigned());
        let rule = |all: Vec<SeccompCondition>| SeccompRule::new(all);
        // Threads, but no processes.
        let thread = number(libc::CLONE_THREAD);
        calls.insert(libc::SYS_clone, vec![rule(vec![bits(0, thread, thread)?])?]);
        // Memory that cannot be run, and only of the kind that the limit counts: not shared with others, not growing
        // like a stack, not in huge pages.
        let runs = number(libc::PROT_EXEC);
        let kinds = number(libc::MAP_TYPE | libc::MAP_GROWSDOWN | libc::MAP_HUGETLB);
        let private = bits(3, kinds, number(libc::MAP_PRIVATE))?;
        calls.insert(
            libc::SYS_mmap,
            vec![rule(vec![bits(2, runs, 0)?, private])?],
        );
        calls.insert(libc::SYS_mprotect, vec![rule(vec![bits(2, runs, 0)?])?]);
        // Naming a thread or a piece of memory.
        let named = |what| rule(vec![bits(0, u64::MAX, what)?]);
        calls.insert(libc::SYS_prctl, vec![named(15)?, named(0x5356_4d41)?]);
        if others {
            calls.extend(OTHERS.iter().map(|call| (*call, Vec::new())));
            // It has a socket for packets, which could also talk to other programs here when it names them.
            calls.remove(&libc::SYS_sendmsg);
            calls.insert(libc::SYS_sendto, vec![rule(vec![bits(4, u64::MAX, 0)?])?]);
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
            assert_eq!(filters(false).unwrap().len(), 2);
            assert_eq!(for_others().unwrap().len(), FILTERS as usize);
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

    #[cfg(target_os = "linux")]
    #[test]
    fn filters_are_counted_and_not_only_seen() {
        let status = |mode, more| format!("Name:\tx\nSeccomp:\t{mode}\n{more}Cpus_allowed:\tf\n");
        assert_eq!(count_filters(&status(2, "Seccomp_filters:\t6\n")), Some(6));
        assert_eq!(count_filters(&status(0, "Seccomp_filters:\t0\n")), Some(0));
        assert_eq!(count_filters(&status(2, "")), None);
        assert_eq!(count_filters(""), None);
    }

    #[cfg(target_os = "macos")]
    #[test]
    fn a_process_without_a_sandbox_is_noticed() {
        let process = |id: u32| libc::pid_t::try_from(id).unwrap();
        let mut free = Command::new("/bin/sleep").arg("20").spawn().unwrap();
        let sandboxed = is_sandboxed(process(free.id()));
        free.kill().unwrap();
        free.wait().unwrap();
        assert!(!sandboxed);
        let mut boxed = sandboxed_sleep();
        let started = std::time::Instant::now();
        while !is_sandboxed(process(boxed.id())) && started.elapsed() < Duration::from_secs(10) {
            std::thread::sleep(Duration::from_millis(20));
        }
        let sandboxed = is_sandboxed(process(boxed.id()));
        boxed.kill().unwrap();
        boxed.wait().unwrap();
        assert!(sandboxed);
    }

    #[cfg(target_os = "macos")]
    fn sandboxed_sleep() -> Child {
        let mut command = sandboxed(Path::new("/bin/sleep")).unwrap();
        command.arg("20").spawn().unwrap()
    }

    #[test]
    fn services_next_to_each_other_have_other_users() {
        // As the system numbers them one after the other.
        let firsts: BTreeSet<u32> = (0..1024).map(|at| first(4_026_531_836 + at)).collect();
        assert_eq!(firsts.len(), 1024);
        assert!(
            firsts
                .iter()
                .all(|first| is_ours(*first) && is_ours(first + USERS - 1))
        );
        assert_eq!(first(0), FIRST);
    }

    #[test]
    fn no_other_user_is_touched() {
        for user in [0, 501, 1000, FIRST - 1, FIRST + GROUPS * USERS] {
            confine(user).unwrap_err();
            end_all(user).unwrap_err();
        }
        if !geteuid().is_root() {
            end_all(FIRST).unwrap_err();
        }
    }
}
