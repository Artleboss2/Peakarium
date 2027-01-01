# Architecture

Status: specification for milestones 0 to 3. Converter v0 (`tools/converter`),
the signing gate harness (`loose` dylib and `framework` layouts), `peakarium
build` (with `resources.arsc` label resolution), the local `peakarium desk`
upload page, the loader v0 core (`engine/loader`), the syscall layer v0 core
(`engine/syscall`, including memory, files, filesystem metadata, sockets,
ioctl, polling, process identity/limits and signals) and the Guest System v0
core (`engine/guest`) exist; paths marked "planned" do not exist yet. The
engine cores are portable C++20 with tests on the build machine, not yet
wired into the xtool app or run on the iPhone.

## Decisions

| # | Decision | Reason |
| --- | --- | --- |
| D1 | Convert and sign Android libraries at build time, on the computer. | The signing key is only on the computer (Sideloadly). On-device conversion would need the key on the iPhone, which violates C2. |
| D2 | No CPU emulation: guest code is native arm64, rewritten where Apple's ABI differs. | Native speed, and no JIT is needed. |
| D3 | Every converted library is a signed Mach-O dylib. `dyld` maps it; our loader links it like Android's `linker64`. | iOS only runs signed code. Once `dyld` maps the signed file, our loader only writes data pages. |
| D4 | Guest libc is AOSP Bionic, built for arm64 and shipped as prebuilt guest code. A user-space Linux layer answers syscalls. | Real Android libraries expect Bionic types and behavior. Reimplementing them is riskier than shipping them. |
| D5 | Version 1 has a mini-JVM for Java glue, not ART. | Unity IL2CPP keeps game logic in native code. Only thin Java glue is needed; skipping a DEX interpreter saves time and memory. |
| D6 | Graphics use ANGLE (OpenGL ES on Metal) and MoltenVK (Vulkan on Metal). No Metal 4. | A13 supports Metal 3. KosmicKrisp and other Metal 4 paths cannot run on iPhone 11. |
| D7 | One app per process, one IPA per app. | ART and loaded libraries cannot be unloaded safely; the build tool already produces a dedicated IPA. |
| D8 | App files live in the app container; Android paths are virtual. | No root file-system image and no Android users. |
| D9 | Missing APIs are reported and refused, never faked silently. | A silent stub hides incompatibility and produces crashes far from the cause. |
| D10 | Convert the whole app once at build time; no on-device APK upload or on-the-fly translation. The computer page `peakarium desk` turns one uploaded APK into one unsigned IPA. | One complete IPA is simpler, can be shared, and needs no code generation on the phone. On-the-fly translation would violate C1 (no JIT) and C2 (the signing key stays on the computer). |

## Two sides

### Build side (computer, macOS or Linux)

<p align="center">
  <img src="images/architecture-build.svg" alt="Build stages from APK to one IPA: inspect, plan, convert, stage and package" width="100%">
</p>

`app.apk` → inspect → plan → convert → stage → package → `Peakarium-<package>.ipa` → Sideloadly signs it.

`peakarium` is a Python 3 command-line tool (standard library only). It
inspects APKs (`inspect`), stages the milestone 1 signing-gate IPA
(`signing-gate`: convert the probe fixture, add `Frameworks/libprobe.dylib`
(`--layout loose`, default) or `Frameworks/libprobe.framework/libprobe`
(`--layout framework`, fallback), and zip the xtool-built app), builds an
unsigned IPA from an APK (`build`),
and serves a local upload page (`desk`). Heavy conversion code is the separate
native tool called by it.

The `desk` command is the only listening socket. It is a standard-library
loopback HTTP server (`127.0.0.1`, default port 8765): it adds no package,
makes no external network call, serves one embedded HTML page with a strict
Content-Security-Policy, and starts the same `build_apk` job after an upload.
This reason is recorded here because `tools/peakarium` otherwise makes no
network calls.

Stages of `peakarium build` (milestone 1; v0 exists):

1. **Inspect**: parse the manifest, libraries, assets, and the application
   label string from `resources.arsc`. Refuse early with every reason at once
   when a library cannot be converted.
2. **Plan**: choose the graphics backend, the set of native libraries to
   embed, and the entry library when named. Write `peakarium.json`.
3. **Convert**: for each arm64-v8a `.so`, rewrite the instructions that cannot
   run on iOS, lay it out for 16 KiB pages, and wrap it in a Mach-O dylib
   container. Copy imported/system libraries only if the runtime does not
   provide them.
4. **Stage**: copy the app shell and runtime (from the base app), add
   `Frameworks/` containers (loose dylibs first; the signing gate can stage
   the probe as an embedded `.framework` bundle with `--layout framework` if
   Sideloadly requires it), `Payload/` assets, and `peakarium.json`.
5. **Package**: build the shell with `xtool dev build --ipa --configuration
   release` when the shell is built from source, inject the converted payload,
   and zip the `.ipa`. The user signs with Sideloadly.

Build v0 takes a prebuilt xtool app bundle (`--app`) and the converter
binary (`--converter`). It converts every arm64-v8a `.so` to
`Frameworks/<name without .so>.dylib` (the manifest keeps the original `.so`
names for the loader), extracts `assets/` into `Payload/`, writes
`peakarium.json` with the requested graphics backend, and zips the unsigned
IPA. It resolves a literal application label, or one referenced by resource
ID from `resources.arsc`: default configuration first, locale fallback,
dense / 16-bit-offset / sparse type entries, standard and compact simple
entries, and reference chains up to 8. It refuses APKs without a package or
arm64 code, and APKs whose label is missing or cannot be resolved. Icons and
other resource references remain for later. `entryLibrary` stays null unless
`--entry-library` names one of the APK libraries. Building the app shell with
xtool and packaging the probe app remain to do.

The `desk` command wraps this pipeline in a local page: choose or drop an APK,
follow the job, then download the unsigned IPA (`--entry-library` is passed
through to the build). A failed job shows the build error and writes no IPA.
The page warns when the app bundle or converter is missing. It converts the whole app once on the computer; nothing is translated
on the iPhone.

### Device side (iPhone, Darwin ABI host + Android ABI guest)

```
Peakarium.app
├── Peakarium                    SwiftUI shell + runtime (Objective-C++/C++ static libs)
├── Frameworks/
│   ├── P<lib>.dylib             converted app libraries (signed by Sideloadly)
│   └── (runtime dylibs)         ANGLE, MoltenVK, guest system containers
├── Payload/                     extracted assets and resources
└── peakarium.json               manifest written by the build tool
```

<p align="center">
  <img src="images/architecture-worlds.svg" alt="SwiftUI host shell in the Darwin world connected by narrow boundaries to the Android ABI guest world" width="100%">
</p>

`Peakarium.app` → `LaunchState` → runtime start → host runtime ↔ guest libraries.

Guest code reaches host code only through syscall veneers and generated
front-library thunks. Host code never calls guest code on a host thread; it
posts events into guest-read channels. This keeps faults attributable and
avoids delivering a Darwin signal inside host frameworks.

## Components

### App shell (`Sources/Peakarium`, `Sources/PeakariumCore`)

- `PeakariumApp`: one window, one `LaunchState`; when
  `Frameworks/libprobe.dylib` or `Frameworks/libprobe.framework/libprobe` is
  present it runs the milestone 1 signing gate and hands the `dlopen` result
  to `HomeView`.
- `HomeView`: shows no application, a ready application, or an incompatible
  manifest; when present it also shows the signing gate line. Later it gains
  Start, a frame-rate counter, and Quit.
- `PeakariumCore`: `EmbeddedApp` (the manifest model), `LaunchState`, schema
  checks. Platform-independent, tested with `swift test`.
- The shell never holds Android logic.

### Runtime engine (`engine/`)

| Area | Path | Owns |
| --- | --- | --- |
| Loader | `engine/loader` | Android linker semantics: load groups, namespaces, symbol lookup and versions, RELA/RELR/APS2/IRELATIVE relocations, TLS, `init_array`, `dlopen`/`dlsym`/`dl_iterate_phdr`. Opens containers with `dlopen`, writes only data. v0 core exists (portable, tested); see below. |
| Syscall layer | `engine/syscall` | Memory, files and descriptors, filesystem metadata, threads/futex, signals, time, sockets, polling, ioctl, process identity/credentials/limits, memfd/ashmem, `/proc` minimum, Android properties. Linux numbers never reach Darwin. v0 core exists (portable, tested); see below. |
| Guest system | `engine/guest` | Bionic (`libc`, `libm`, `libdl`), `ld-android`, NDK front libraries (`liblog`, `libandroid`, `libEGL`, `libGLESv2`, `libvulkan`, `libOpenSLES`, `libaaudio`, ...). Prebuilt, pinned, with provenance. Guest System v0 core exists (portable, tested): host-backed fronts for a narrow libc/libm set, `liblog`, assets, EGL/GLES2 subset, AAudio and OpenSL ES, wired to the loader and syscall layer; Bionic and the iOS host backends are still to do. See below. |
| Mini-JVM | `engine/java` (planned) | `JNIEnv`, class and method registry, field and native-method binding, thin stand-ins for the Java framework classes Unity calls. No DEX execution. |
| Graphics | `engine/graphics` (planned) | EGL/GLES/Vulkan host bridge, `CAMetalLayer` presentation, swapchain copy, surface lifetime, GPU background gate. |
| Audio and input | `engine/media` (planned) | AAudio/OpenSL ES on `AVAudioEngine`; touch/keys/controller on UIKit. |
| Converter | `tools/converter` (build time) | Rewrites arm64 code and writes Mach-O containers. Runs on the build machine, tested on fixtures. v0 exists (milestone 1, step 1); layout in [`container-format.md`](container-format.md). |

#### Loader, syscall and Guest System cores v0

Both cores are portable C++20 with no external dependencies, tested on the
build machine (`make -C engine/loader test`, `make -C engine/syscall test`).
They do not yet map signed containers with `dyld`, install the per-thread
block pointer in Darwin TSD slot 6, or run on the iPhone.

- **Loader v0** parses the Mach-O segments and `PKRMACH1` metadata (guest
  bias, descriptors, syscall slot), fills the syscall slot with the helper
  address, owns the 1024-byte per-thread block layout, parses guest ELF64
  AArch64 dynamic tables, orders `DT_NEEDED` groups, resolves symbols with
  GNU/SysV hashes and version definitions/requirements, and applies data-only
  relocations (`RELATIVE`, `ABS64`, `GLOB_DAT`, `JUMP_SLOT`, `IRELATIVE`,
  `COPY` from guest providers, `TLS_TPREL64`, `TLS_DTPREL64`, `DT_RELR`, and
  APS2 packed relocations from `DT_ANDROID_RELA`/`DT_ANDROID_RELASZ`).
  Writes to executable guest segments and text relocations are refused.
  APS2 tables are structurally validated before any relocation is applied
  (magic, SLEB128 bounds, group sizes and flags, offset/addend overflow,
  16M-relocation cap); the following apply pass uses the same relocation path
  as `DT_RELA` (a failure during apply is not rolled back, as for `DT_RELA`).
  Android `REL` and Android `RELR` tags are refused with explicit errors.
  `dlsym` and image iteration are exposed; guest init functions and IRELATIVE
  resolvers are not executed by the core.
- **Syscall layer v0** implements the Linux AArch64 syscall ABI: memory
  (`mmap`, `munmap`, `mprotect`, `mremap`, `brk`) with `PROT_EXEC` always
  refused. `mmap` handles anonymous mappings, maps host files directly
  (`MAP_PRIVATE`/`MAP_SHARED`, page-aligned offsets) and serves memfd as a
  private snapshot; shared memfd mappings, `MAP_FIXED`, `MAP_FIXED_NOREPLACE`
  and `MAP_HUGETLB` return `-ENOSYS` directly. `mremap` grows private
  anonymous mappings with `MREMAP_MAYMOVE` and shrinks them in place;
  shared/file-backed mappings,
  `MREMAP_FIXED` and `MREMAP_DONTUNMAP` return `-ENOSYS` directly. The layer
  also provides virtual mounts (`/data/data/<package>` writable, `/system`
  read-only) with descriptor and file syscalls, `memfd_create`, clocks,
  futexes, `getrandom`, process ids, process credentials/groups/process
group/session, resource limits, `getrusage`/`times`/`getcpu`, `prctl`
  thread name/dumpable/pdeathsig/no_new_privs, signal actions/masks/pending
  set with synchronous handler delivery, and diagnostics for unsupported
  numbers. `readlinkat`
  resolves synthetic `/proc/self/cwd` and `/proc/self/fd/<n>` links (open
  descriptors return their virtual paths, pipes report `pipe:[inode]`;
  standard descriptors 0/1/2 return `/dev/stdin`, `/dev/stdout`,
  `/dev/stderr`); existing non-symlinks return `-EINVAL`, host symlinks
  return their raw target (truncated to `bufsiz`), and other `/proc` entries
  stay missing. Sockets v0 covers AF_INET/AF_INET6 stream and datagram sockets
  over host BSD sockets (`socket`, `bind`, `listen`, `accept`/`accept4`,
  `connect`, `sendto`, `recvfrom`, `sendmsg`, `recvmsg`, `getsockname`,
  `getpeername`, `setsockopt`, `getsockopt`, `shutdown`, plus `read`/`write`
  and `O_NONBLOCK` through `fcntl`) and AF_UNIX `socketpair`. The option subset
  is `SO_REUSEADDR`, `SO_TYPE`, `SO_ERROR`, `SO_BROADCAST`,
  `SO_SNDBUF`/`SO_RCVBUF`, `SO_KEEPALIVE`, `SO_LINGER`, `SO_REUSEPORT`,
  `SO_RCVTIMEO`/`SO_SNDTIMEO`, `IP_TOS`/`IP_TTL`, `IPV6_V6ONLY`,
  `TCP_NODELAY`, `TCP_MAXSEG` and `TCP_KEEPIDLE`/`KEEPINTVL`/`KEEPCNT`
  where the host provides them; other options return `-ENOPROTOOPT` and
  unknown levels return `-EOPNOTSUPP`. Message flags are limited to
  `MSG_OOB`, `MSG_PEEK`, `MSG_DONTROUTE`, `MSG_DONTWAIT`, `MSG_EOR`,
  `MSG_MORE` (send), `MSG_NOSIGNAL`, `MSG_CONFIRM`, `MSG_WAITALL` and
  `MSG_TRUNC` (receive); other flags return `-EINVAL`. `sendmsg`/`recvmsg`
  read the 56-byte AArch64 `msghdr`, allow up to 1024 iovecs (total capped at
  0x7ffff000 bytes) and an optional `msg_name` address (AF_INET/AF_INET6;
  AF_UNIX `sendmsg` `msg_name` destinations return `-ENOSYS`, non-null
  `msg_name` with `msg_namelen = 0` is treated as no destination, and
  `recvmsg` reports AF_UNIX source addresses when present), accept the same
  flags plus `MSG_CMSG_CLOEXEC` on receive (ignored), map output `msg_flags`
  for `MSG_TRUNC`/`MSG_OOB`/`MSG_EOR`/`MSG_CTRUNC` and write back `recvmsg`
  `msg_namelen` (preserved when `msg_name` is null) with
  `msg_controllen = 0`. Ancillary control data is not implemented: `sendmsg`
  with a non-empty `msg_controllen` returns `-EFAULT` when `msg_control` is
  null and `-ENOSYS` otherwise, and `recvmsg` ignores its control buffer.
  Host SIGPIPE is
  suppressed on socket sends, so a closed peer returns `-EPIPE`; v0 does not
  synthesize a guest SIGPIPE from that error.
  `mmap` on a socket descriptor returns `-EPERM`. Descriptor ioctl v0 handles
  `FIOCLEX`/`FIONCLEX` (per-descriptor `FD_CLOEXEC`, argument ignored),
  `FIONBIO` (a 32-bit int toggles the shared `O_NONBLOCK` flag and mirrors it
  to host files and sockets) and `FIONREAD` (a 32-bit signed count: host
  regular files and memfd report size minus offset, negative past the end;
  sockets and non-regular host files use host `FIONREAD`; directories and
  `/dev/null` return `-ENOTTY`; `/dev/random`, `/dev/urandom` and epoll return
  `-EINVAL`). The request uses its low 32 bits; invalid fds return `-EBADF`
  before other checks, and null `FIONBIO`/counted `FIONREAD` pointers return
  `-EFAULT`. Unsupported requests (including network-interface and terminal
  ioctls) return `-ENOTTY`, except on epoll and `/dev/random`/`/dev/urandom`
  descriptors, where they return `-EINVAL`. `ppoll` supports up to
  1048576 `pollfd` entries: sockets and host files wait through host
  `poll(2)`, directory snapshots and memfd report only requested read/write
  readiness bits (`POLLIN`, `POLLRDNORM`, `POLLOUT`, `POLLWRNORM`) like
  regular files, while `POLLPRI` and band bits wait for the timeout; negative
  fds are ignored and invalid fds return `POLLNVAL`. `pselect6` supports up to
  1024 descriptors with read, write and except `fd_set`s and returns `-EBADF`
  for a descriptor outside the table. Both use host millisecond timeout
  rounding and validate a non-null signal mask argument (8-byte sigset)
  without applying it during the wait; signal handlers are only delivered
  synchronously at syscall boundaries, so these waits are not interrupted
  asynchronously by signals. Host
  `revents` are filtered to the requested bits plus `POLLERR`, `POLLHUP` and
  `POLLNVAL`; `POLLRDHUP` is mapped only where the host defines it. epoll v0
  adds `epoll_create1`, `epoll_ctl` and `epoll_pwait`. `epoll_create1` accepts
  only `EPOLL_CLOEXEC` and returns an anon_inode descriptor (`fstat` mode 0600,
  readlink target `anon_inode:[eventpoll]`, read/write `-EINVAL`, `lseek` 0,
  `mmap` `-ENODEV`). `epoll_ctl` supports ADD/MOD/DEL over sockets and
  pollable host descriptors; regular files, directories and memfd return
  `-EPERM`, targeting another epoll descriptor returns `-EOPNOTSUPP` and
  adding the epoll descriptor to itself returns `-EINVAL`. Event bits cover
  `EPOLLIN`, `EPOLLPRI`, `EPOLLOUT`, `EPOLLERR`, `EPOLLHUP`, `EPOLLRDNORM`,
  `EPOLLRDBAND`, `EPOLLWRNORM`, `EPOLLWRBAND` and `EPOLLRDHUP`, plus
  `EPOLLONESHOT` and `EPOLLET`; `EPOLLEXCLUSIVE`, `EPOLLWAKEUP` and unknown
  bits return `-EINVAL`, and `EPOLLERR`/`EPOLLHUP` are always reported.
  `epoll_pwait` accepts up to 1048576 events, waits through host `poll(2)`
  using the same millisecond timeout and validated-but-unapplied 8-byte
  signal mask rules as `ppoll` (the mask is not applied during the wait and
  signals do not interrupt it asynchronously), and returns the 12-byte packed
  `epoll_event`.
  `EPOLLONESHOT` disables an entry until MOD; `EPOLLET` reports once until a
  wait observes the descriptor not ready or MOD resets it, so events that
  arrive while readiness stays asserted are not distinguished. Entries are
  keyed by guest fd and removed when that fd closes or changes; a per-instance
  wakeup pipe wakes blocked waits on `epoll_ctl` changes and descriptor
  closes, and epoll descriptors report no readiness in `ppoll`/`pselect6`.
  AF_UNIX pathname bind/connect and AF_UNIX
  sendto/sendmsg destinations return `-ENOSYS`. The filesystem lifecycle and
  metadata group covers `pipe2` (`O_CLOEXEC`/`O_NONBLOCK`), `mknodat`
  (regular/FIFO/socket nodes), `symlinkat`, `linkat` (flags 0;
  `AT_SYMLINK_FOLLOW`/`AT_EMPTY_PATH` return `-ENOSYS`), `chdir`/`fchdir`,
  `statfs`/`fstatfs` (120-byte AArch64 layout), `truncate`/`ftruncate`,
  `fallocate`, `fchmod`/`fchmodat`/`fchmodat2`, `fchown`/`fchownat`,
  `utimensat`, `flock`, `sync`, `fsync`, `fdatasync` and `umask`. Symlink
  targets are stored raw and never followed by path lookup, so resolution
  fails with `-ELOOP`; hard links stay inside writable data. `fallocate`
  validates offset and length first (`-EINVAL`/`-EFBIG`), accepts mode 0,
  `KEEP_SIZE` and `PUNCH_HOLE|KEEP_SIZE`, and returns `-EOPNOTSUPP` for other
  modes; host files use host `fallocate` on Linux, directories return
  `-EBADF`, sockets/epoll `-ENODEV`, and on hosts without `fallocate(2)` mode
  0 extends via `ftruncate`, `PUNCH_HOLE` zeroes through `pwrite`, non-writable
  descriptors return `-EBADF`, FIFOs `-ESPIPE`, other non-regular files
  `-ENODEV` and `KEEP_SIZE` on host files returns `-ENOSYS`. `statfs` values
  are host-dependent with guest `ST_*` flags mapped from Linux `ST_*` or
  Darwin `MNT_*` (synthetic directories use app-data capacity, memfd reports
  tmpfs magic, epoll anon-inode magic). `flock` uses host `flock` for host
  files, sockets and host-backed directories; memfd, epoll and synthetic
  directories keep per-open-description state, so independent opens of
  synthetic directories do not conflict. `umask` starts at 0022 and masks
  guest creation modes while preserving 07777 permission/special bits and
  normalizing new host modes against the host umask. Memfd metadata tracks
  read/write/truncate/fallocate/chmod/chown/utimensat changes and clears
  setuid/setgid on non-root mutation; host-backed `chdir`/`fchdir` require
  host execute permission. On Darwin hosts, `mknodat` regular and socket
  nodes use `open` and `bind` fallbacks. Open descriptors to `/system`, virtual
  devices and synthetic directories reject metadata changes with `-EROFS`;
  path-based metadata changes on `/system` check existence first; symlinks are
  never followed in guest mounts.

  Process identity, credentials and limits v0 add `getuid`/`geteuid`/`getgid`/
  `getegid`, `getresuid`/`getresgid`, `setuid`/`setgid`, `setreuid`/`setregid`,
  `setresuid`/`setresgid`, `setfsuid`/`setfsgid`, `getgroups`/`setgroups`,
  `getpgid`/`setpgid`, `getsid`/`setsid`, `getrlimit`/`setrlimit`/
  `prlimit64`, `getrusage`, `times` and `getcpu`. Credentials are virtual and
  start from the host real and effective IDs (saved IDs equal effective,
  supplementary groups empty); uid 0 acts as root for credential checks.
  Saved-ID transitions follow Linux (`setresuid` always sets `fsuid` to the
  new euid; `setreuid` updates `suid` when the real ID is supplied or the new
  effective ID differs from the old real ID, and also sets `fsuid` to the new
  euid; group calls use the same rules), while `setfsuid`/`setfsgid` return the
  previous fs ID. The guest is one process/process group/session (`pgid = sid = pid`),
  so `setsid` returns `-EPERM` and `setpgid` accepts only the self process
  group. On Linux the 16 resource limits are initialized from host `getrlimit`;
  on other hosts synthetic defaults are used (NOFILE 1024/4096, STACK 8 MiB,
  others unlimited). Only `RLIMIT_NOFILE` is enforced, as the maximum guest fd
  number (new descriptors fail with `-EMFILE`/`-EBADF` per operation); other
  limits are stored, reported and permission-checked. `getrusage` fills the
  144-byte AArch64 layout from host `getrusage` (`RUSAGE_SELF`, `RUSAGE_CHILDREN`,
  and `RUSAGE_THREAD` where the host defines it); `times` uses host `times(2)`;
  `getcpu` reports CPU 0/node 0. `prctl` adds `PR_SET/GET_DUMPABLE`,
  `PR_SET/GET_PDEATHSIG` and `PR_SET/GET_NO_NEW_PRIVS` as state only (no
  parent-death notification), and unknown options still return `-ENOSYS`.
  Guest credentials drive memfd creation ownership and memfd chown checks;
  host-backed files keep host ownership.

  Signals v0 delivers handlers synchronously on the owner thread at syscall
  boundaries after the syscall result is computed. It covers `rt_sigaction`,
  `rt_sigprocmask`, `rt_sigpending`, `rt_sigsuspend`, `rt_sigtimedwait`,
  `sigaltstack`, `kill`, `tkill`, `tgkill`, `rt_sigqueueinfo` and
  `rt_tgsigqueueinfo`. Standard signals coalesce and keep their first record;
  realtime signals 32..64 queue in FIFO order with per-record payloads.
  Self-targeted queueinfo preserves the caller's siginfo payload including
  `si_errno`, `si_pid`, `si_uid` and `si_value`, accepts any `si_code`, and
  only replaces `si_signo`; `rt_sigqueueinfo` accepts only the positive self
  pid (pid 0, negative groups and other pids return `-ESRCH`).
  `SIGKILL`/`SIGSTOP` cannot be caught or blocked; `SIG_IGN` discards at
  generation; `SIGCONT` resumes a stopped guest before disposition handling,
  even when ignored or blocked; default-ignore (`SIGCHLD`, `SIGCONT`, `SIGURG`,
  `SIGWINCH`) and default-stop (`SIGSTOP`, `SIGTSTP`, `SIGTTIN`, `SIGTTOU`)
  actions are emulated, and other default actions set `terminated()` with
  `termination_signal()`. A handled signal blocks itself plus `sa_mask` (unless
  `SA_NODEFER`), restores the previous mask after the handler, honors
  `SA_RESETHAND` and `SA_SIGINFO`, and passes a zeroed ucontext with `uc_stack`
  and `uc_sigmask`. `sigsuspend`/`sigtimedwait` wait on a condition variable
  that `kill`/`tkill`/`tgkill`/`sigqueueinfo` notify; `sigtimedwait` pops the
  lowest pending record from its wait set and returns `-EINTR` when an
  unblocked handled, fatal or stop signal outside the set arrives (the
  boundary delivery then runs it), while timeout deadlines are clamped to the
  steady-clock maximum. Documented v0 limitations: handlers are direct
  host-ABI calls on the current host stack, not a Linux `rt_sigframe`;
  `rt_sigreturn` still returns `-ENOSYS`; `SA_ONSTACK` and `sigaltstack`
  contents are stored and reported but the handler does not switch stacks;
  mcontext registers are zero; `SA_RESTART` and `SA_RESTORER` are stored but
  not interpreted; blocking waits (`ppoll`, `pselect6`, `epoll_pwait`,
  `nanosleep`) are not interrupted
  asynchronously; and host SIGPIPE on socket sends stays suppressed rather
  than becoming a guest SIGPIPE. Once `terminated()` is set the runtime must
  stop guest execution; the layer suppresses further handlers and queues no
  further signals.

  The syscall, socket, descriptor ioctl, filesystem metadata, polling,
  identity/limits and signal tests run on Linux. Darwin-specific `sockaddr`
  length fields, `SO_NOSIGPIPE`, host `statfs` fields, `flock` on sockets,
  host `FIONREAD` behavior, non-Linux resource-limit initialization and the
  Darwin compile are compile-guarded or not exercised on a Mac or iPhone yet.

- **Guest System v0 core** (`engine/guest`, `make -C engine/guest test`) is a
  portable C++20 core, one `GuestSystem` per process (D7; a second instance
  throws `std::logic_error`). It holds the syscall layer, installs the active
  front state, builds `loader::LoadOptions` with the AArch64 syscall veneer
  address, `host_libraries()` and a `host_resolver`, and exposes
  `dispatch_syscall(number, args[6])`, `resolve_host_symbol` and
  `supported_symbols`. Hosts implement `GuestHost` (`log`, `graphics`,
  `audio`), `GraphicsHost` and `AudioHost`; a missing host makes the related
  fronts refuse calls. The fronts are:
  - **libc/libm subset**: `malloc`/`calloc`/`realloc`/`free`, `mem*`, `str*`,
    `sinf`/`cosf`/`sqrtf`/`fabsf`/`floorf`/`ceilf`/`fmodf`, `__errno`,
    `abort`, `__stack_chk_fail` and `__assert2`. This is a narrow host-backed
    set, not AOSP Bionic: any other libc symbol fails loader resolution.
  - **liblog**: `__android_log_print`, `__android_log_write`,
    `__android_log_vprint` and `__android_log_assert` route to
    `GuestHost::log`; the assert form logs and aborts.
  - **libandroid assets**: `AAssetManager_fromJava`, `AAssetManager_open`,
    `AAsset_read`, `AAsset_seek`, `AAsset_getLength`,
    `AAsset_getRemainingLength`, `AAsset_getBuffer`, `AAsset_isAllocated` and
    `AAsset_close` read a host directory (`assets_dir`, `Payload/` on device).
    Paths that are absolute, contain backslashes or `..` components, escape
    the directory through symlinks, or exceed 256 MiB are refused.
  - **EGL 1.4 / GLES2 subset**: EGL display/config/window surface/context
    (ES2 or ES3 client version), make-current, swap buffers, query string,
    query surface, error and `eglGetProcAddress`; GLES2 viewport, clear,
    enable/disable, shaders/programs, vertex attributes, draw arrays, buffers,
    uniforms (`1i`, `1f`, `4f`, `Matrix4fv`) and state queries. Calls without
    a current context set `GL_INVALID_OPERATION`; the host `GraphicsHost`
    records or performs the actual work and supplies `last_gl_error`.
  - **AAudio**: builder and output stream with blocking `write`, PCM I16 or
    float, default sample rate 48000 and 2 channels when unspecified, states
    OPEN/STARTED/PAUSED/FLUSHED/STOPPED/CLOSED, getters, timestamp and
    `waitForStateChange`. Input streams, data callbacks and non-public
    extensions return `AAUDIO_ERROR_UNIMPLEMENTED`; absent audio host returns
    `AAUDIO_ERROR_UNAVAILABLE`.
  - **OpenSL ES**: `slCreateEngine`, the engine interface, output mix and an
    audio player using `SLDataLocator_AndroidSimpleBufferQueue` and PCM I16,
    with the `SL_IID_ENGINE`, `SL_IID_PLAY`, `SL_IID_BUFFERQUEUE` and
    `SL_IID_ANDROIDSIMPLEBUFFERQUEUE` interface IDs. `Enqueue` writes through
    the audio host while PLAYING and keeps buffers pending before PLAYING;
    `Clear`, play state, position and queue state are covered. The buffer-queue
    vtable has the four standard slots (`Enqueue`, `Clear`, `GetState`,
    `RegisterCallback`); `RegisterCallback` with null succeeds, whereas a
    non-null callback returns `SL_RESULT_FEATURE_UNSUPPORTED` because v0 has no
    audio callback thread (a callback-driven refill loop must enqueue while
    PLAYING instead). Recorder, MIDI, listener, 3D group, LED/vibra devices,
    metadata and extensions return `SL_RESULT_FEATURE_UNSUPPORTED`; unsupported
    sink/source locators are refused.

  The iOS host implementations (Bionic prebuilt from pinned AOSP sources,
  ANGLE over Metal, `CAMetalLayer`, `AVAudioEngine`, dyld mapping and TSD slot
  6) and the xtool app wiring do not exist yet. Guest code is not executed by
  this core; tests use in-memory host recorders and a synthetic container.

### Library conversion (build time)

An Android `.so` and a Darwin dylib use the same instruction set, so the code
mostly stays as is. The exceptions are rewritten at fixed sites, in code
ranges that `.eh_frame` marks as functions:

- **Thread pointer**: Darwin TSD slot 6 (offset 48 from `TPIDRRO_EL0` with the
  low three bits cleared) holds a pointer to Peakarium's per-thread block:
  guest `TPIDR_EL0` at offset 0, guest `x18` at offset 8, save stack top at
  offset 16. `mrs xN, TPIDR_EL0` and `msr TPIDR_EL0, xN` become branches to
  islands that read or write the guest thread pointer in the block; `mrs xzr`
  sites become `nop`. Moves through `x18` use combined islands that move the
  value between block offsets 0 and 8.
- **Syscalls**: `svc #0` becomes a branch to an island that calls the syscall
  layer through a pointer in the container metadata and keeps Linux's error
  convention. The island preserves x16 and LR (x30), which `blr` overwrites.
- **`x18`**: on iOS the kernel clears `x18`; code that uses it as a general
  register (older NDK builds) must move each use into an island. Converter v0
  rewrites baseline A64 `x18` uses: a small island substitutes a scratch
  register for every `x18` GPR field and keeps the guest value in block offset
  8; a big island does the same with the guest SP restored first (and saves
  scratch registers in the block save area) when the instruction names an
  SP/XZR field; conditional branches test the scratch and branch to a local
  restore stub; PC-relative forms rebuild their target in the island
  (`adr`/`adrp` with `adrp`+`add`, `ldr` literal with `adrp`+`add` and an
  indirect load of the original width). `x18` uses in branch instructions,
  implicit pair/list/system-pair instructions (`casp`, `rcwcasp`, LS64,
  `sysp`/`mrrs`/`msrr`) and `TPIDRRO_EL0` accesses are refused.
  SVE and SME encodings are not decoded; any SVE/SME instruction is refused
  because the A13 does not implement them.
- **Page size**: libraries aligned for 4 KiB pages are shifted as a whole for
  16 KiB pages (guest address `V` sits at container address `V + 0x4000`).
- **Refused**: text relocations, `svc` with a non-zero immediate, `x18` uses in
  branch, multi-register and unsupported thread-pointer instructions, SVE/SME
  instruction words (not supported on the A13), writable-and-executable
  segments, missing or malformed function metadata, overlapping segments, and
  branches out of reach. The report lists every reason at once. The scan runs
  word by word inside function ranges: a literal-pool word that happens to
  decode as a rewritten instruction can be patched, and a data word that
  decodes as an `x18` use or an SVE/SME instruction can cause a false refusal.

Each rewritten site is replaced in place and branches back to the next
instruction, so other PC-relative references stay valid; PC-relative `x18`
sites rebuild their own target inside the island. The islands live in
their own RX segment (`__PEAKARIUM_TEXT`), separate from guest pages. The
container is a Mach-O dylib with room for the code-signature load command and
a metadata header in `__PEAKARIUM_DATA` (magic `PKRMACH1`, guest segment
descriptors, syscall slot). The exact layout and island sequences are in
[`container-format.md`](container-format.md).

`dyld` maps the signed pages. The loader never writes code pages; it applies
loaded-library relocations to data and resolves symbols to guest or host
libraries.

### Guest system and syscalls

- Bionic comes from pinned AOSP sources built with the Android NDK for arm64,
  with the small start-up and linker pieces it needs to run outside Android.
- The Linux personality is a user-space kernel: address-space manager (never
  returns executable memory), virtual file system and descriptor table,
  pthread-backed threads and futexes, signal translation between Darwin and
  Linux structures, sockets over Darwin, and shared memory.
- Android paths are virtual. `/data/data/<package>` maps into the app's
  container; assets come from `Payload/`; `/system` is the bundled guest
  system.

### Mini-JVM

Unity and other engines call a small set of Java classes from native code:
the player/activity object, asset and display queries, package information,
input, and a few callbacks. Version 1 implements `JNIEnv` and registers
exactly those classes, methods, and fields as host code, backed by UIKit and
the game's own container.

- Calls to unregistered Java members fail once with a clear diagnostic naming
  the class, method, and calling library.
- Android `Activity`/`NativeActivity` lifecycle events come from the SwiftUI
  session (launch, foreground, background, touch, memory warning, thermal
  state).
- Java exceptions unwind through the JNI layer; uncaught ones end the run
  with a report.
- An app whose logic needs real DEX execution (Java/Kotlin-heavy) is out of
  version 1.

### Graphics

- `libEGL` and `libGLESv2` fronts talk to ANGLE's Metal backend (OpenGL ES
  3.0). Apps that require ES 3.1 use ANGLE's Vulkan backend over MoltenVK.
- `libvulkan` answers as Android's loader does and drives MoltenVK. RGBA8
  swapchain images are copied to the BGRA8 formats MoltenVK offers. Geometry
  shaders and transform feedback are absent; apps that need them are reported
  incompatible.
- Presentation is a `CAMetalLayer` in the app's view. All GPU work is gated
  when the app is not active.
- No Metal 4 API is used. The minimum is Metal 3 on A13.

### Audio, input, storage, network

- AAudio and OpenSL ES output streams feed `AVAudioEngine` through lock-free
  ring buffers. Recording, media codecs, and video playback come after the
  first game runs.
- UIKit touches and keys become Android input events; orientation follows the
  game's request.
- Assets and game data are extracted into the app container; an
  `AAssetManager` front reads `Payload/`.
- TCP/UDP and DNS go to Darwin sockets through the syscall layer.

## Manifest contract

`peakarium.json` sits at the root of the app bundle. The build tool writes
it; the app reads it with `LaunchState.decode` and never writes it. The
normative schema is [`peakarium.schema.json`](peakarium.schema.json);
`LaunchState.decode` and its tests enforce the same rules.

```json
{
  "schemaVersion": 1,
  "packageName": "com.example.game",
  "label": "Example Game",
  "versionName": "1.2.3",
  "versionCode": 7,
  "supportedABIs": ["arm64-v8a"],
  "graphics": "angle-metal",
  "entryLibrary": "libmain.so",
  "libraries": ["libmain.so", "libunity.so"],
  "assetsDirectory": "Payload"
}
```

Rules enforced by `PeakariumCore`:

- schema version must be 1;
- `libraries` is not empty;
- `supportedABIs` contains `arm64-v8a`;
- `graphics` is `angle-metal`, `angle-vulkan`, or `moltenvk`.

An absent manifest means "base IPA, no embedded application". A manifest that
breaks a rule shows the incompatible state with its reason.

## Failure model

- The build tool refuses unsupported APKs and libraries before packaging,
  listing all reasons.
- The app refuses an unusable manifest before starting anything.
- Runtime failures end the run with a report: failing component, guest
  library, symbol or Java member, and thread. The app must never hang on a
  black screen without a state.
- No silent stubs for required behavior.

## Layout

```
Peakarium/
├── Package.swift, xtool.yml
├── Sources/Peakarium/          app shell
├── Sources/PeakariumCore/      manifest model and rules
├── Support/                    Info.plist, icon
├── Tests/PeakariumCoreTests/
├── tools/peakarium/            build-time CLI, local upload page and tests
├── tools/converter/            native converter v0 (C++20, ELF to Mach-O)
├── docs/
└── engine/
    ├── loader/                 loader v0 core (portable C++20, tested)
    ├── syscall/                Linux syscall layer v0 core (portable C++20, tested)
    ├── guest/                  Guest System v0 core (portable C++20, tested)
    └── java/, graphics/, media/   planned runtime (milestone 1+)
```
