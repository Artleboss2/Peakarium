// SPDX-License-Identifier: GPL-2.0-or-later
// Linux AArch64 UAPI constants and structures used by the syscall layer.
//
// Constants come from the asm-generic UAPI (the AArch64 kernel uses the
// generic ABI for these numbers and layouts). They are defined explicitly so
// the same source compiles on Darwin later without Linux headers.

#pragma once

#include <cstddef>
#include <cstdint>

namespace peakarium::syscall::linux_abi {

// Syscall numbers (AArch64, asm-generic/unistd.h).
constexpr std::uint64_t kSysGetcwd = 17;
constexpr std::uint64_t kSysIoctl = 29;
constexpr std::uint64_t kSysFlock = 32;
constexpr std::uint64_t kSysMknodat = 33;
constexpr std::uint64_t kSysSymlinkat = 36;
constexpr std::uint64_t kSysLinkat = 37;
constexpr std::uint64_t kSysStatfs = 43;
constexpr std::uint64_t kSysFstatfs = 44;
constexpr std::uint64_t kSysTruncate = 45;
constexpr std::uint64_t kSysFtruncate = 46;
constexpr std::uint64_t kSysFallocate = 47;
constexpr std::uint64_t kSysChdir = 49;
constexpr std::uint64_t kSysFchdir = 50;
constexpr std::uint64_t kSysFchmod = 52;
constexpr std::uint64_t kSysFchmodat = 53;
constexpr std::uint64_t kSysFchownat = 54;
constexpr std::uint64_t kSysFchown = 55;
constexpr std::uint64_t kSysPipe2 = 59;
constexpr std::uint64_t kSysSync = 81;
constexpr std::uint64_t kSysFsync = 82;
constexpr std::uint64_t kSysFdatasync = 83;
constexpr std::uint64_t kSysUtimensat = 88;
constexpr std::uint64_t kSysDup = 23;
constexpr std::uint64_t kSysDup3 = 24;
constexpr std::uint64_t kSysFcntl = 25;
constexpr std::uint64_t kSysEpollCreate1 = 20;
constexpr std::uint64_t kSysEpollCtl = 21;
constexpr std::uint64_t kSysEpollPwait = 22;
constexpr std::uint64_t kSysPselect6 = 72;
constexpr std::uint64_t kSysPpoll = 73;
constexpr std::uint64_t kSysMkdirat = 34;
constexpr std::uint64_t kSysUnlinkat = 35;
constexpr std::uint64_t kSysRenameat = 38;
constexpr std::uint64_t kSysFaccessat = 48;
constexpr std::uint64_t kSysOpenat = 56;
constexpr std::uint64_t kSysSocket = 198;
constexpr std::uint64_t kSysSocketpair = 199;
constexpr std::uint64_t kSysBind = 200;
constexpr std::uint64_t kSysListen = 201;
constexpr std::uint64_t kSysAccept = 202;
constexpr std::uint64_t kSysConnect = 203;
constexpr std::uint64_t kSysGetsockname = 204;
constexpr std::uint64_t kSysGetpeername = 205;
constexpr std::uint64_t kSysSendto = 206;
constexpr std::uint64_t kSysRecvfrom = 207;
constexpr std::uint64_t kSysSetsockopt = 208;
constexpr std::uint64_t kSysGetsockopt = 209;
constexpr std::uint64_t kSysShutdown = 210;
constexpr std::uint64_t kSysSendmsg = 211;
constexpr std::uint64_t kSysRecvmsg = 212;
constexpr std::uint64_t kSysAccept4 = 242;
constexpr std::uint64_t kSysClose = 57;
constexpr std::uint64_t kSysGetdents64 = 61;
constexpr std::uint64_t kSysLseek = 62;
constexpr std::uint64_t kSysRead = 63;
constexpr std::uint64_t kSysWrite = 64;
constexpr std::uint64_t kSysReadv = 65;
constexpr std::uint64_t kSysWritev = 66;
constexpr std::uint64_t kSysPread64 = 67;
constexpr std::uint64_t kSysPwrite64 = 68;
constexpr std::uint64_t kSysReadlinkat = 78;
constexpr std::uint64_t kSysNewfstatat = 79;
constexpr std::uint64_t kSysFstat = 80;
constexpr std::uint64_t kSysSetTidAddress = 96;
constexpr std::uint64_t kSysFutex = 98;
constexpr std::uint64_t kSysSetRobustList = 99;
constexpr std::uint64_t kSysNanosleep = 101;
constexpr std::uint64_t kSysClockGettime = 113;
constexpr std::uint64_t kSysClockGetres = 114;
constexpr std::uint64_t kSysClockNanosleep = 115;
constexpr std::uint64_t kSysSchedGetaffinity = 123;
constexpr std::uint64_t kSysSchedYield = 124;
constexpr std::uint64_t kSysKill = 129;
constexpr std::uint64_t kSysTkill = 130;
constexpr std::uint64_t kSysTgkill = 131;
constexpr std::uint64_t kSysSigaltstack = 132;
constexpr std::uint64_t kSysRtSigsuspend = 133;
constexpr std::uint64_t kSysRtSigaction = 134;
constexpr std::uint64_t kSysRtSigprocmask = 135;
constexpr std::uint64_t kSysRtSigpending = 136;
constexpr std::uint64_t kSysRtSigtimedwait = 137;
constexpr std::uint64_t kSysRtSigqueueinfo = 138;
constexpr std::uint64_t kSysSetregid = 143;
constexpr std::uint64_t kSysSetgid = 144;
constexpr std::uint64_t kSysSetreuid = 145;
constexpr std::uint64_t kSysSetuid = 146;
constexpr std::uint64_t kSysSetresuid = 147;
constexpr std::uint64_t kSysGetresuid = 148;
constexpr std::uint64_t kSysSetresgid = 149;
constexpr std::uint64_t kSysGetresgid = 150;
constexpr std::uint64_t kSysSetfsuid = 151;
constexpr std::uint64_t kSysSetfsgid = 152;
constexpr std::uint64_t kSysTimes = 153;
constexpr std::uint64_t kSysSetpgid = 154;
constexpr std::uint64_t kSysGetpgid = 155;
constexpr std::uint64_t kSysGetsid = 156;
constexpr std::uint64_t kSysSetsid = 157;
constexpr std::uint64_t kSysGetgroups = 158;
constexpr std::uint64_t kSysSetgroups = 159;
constexpr std::uint64_t kSysUname = 160;
constexpr std::uint64_t kSysGetrlimit = 163;
constexpr std::uint64_t kSysSetrlimit = 164;
constexpr std::uint64_t kSysGetrusage = 165;
constexpr std::uint64_t kSysGetcpu = 168;
constexpr std::uint64_t kSysUmask = 166;
constexpr std::uint64_t kSysPrctl = 167;
constexpr std::uint64_t kSysGettimeofday = 169;
constexpr std::uint64_t kSysGetpid = 172;
constexpr std::uint64_t kSysGetppid = 173;
constexpr std::uint64_t kSysGetuid = 174;
constexpr std::uint64_t kSysGeteuid = 175;
constexpr std::uint64_t kSysGetgid = 176;
constexpr std::uint64_t kSysGetegid = 177;
constexpr std::uint64_t kSysGettid = 178;
constexpr std::uint64_t kSysRtTgsigqueueinfo = 240;
constexpr std::uint64_t kSysPrlimit64 = 261;
constexpr std::uint64_t kSysBrk = 214;
constexpr std::uint64_t kSysMunmap = 215;
constexpr std::uint64_t kSysMremap = 216;
constexpr std::uint64_t kSysMmap = 222;
constexpr std::uint64_t kSysMprotect = 226;
constexpr std::uint64_t kSysRenameat2 = 276;
constexpr std::uint64_t kSysGetrandom = 278;
constexpr std::uint64_t kSysMemfdCreate = 279;
constexpr std::uint64_t kSysFaccessat2 = 439;
constexpr std::uint64_t kSysFchmodat2 = 452;

// errno values (asm-generic/errno-base.h and asm-generic/errno.h).
constexpr std::int64_t kEperm = 1;
constexpr std::int64_t kEnoent = 2;
constexpr std::int64_t kEsrch = 3;
constexpr std::int64_t kEintr = 4;
constexpr std::int64_t kEio = 5;
constexpr std::int64_t kEnxio = 6;
constexpr std::int64_t kEbadf = 9;
constexpr std::int64_t kEagain = 11;
constexpr std::int64_t kEnomem = 12;
constexpr std::int64_t kEacces = 13;
constexpr std::int64_t kEfault = 14;
constexpr std::int64_t kEbusy = 16;
constexpr std::int64_t kEexist = 17;
constexpr std::int64_t kExdev = 18;
constexpr std::int64_t kEnodev = 19;
constexpr std::int64_t kEnotdir = 20;
constexpr std::int64_t kEisdir = 21;
constexpr std::int64_t kEinval = 22;
constexpr std::int64_t kEnfile = 23;
constexpr std::int64_t kEmfile = 24;
constexpr std::int64_t kEnotty = 25;
constexpr std::int64_t kEfbig = 27;
constexpr std::int64_t kEnospc = 28;
constexpr std::int64_t kEspipe = 29;
constexpr std::int64_t kErofs = 30;
constexpr std::int64_t kEmlink = 31;
constexpr std::int64_t kEpipe = 32;
constexpr std::int64_t kEdom = 33;
constexpr std::int64_t kErange = 34;
constexpr std::int64_t kEnametoolong = 36;
constexpr std::int64_t kEnosys = 38;
constexpr std::int64_t kEnotempty = 39;
constexpr std::int64_t kEloop = 40;
constexpr std::int64_t kEoverflow = 75;
constexpr std::int64_t kEnotsock = 88;
constexpr std::int64_t kEdestaddrreq = 89;
constexpr std::int64_t kEmsgsize = 90;
constexpr std::int64_t kEprototype = 91;
constexpr std::int64_t kEnoprotoopt = 92;
constexpr std::int64_t kEprotonosupport = 93;
constexpr std::int64_t kEsocktnosupport = 94;
constexpr std::int64_t kEopnotsupp = 95;
constexpr std::int64_t kEpfnosupport = 96;
constexpr std::int64_t kEafnosupport = 97;
constexpr std::int64_t kEaddrinuse = 98;
constexpr std::int64_t kEaddrnottavail = 99;
constexpr std::int64_t kEnetdown = 100;
constexpr std::int64_t kEnetunreach = 101;
constexpr std::int64_t kEnetreset = 102;
constexpr std::int64_t kEconnaborted = 103;
constexpr std::int64_t kEconnreset = 104;
constexpr std::int64_t kEnobufs = 105;
constexpr std::int64_t kEisconn = 106;
constexpr std::int64_t kEnotconn = 107;
constexpr std::int64_t kEshutdown = 108;
constexpr std::int64_t kEtoomanyrefs = 109;
constexpr std::int64_t kEtimeout = 110;
constexpr std::int64_t kEconnrefused = 111;
constexpr std::int64_t kEhostdown = 112;
constexpr std::int64_t kEhostunreach = 113;
constexpr std::int64_t kEalready = 114;
constexpr std::int64_t kEinprogress = 115;
constexpr std::int64_t kEstale = 116;
constexpr std::int64_t kEdquot = 122;
constexpr std::int64_t kEcanceled = 125;

// Socket domains, types, flags and option numbers (Linux AArch64).
constexpr int kAfUnspec = 0;
constexpr int kAfUnix = 1;
constexpr int kAfInet = 2;
constexpr int kAfInet6 = 10;
constexpr int kSockStream = 1;
constexpr int kSockDgram = 2;
constexpr int kSockRaw = 3;
constexpr int kSockSeqpacket = 5;
constexpr std::uint64_t kSockNonblock = 0x800;
constexpr std::uint64_t kSockCloexec = 0x80000;
constexpr int kShutRd = 0;
constexpr int kShutWr = 1;
constexpr int kShutRdwr = 2;
constexpr int kSolSocket = 1;
constexpr int kIpprotoIp = 0;
constexpr int kIpprotoTcp = 6;
constexpr int kIpprotoUdp = 17;
constexpr int kIpprotoIpv6 = 41;
constexpr int kSoReuseaddr = 2;
constexpr int kSoType = 3;
constexpr int kSoError = 4;
constexpr int kSoBroadcast = 6;
constexpr int kSoSndbuf = 7;
constexpr int kSoRcvbuf = 8;
constexpr int kSoKeepalive = 9;
constexpr int kSoLinger = 13;
constexpr int kSoReuseport = 15;
constexpr int kSoRcvtimeo = 20;
constexpr int kSoSndtimeo = 21;
constexpr int kIpTos = 1;
constexpr int kIpTtl = 2;
constexpr int kIpv6V6only = 26;
constexpr int kTcpNodelay = 1;
constexpr int kTcpMaxseg = 2;
constexpr int kTcpKeepidle = 4;
constexpr int kTcpKeepintvl = 5;
constexpr int kTcpKeepcnt = 6;
constexpr std::uint32_t kMsgOob = 0x1;
constexpr std::uint32_t kMsgPeek = 0x2;
constexpr std::uint32_t kMsgDontroute = 0x4;
constexpr std::uint32_t kMsgCtrunc = 0x8;
constexpr std::uint32_t kMsgCmsgCloexec = 0x40000000;
constexpr std::uint32_t kMsgTrunc = 0x20;
constexpr std::uint32_t kMsgDontwait = 0x40;
constexpr std::uint32_t kMsgEor = 0x80;
constexpr std::uint32_t kMsgWaitall = 0x100;
constexpr std::uint32_t kMsgConfirm = 0x800;
constexpr std::uint32_t kMsgNosignal = 0x4000;
constexpr std::uint32_t kMsgMore = 0x8000;

// poll(2) event bits and struct pollfd (AArch64 Linux layout, 8 bytes).
constexpr std::int16_t kPollIn = 0x0001;
constexpr std::int16_t kPollPri = 0x0002;
constexpr std::int16_t kPollOut = 0x0004;
constexpr std::int16_t kPollErr = 0x0008;
constexpr std::int16_t kPollHup = 0x0010;
constexpr std::int16_t kPollNval = 0x0020;
constexpr std::int16_t kPollRdnorm = 0x0040;
constexpr std::int16_t kPollRdb = 0x0080;
constexpr std::int16_t kPollWrnorm = 0x0100;
constexpr std::int16_t kPollWrb = 0x0200;
constexpr std::int16_t kPollMsg = 0x0400;
constexpr std::int16_t kPollRdhup = 0x2000;

// epoll(7) control operations, create flags and event bits.
constexpr std::int32_t kEpollCtlAdd = 1;
constexpr std::int32_t kEpollCtlDel = 2;
constexpr std::int32_t kEpollCtlMod = 3;
constexpr std::uint32_t kEpollCloexec = 0x80000;
constexpr std::uint32_t kEpollIn = 0x001;
constexpr std::uint32_t kEpollPri = 0x002;
constexpr std::uint32_t kEpollOut = 0x004;
constexpr std::uint32_t kEpollErr = 0x008;
constexpr std::uint32_t kEpollHup = 0x010;
constexpr std::uint32_t kEpollRdnorm = 0x040;
constexpr std::uint32_t kEpollRdb = 0x080;
constexpr std::uint32_t kEpollWrnorm = 0x100;
constexpr std::uint32_t kEpollWrb = 0x200;
constexpr std::uint32_t kEpollRdhup = 0x2000;
constexpr std::uint32_t kEpollExclusive = 0x10000000;
constexpr std::uint32_t kEpollWakeup = 0x20000000;
constexpr std::uint32_t kEpollOneshot = 0x40000000;
constexpr std::uint32_t kEpollEt = 0x80000000;
constexpr std::uint32_t kEpollSupportedEvents =
    kEpollIn | kEpollPri | kEpollOut | kEpollErr | kEpollHup | kEpollRdnorm |
    kEpollRdb | kEpollWrnorm | kEpollWrb | kEpollRdhup | kEpollOneshot |
    kEpollEt;
constexpr std::uint32_t kMaxEpollEvents = 1U << 20;

// Generic descriptor ioctl requests (asm-generic/ioctls.h).
constexpr std::uint32_t kIoctlFionclex = 0x5450;
constexpr std::uint32_t kIoctlFioclex = 0x5451;
constexpr std::uint32_t kIoctlFionbio = 0x5421;
constexpr std::uint32_t kIoctlFionread = 0x541b;

// openat / fcntl flags.
constexpr std::int32_t kAtFdcwd = -100;
constexpr std::uint64_t kAtSymlinkFollow = 0x400;
constexpr std::uint64_t kAtSymlinkNofollow = 0x100;
constexpr std::uint64_t kAtEaccess = 0x200;
constexpr std::uint64_t kAtRemovedir = 0x200;
constexpr std::uint64_t kAtNoAutomount = 0x800;
constexpr std::uint64_t kAtEmptyPath = 0x1000;

constexpr std::uint64_t kORdonly = 00000000;
constexpr std::uint64_t kOWronly = 00000001;
constexpr std::uint64_t kORdwr = 00000002;
constexpr std::uint64_t kOAccmode = 00000003;
constexpr std::uint64_t kOCreat = 00000100;
constexpr std::uint64_t kOExcl = 00000200;
constexpr std::uint64_t kONoctty = 00000400;
constexpr std::uint64_t kOTrunc = 00001000;
constexpr std::uint64_t kOAppend = 00002000;
constexpr std::uint64_t kONonblock = 00004000;
constexpr std::uint64_t kODsync = 00010000;
constexpr std::uint64_t kOLargefile = 00100000;
constexpr std::uint64_t kODirectory = 00200000;
constexpr std::uint64_t kONofollow = 00400000;
constexpr std::uint64_t kOCloexec = 02000000;
constexpr std::uint64_t kOSync = 04010000;
constexpr std::uint64_t kOPath = 010000000;
constexpr std::uint64_t kOTmpfile = 020200000;

constexpr std::int32_t kFDupfd = 0;
constexpr std::int32_t kFGetfd = 1;
constexpr std::int32_t kFSetfd = 2;
constexpr std::int32_t kFGetfl = 3;
constexpr std::int32_t kFSetfl = 4;
constexpr std::int32_t kFDupfdCloexec = 1030;
constexpr std::uint64_t kFdCloexec = 1;

// faccessat mode bits and Linux values.
constexpr std::uint64_t kFRdonly = 0;
constexpr std::uint64_t kFWronly = 1;
constexpr std::uint64_t kFRdwr = 2;
constexpr std::uint64_t kFok = 0;
constexpr std::uint64_t kRok = 4;
constexpr std::uint64_t kWok = 2;
constexpr std::uint64_t kXok = 1;

// flock(2) operations.
constexpr std::int32_t kFlockSh = 1;
constexpr std::int32_t kFlockEx = 2;
constexpr std::int32_t kFlockNb = 4;
constexpr std::int32_t kFlockUn = 8;

// fallocate(2) modes.
constexpr std::uint32_t kFallacKeepSize = 0x01;
constexpr std::uint32_t kFallacPunchHole = 0x02;

// utimensat(2) special nanosecond values.
constexpr std::int64_t kUtimeNow = 1073741823;
constexpr std::int64_t kUtimeOmit = 1073741822;

// statfs(2) flags and synthetic filesystem magic values.
constexpr std::int64_t kStRdonly = 1;
constexpr std::int64_t kStNosuid = 2;
constexpr std::int64_t kStNodev = 4;
constexpr std::int64_t kStNoexec = 8;
constexpr std::int64_t kStSynchronous = 16;
constexpr std::int64_t kStMandlock = 64;
constexpr std::int64_t kStWrite = 128;
constexpr std::int64_t kStAppend = 256;
constexpr std::int64_t kStImmutable = 512;
constexpr std::int64_t kStNoatime = 1024;
constexpr std::int64_t kStNodiratime = 2048;
constexpr std::int64_t kStRelatime = 4096;
constexpr std::int64_t kTmpfsMagic = 0x01021994;
constexpr std::int64_t kAnonInodeMagic = 0x09041934;

// renameat2 flags.
constexpr std::uint64_t kRenameNoreplace = 1;
constexpr std::uint64_t kRenameExchange = 2;
constexpr std::uint64_t kRenameWhiteout = 4;

// mmap / mprotect. Linux mman constants; host MAP_* values differ on Darwin,
// so these are never passed to host mmap directly.
constexpr std::uint64_t kProtNone = 0x0;
constexpr std::uint64_t kProtRead = 0x1;
constexpr std::uint64_t kProtWrite = 0x2;
constexpr std::uint64_t kProtExec = 0x4;
constexpr std::uint64_t kProtSem = 0x8;
constexpr std::uint64_t kProtGrowsdown = 0x01000000;
constexpr std::uint64_t kProtGrowsup = 0x02000000;

constexpr std::uint64_t kMapShared = 0x01;
constexpr std::uint64_t kMapPrivate = 0x02;
constexpr std::uint64_t kMapFixed = 0x10;
constexpr std::uint64_t kMapAnonymous = 0x20;
constexpr std::uint64_t kMapPopulate = 0x008000;
constexpr std::uint64_t kMapNonblock = 0x010000;
constexpr std::uint64_t kMapStack = 0x020000;
constexpr std::uint64_t kMapHugeTLB = 0x040000;
constexpr std::uint64_t kMapLocked = 0x2000;
constexpr std::uint64_t kMapNoreserve = 0x4000;
constexpr std::uint64_t kMapFixedNoreplace = 0x100000;

// mremap flags.
constexpr std::uint64_t kMremapMaymove = 1;
constexpr std::uint64_t kMremapFixed = 2;
constexpr std::uint64_t kMremapDontunmap = 4;

// clocks and time.
constexpr std::int32_t kClockRealtime = 0;
constexpr std::int32_t kClockMonotonic = 1;
constexpr std::int32_t kClockProcessCputime = 2;
constexpr std::int32_t kClockThreadCputime = 3;
constexpr std::int32_t kClockMonotonicRaw = 4;
constexpr std::int32_t kClockBoottime = 7;
constexpr std::uint64_t kTimerAbstime = 1;

// futex.
constexpr std::uint32_t kFutexWait = 0;
constexpr std::uint32_t kFutexWake = 1;
constexpr std::uint32_t kFutexWaitBitset = 9;
constexpr std::uint32_t kFutexWakeBitset = 10;
constexpr std::uint32_t kFutexPrivateFlag = 128;
constexpr std::uint32_t kFutexClockRealtime = 256;
constexpr std::uint32_t kFutexCmdMask = ~(kFutexPrivateFlag | kFutexClockRealtime);
constexpr std::uint32_t kFutexBitsetMatchAny = 0xffffffffU;

// signals. AArch64 guest sigaction is the 32-byte asm-generic layout with
// SA_RESTORER defined: handler, flags, restorer, mask.
constexpr std::uint64_t kSaNocldstop = 0x00000001;
constexpr std::uint64_t kSaNocldwait = 0x00000002;
constexpr std::uint64_t kSaSiginfo = 0x00000004;
constexpr std::uint64_t kSaOnstack = 0x08000000;
constexpr std::uint64_t kSaRestart = 0x10000000;
constexpr std::uint64_t kSaRestorer = 0x04000000;
constexpr std::uint64_t kSaNodefer = 0x40000000;
constexpr std::uint64_t kSaResethand = 0x80000000;
constexpr std::uint64_t kSigDfl = 0;
constexpr std::uint64_t kSigIgn = 1;
constexpr std::int32_t kSigBlock = 0;
constexpr std::int32_t kSigUnblock = 1;
constexpr std::int32_t kSigSetmask = 2;
constexpr std::uint64_t kSighup = 1;
constexpr std::uint64_t kSigint = 2;
constexpr std::uint64_t kSigquit = 3;
constexpr std::uint64_t kSigill = 4;
constexpr std::uint64_t kSigtrap = 5;
constexpr std::uint64_t kSigabrt = 6;
constexpr std::uint64_t kSigbus = 7;
constexpr std::uint64_t kSigfpe = 8;
constexpr std::uint64_t kSigkill = 9;
constexpr std::uint64_t kSigusr1 = 10;
constexpr std::uint64_t kSigsegv = 11;
constexpr std::uint64_t kSigusr2 = 12;
constexpr std::uint64_t kSigpipe = 13;
constexpr std::uint64_t kSigalrm = 14;
constexpr std::uint64_t kSigterm = 15;
constexpr std::uint64_t kSigchld = 17;
constexpr std::uint64_t kSigcont = 18;
constexpr std::uint64_t kSigstop = 19;
constexpr std::uint64_t kSigtstp = 20;
constexpr std::uint64_t kSigttin = 21;
constexpr std::uint64_t kSigttou = 22;
constexpr std::uint64_t kSigurg = 23;
constexpr std::uint64_t kSigxcpu = 24;
constexpr std::uint64_t kSigxfsz = 25;
constexpr std::uint64_t kSigvtalrm = 26;
constexpr std::uint64_t kSigprof = 27;
constexpr std::uint64_t kSigwinch = 28;
constexpr std::uint64_t kSigio = 29;
constexpr std::uint64_t kSigpwr = 30;
constexpr std::uint64_t kSigsys = 31;
constexpr std::uint64_t kSigrtmin = 32;
constexpr std::uint64_t kNsig = 64;
constexpr std::int32_t kSiUser = 0;
constexpr std::int32_t kSiKernel = 0x80;
constexpr std::int32_t kSiQueue = -1;
constexpr std::int32_t kSiTkill = -6;
constexpr std::int32_t kSsOnstack = 1;
constexpr std::int32_t kSsDisable = 2;
constexpr std::uint64_t kMinSigStksize = 5120;

// prctl.
constexpr std::int32_t kPrSetPdeathsig = 1;
constexpr std::int32_t kPrGetPdeathsig = 2;
constexpr std::int32_t kPrGetDumpable = 3;
constexpr std::int32_t kPrSetDumpable = 4;
constexpr std::int32_t kPrSetName = 15;
constexpr std::int32_t kPrGetName = 16;
constexpr std::int32_t kPrSetNoNewPrivs = 38;
constexpr std::int32_t kPrGetNoNewPrivs = 39;

// Resource limits (asm-generic/resource.h).
constexpr std::int32_t kRlimitCpu = 0;
constexpr std::int32_t kRlimitFsize = 1;
constexpr std::int32_t kRlimitData = 2;
constexpr std::int32_t kRlimitStack = 3;
constexpr std::int32_t kRlimitCore = 4;
constexpr std::int32_t kRlimitRss = 5;
constexpr std::int32_t kRlimitNproc = 6;
constexpr std::int32_t kRlimitNofile = 7;
constexpr std::int32_t kRlimitMemlock = 8;
constexpr std::int32_t kRlimitAs = 9;
constexpr std::int32_t kRlimitLocks = 10;
constexpr std::int32_t kRlimitSigpending = 11;
constexpr std::int32_t kRlimitMsgqueue = 12;
constexpr std::int32_t kRlimitNice = 13;
constexpr std::int32_t kRlimitRtprio = 14;
constexpr std::int32_t kRlimitRttime = 15;
constexpr std::int32_t kRlimitNlimits = 16;
constexpr std::uint64_t kRlimInfinity = ~0ULL;
constexpr std::int32_t kRusageSelf = 0;
constexpr std::int32_t kRusageChildren = -1;
constexpr std::int32_t kRusageThread = 1;

// getrandom.
constexpr std::uint64_t kGrndNonblock = 0x1;

struct LinuxTimespec {
    std::int64_t tv_sec;
    std::int64_t tv_nsec;
};
static_assert(sizeof(LinuxTimespec) == 16);

struct LinuxTimeval {
    std::int64_t tv_sec;
    std::int64_t tv_usec;
};
static_assert(sizeof(LinuxTimeval) == 16);

struct LinuxTimezone {
    std::int32_t tz_minuteswest;
    std::int32_t tz_dsttime;
};
static_assert(sizeof(LinuxTimezone) == 8);

struct LinuxIovec {
    std::uint64_t iov_base;
    std::uint64_t iov_len;
};
static_assert(sizeof(LinuxIovec) == 16);

struct LinuxPollfd {
    std::int32_t fd;
    std::int16_t events;
    std::int16_t revents;
};
static_assert(sizeof(LinuxPollfd) == 8);
static_assert(offsetof(LinuxPollfd, events) == 4);
static_assert(offsetof(LinuxPollfd, revents) == 6);

// AArch64 Linux struct epoll_event is packed: 4-byte events then 8-byte data.
struct __attribute__((packed)) LinuxEpollEvent {
    std::uint32_t events;
    std::uint64_t data;
};
static_assert(sizeof(LinuxEpollEvent) == 12);
static_assert(offsetof(LinuxEpollEvent, data) == 4);

// AArch64 Linux struct msghdr (user_msghdr), 56 bytes.
struct LinuxMsghdr {
    std::uint64_t msg_name;
    std::uint32_t msg_namelen;
    std::uint32_t reserved0;
    std::uint64_t msg_iov;
    std::uint64_t msg_iovlen;
    std::uint64_t msg_control;
    std::uint64_t msg_controllen;
    std::int32_t msg_flags;
    std::uint32_t reserved1;
};
static_assert(sizeof(LinuxMsghdr) == 56);
static_assert(offsetof(LinuxMsghdr, msg_namelen) == 8);
static_assert(offsetof(LinuxMsghdr, msg_iov) == 16);
static_assert(offsetof(LinuxMsghdr, msg_iovlen) == 24);
static_assert(offsetof(LinuxMsghdr, msg_control) == 32);
static_assert(offsetof(LinuxMsghdr, msg_controllen) == 40);
static_assert(offsetof(LinuxMsghdr, msg_flags) == 48);

// asm-generic 64-bit struct stat (AArch64). 128 bytes.
struct LinuxStat {
    std::uint64_t st_dev;
    std::uint64_t st_ino;
    std::uint32_t st_mode;
    std::uint32_t st_nlink;
    std::uint32_t st_uid;
    std::uint32_t st_gid;
    std::uint64_t st_rdev;
    std::uint64_t st_pad1;
    std::int64_t st_size;
    std::int32_t st_blksize;
    std::int32_t st_pad2;
    std::int64_t st_blocks;
    std::int64_t st_atime_sec;
    std::uint64_t st_atime_nsec;
    std::int64_t st_mtime_sec;
    std::uint64_t st_mtime_nsec;
    std::int64_t st_ctime_sec;
    std::uint64_t st_ctime_nsec;
    std::uint32_t st_unused4;
    std::uint32_t st_unused5;
};
static_assert(sizeof(LinuxStat) == 128);
static_assert(offsetof(LinuxStat, st_mode) == 16);
static_assert(offsetof(LinuxStat, st_size) == 48);
static_assert(offsetof(LinuxStat, st_blocks) == 64);
static_assert(offsetof(LinuxStat, st_atime_sec) == 72);

// AArch64 struct statfs (asm-generic 64-bit layout): 120 bytes.
struct LinuxFsid {
    std::int32_t val[2];
};
static_assert(sizeof(LinuxFsid) == 8);

struct LinuxStatfs {
    std::int64_t f_type;
    std::int64_t f_bsize;
    std::int64_t f_blocks;
    std::int64_t f_bfree;
    std::int64_t f_bavail;
    std::int64_t f_files;
    std::int64_t f_ffree;
    LinuxFsid f_fsid;
    std::int64_t f_namelen;
    std::int64_t f_frsize;
    std::int64_t f_flags;
    std::int64_t f_spare[4];
};
static_assert(sizeof(LinuxStatfs) == 120);
static_assert(offsetof(LinuxStatfs, f_fsid) == 56);
static_assert(offsetof(LinuxStatfs, f_namelen) == 64);
static_assert(offsetof(LinuxStatfs, f_flags) == 80);

// struct linux_dirent64 header; d_name follows at offset 19. Record length is
// aligned to 8 bytes and covers the NUL-terminated name.
struct LinuxDirent64Header {
    std::uint64_t d_ino;
    std::int64_t d_off;
    std::uint16_t d_reclen;
    std::uint8_t d_type;
    char d_name;
};
static_assert(offsetof(LinuxDirent64Header, d_off) == 8);
static_assert(offsetof(LinuxDirent64Header, d_reclen) == 16);
static_assert(offsetof(LinuxDirent64Header, d_type) == 18);
static_assert(offsetof(LinuxDirent64Header, d_name) == 19);

constexpr std::uint8_t kDtUnknown = 0;
constexpr std::uint8_t kDtDir = 4;
constexpr std::uint8_t kDtReg = 8;
constexpr std::uint8_t kDtLnk = 10;

// uname(2) structure, 6 x 65 bytes = 390 bytes.
struct LinuxUtsname {
    char sysname[65];
    char nodename[65];
    char release[65];
    char version[65];
    char machine[65];
    char domainname[65];
};
static_assert(sizeof(LinuxUtsname) == 390);

// AArch64 kernel struct sigaction (asm-generic/signal.h with SA_RESTORER).
struct LinuxSigaction {
    std::uint64_t sa_handler;
    std::uint64_t sa_flags;
    std::uint64_t sa_restorer;
    std::uint64_t sa_mask;
};
static_assert(sizeof(LinuxSigaction) == 32);
static_assert(offsetof(LinuxSigaction, sa_flags) == 8);
static_assert(offsetof(LinuxSigaction, sa_restorer) == 16);
static_assert(offsetof(LinuxSigaction, sa_mask) == 24);

// AArch64 stack_t (24 bytes; ss_flags at offset 8, ss_size at 16).
struct LinuxStack {
    std::uint64_t ss_sp;
    std::int32_t ss_flags;
    std::int32_t reserved;
    std::uint64_t ss_size;
};
static_assert(sizeof(LinuxStack) == 24);
static_assert(offsetof(LinuxStack, ss_flags) == 8);
static_assert(offsetof(LinuxStack, ss_size) == 16);

// AArch64 siginfo_t (128 bytes). The first 16 bytes are the header and the
// union starts at offset 16; kill/queue payloads put si_pid and si_uid at the
// start of the union and, for SI_QUEUE, si_value at offset 24.
struct LinuxSiginfo {
    std::int32_t si_signo;
    std::int32_t si_errno;
    std::int32_t si_code;
    std::int32_t reserved0;
    union Payload {
        struct Queue {
            std::int32_t si_pid;
            std::uint32_t si_uid;
            std::uint64_t si_value;
        } queue;
        unsigned char raw[112];
    } payload;
};
static_assert(sizeof(LinuxSiginfo) == 128);
static_assert(offsetof(LinuxSiginfo, si_code) == 8);
static_assert(offsetof(LinuxSiginfo, payload) == 16);
static_assert(offsetof(LinuxSiginfo, payload.queue.si_value) == 24);

// AArch64 sigcontext embedded in ucontext_t. The kernel reserves 4096 bytes
// after pstate; the aligned reserved field starts at offset 288.
struct LinuxSigcontext {
    std::uint64_t fault_address;
    std::uint64_t regs[31];
    std::uint64_t sp;
    std::uint64_t pc;
    std::uint64_t pstate;
    alignas(16) unsigned char reserved[4096];
};
static_assert(sizeof(LinuxSigcontext) == 4384);
static_assert(offsetof(LinuxSigcontext, sp) == 256);
static_assert(offsetof(LinuxSigcontext, pc) == 264);
static_assert(offsetof(LinuxSigcontext, pstate) == 272);
static_assert(offsetof(LinuxSigcontext, reserved) == 288);

// AArch64 ucontext_t (4560 bytes). uc_sigmask is at offset 40, then 120 bytes
// of padding before the 16-byte-aligned mcontext at offset 176.
struct LinuxUcontext {
    std::uint64_t uc_flags;
    std::uint64_t uc_link;
    LinuxStack uc_stack;
    std::uint64_t uc_sigmask;
    unsigned char padding[120];
    LinuxSigcontext uc_mcontext;
};
static_assert(offsetof(LinuxUcontext, uc_stack) == 16);
static_assert(offsetof(LinuxUcontext, uc_sigmask) == 40);
static_assert(offsetof(LinuxUcontext, uc_mcontext) == 176);
static_assert(sizeof(LinuxUcontext) == 4560);

// Resource limit and accounting structures (AArch64 Linux layouts).
struct LinuxRlimit {
    std::uint64_t rlim_cur;
    std::uint64_t rlim_max;
};
static_assert(sizeof(LinuxRlimit) == 16);

struct LinuxRusage {
    LinuxTimeval ru_utime;
    LinuxTimeval ru_stime;
    std::uint64_t ru_maxrss;
    std::uint64_t ru_ixrss;
    std::uint64_t ru_idrss;
    std::uint64_t ru_isrss;
    std::uint64_t ru_minflt;
    std::uint64_t ru_majflt;
    std::uint64_t ru_nswap;
    std::uint64_t ru_inblock;
    std::uint64_t ru_oublock;
    std::uint64_t ru_msgsnd;
    std::uint64_t ru_msgrcv;
    std::uint64_t ru_nsignals;
    std::uint64_t ru_nvcsw;
    std::uint64_t ru_nivcsw;
};
static_assert(sizeof(LinuxRusage) == 144);
static_assert(offsetof(LinuxRusage, ru_maxrss) == 32);

struct LinuxTms {
    std::int64_t tms_utime;
    std::int64_t tms_stime;
    std::int64_t tms_cutime;
    std::int64_t tms_cstime;
};
static_assert(sizeof(LinuxTms) == 32);

// File mode type bits (asm-generic/stat.h / Linux).
constexpr std::uint32_t kSIfmt = 0170000;
constexpr std::uint32_t kSIsuid = 04000U;
constexpr std::uint32_t kSIsgid = 02000U;
constexpr std::uint32_t kSIsvtx = 01000U;
constexpr std::uint32_t kSIfdir = 0040000;
constexpr std::uint32_t kSIfchr = 0020000;
constexpr std::uint32_t kSIfreg = 0100000;
constexpr std::uint32_t kSIfLnk = 0120000;
constexpr std::uint32_t kSIfifo = 0010000;
constexpr std::uint32_t kSIfsock = 0140000;

constexpr std::size_t kPathMax = 4096;
constexpr std::uint64_t kUioMaxIov = 1024;
constexpr std::uint32_t kMaxPollFds = 1U << 20;
constexpr int kMaxSelectFds = 1024;

}  // namespace peakarium::syscall::linux_abi
