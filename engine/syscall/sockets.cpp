// SPDX-License-Identifier: GPL-2.0-or-later
// Sockets v0: host BSD sockets behind Linux AArch64 descriptors. Stream and
// datagram sockets for AF_INET/AF_INET6, AF_UNIX socketpair, address/option
// conversion, non-blocking descriptor flags, and sendmsg/recvmsg with iovecs
// and optional addresses (no ancillary control data). AF_UNIX pathname
// bind/connect and destinations are not part of v0; polling lives in poll.cpp.

#include "internal.hpp"

#include <algorithm>
#include <array>
#include <cerrno>
#include <cstddef>
#include <cstdint>
#include <cstring>
#include <fcntl.h>
#include <limits>
#include <string>
#include <sys/socket.h>
#include <sys/stat.h>
#include <sys/time.h>
#include <sys/un.h>
#include <netinet/in.h>
#include <netinet/tcp.h>
#include <unistd.h>
#include <utility>
#include <vector>

namespace peakarium::syscall {
namespace {

constexpr std::size_t kSockaddrMax = 128;
constexpr std::size_t kGuestUnixPathMax = 108;

std::uint16_t load_le16(const unsigned char* bytes) {
    return static_cast<std::uint16_t>(bytes[0]) |
           static_cast<std::uint16_t>(static_cast<std::uint16_t>(bytes[1]) << 8);
}

std::uint32_t load_le32(const unsigned char* bytes) {
    return static_cast<std::uint32_t>(bytes[0]) |
           (static_cast<std::uint32_t>(bytes[1]) << 8) |
           (static_cast<std::uint32_t>(bytes[2]) << 16) |
           (static_cast<std::uint32_t>(bytes[3]) << 24);
}

std::uint64_t load_le64(const unsigned char* bytes) {
    return static_cast<std::uint64_t>(load_le32(bytes)) |
           (static_cast<std::uint64_t>(load_le32(bytes + 4)) << 32);
}

void store_le16(unsigned char* bytes, std::uint16_t value) {
    bytes[0] = static_cast<unsigned char>(value & 0xffU);
    bytes[1] = static_cast<unsigned char>((value >> 8) & 0xffU);
}

void store_le32(unsigned char* bytes, std::uint32_t value) {
    bytes[0] = static_cast<unsigned char>(value & 0xffU);
    bytes[1] = static_cast<unsigned char>((value >> 8) & 0xffU);
    bytes[2] = static_cast<unsigned char>((value >> 16) & 0xffU);
    bytes[3] = static_cast<unsigned char>((value >> 24) & 0xffU);
}

void store_le64(unsigned char* bytes, std::uint64_t value) {
    store_le32(bytes, static_cast<std::uint32_t>(value & 0xffffffffULL));
    store_le32(bytes + 4, static_cast<std::uint32_t>(value >> 32));
}

std::string socket_virtual_path(int host_fd) {
    struct stat st {};
    if (::fstat(host_fd, &st) == 0) {
        return "socket:[" + std::to_string(static_cast<std::uint64_t>(st.st_ino)) + "]";
    }
    return "socket:[0]";
}

int host_domain(int guest_domain) {
    switch (guest_domain) {
        case linux_abi::kAfUnix: return AF_UNIX;
        case linux_abi::kAfInet: return AF_INET;
        case linux_abi::kAfInet6: return AF_INET6;
        default: return -1;
    }
}

int host_socket_type(int base_type) {
    switch (base_type) {
        case linux_abi::kSockStream: return SOCK_STREAM;
        case linux_abi::kSockDgram: return SOCK_DGRAM;
#ifdef SOCK_SEQPACKET
        case linux_abi::kSockSeqpacket: return SOCK_SEQPACKET;
#endif
        default: return -1;
    }
}

int host_send_flags(std::uint32_t flags, bool receiving, bool& valid) {
    valid = true;
    int host = 0;
    if ((flags & linux_abi::kMsgOob) != 0) host |= MSG_OOB;
    if ((flags & linux_abi::kMsgPeek) != 0) host |= MSG_PEEK;
    if ((flags & linux_abi::kMsgDontroute) != 0) host |= MSG_DONTROUTE;
    if ((flags & linux_abi::kMsgDontwait) != 0) host |= MSG_DONTWAIT;
#ifdef MSG_MORE
    if (!receiving && (flags & linux_abi::kMsgMore) != 0) host |= MSG_MORE;
#endif
#ifdef MSG_EOR
    if ((flags & linux_abi::kMsgEor) != 0) host |= MSG_EOR;
#else
    if ((flags & linux_abi::kMsgEor) != 0) valid = false;
#endif
    std::uint32_t allowed = linux_abi::kMsgOob | linux_abi::kMsgPeek |
                            linux_abi::kMsgDontroute | linux_abi::kMsgDontwait;
    if (receiving) {
        allowed |= linux_abi::kMsgTrunc | linux_abi::kMsgWaitall | linux_abi::kMsgEor |
                   linux_abi::kMsgCmsgCloexec;
        if ((flags & linux_abi::kMsgTrunc) != 0) host |= MSG_TRUNC;
        if ((flags & linux_abi::kMsgWaitall) != 0) host |= MSG_WAITALL;
    } else {
        allowed |= linux_abi::kMsgEor | linux_abi::kMsgNosignal | linux_abi::kMsgConfirm |
                   linux_abi::kMsgMore;
#ifdef MSG_NOSIGNAL
        if ((flags & linux_abi::kMsgNosignal) != 0) host |= MSG_NOSIGNAL;
#endif
#ifdef MSG_CONFIRM
        if ((flags & linux_abi::kMsgConfirm) != 0) host |= MSG_CONFIRM;
#endif
    }
    if ((flags & ~allowed) != 0) valid = false;
    return host;
}

std::int64_t validate_guest_buffer(std::uint64_t address, std::size_t& count) {
    if (count > 0 && (address == 0 || count > UINT64_MAX - address)) {
        return -linux_abi::kEfault;
    }
    if (count > 0x7ffff000ULL) count = 0x7ffff000ULL;
    return 0;
}

std::uint32_t guest_msg_flags_from_host(int host_flags) {
    std::uint32_t guest = 0;
    if ((host_flags & MSG_OOB) != 0) guest |= linux_abi::kMsgOob;
    if ((host_flags & MSG_TRUNC) != 0) guest |= linux_abi::kMsgTrunc;
#ifdef MSG_EOR
    if ((host_flags & MSG_EOR) != 0) guest |= linux_abi::kMsgEor;
#endif
#ifdef MSG_CTRUNC
    if ((host_flags & MSG_CTRUNC) != 0) guest |= linux_abi::kMsgCtrunc;
#endif
    return guest;
}

std::int64_t read_guest_iov(std::uint64_t iov_address, std::uint64_t iovlen,
                            std::vector<struct iovec>& host_iovs) {
    if (iovlen > linux_abi::kUioMaxIov) return -linux_abi::kEmsgsize;
    const std::size_t count = static_cast<std::size_t>(iovlen);
    host_iovs.clear();
    host_iovs.resize(count);
    if (count == 0) return 0;
    if (iov_address == 0) return -linux_abi::kEfault;
    std::vector<linux_abi::LinuxIovec> guest_iovs(count);
    const std::int64_t read_error =
        read_guest_bytes(iov_address, guest_iovs.data(), count * sizeof(linux_abi::LinuxIovec));
    if (read_error != 0) return read_error;
    std::uint64_t remaining = 0x7ffff000ULL;
    for (std::size_t i = 0; i < count; ++i) {
        const auto& guest = guest_iovs[i];
        if (guest.iov_len > 0 &&
            (guest.iov_base == 0 || guest.iov_len > UINT64_MAX - guest.iov_base)) {
            return -linux_abi::kEfault;
        }
        if (guest.iov_len > static_cast<std::uint64_t>(
                                std::numeric_limits<std::size_t>::max())) {
            return -linux_abi::kEmsgsize;
        }
        const std::uint64_t length = std::min<std::uint64_t>(guest.iov_len, remaining);
        remaining -= length;
        host_iovs[i].iov_base =
            length == 0
                ? nullptr
                : reinterpret_cast<void*>(static_cast<std::uintptr_t>(guest.iov_base));
        host_iovs[i].iov_len = static_cast<std::size_t>(length);
    }
    return 0;
}

std::int64_t resolve_socket(Impl& impl, int fd, std::shared_ptr<OpenFile>& out) {
    auto file = lookup_fd(impl, fd);
    if (!file) return -linux_abi::kEbadf;
    if (file->kind != OpenFile::Kind::Socket || file->host_fd < 0) {
        return -linux_abi::kEnotsock;
    }
    out = std::move(file);
    return 0;
}

std::int64_t configure_host_socket(int host_fd) {
#ifdef SO_NOSIGPIPE
    const int one = 1;
    if (::setsockopt(host_fd, SOL_SOCKET, SO_NOSIGPIPE, &one, sizeof(one)) != 0) {
        return fail_host_errno(errno);
    }
#else
    (void)host_fd;
#endif
    return 0;
}

std::int64_t set_host_nonblock(int host_fd, bool enabled) {
#ifdef O_NONBLOCK
    int flags = ::fcntl(host_fd, F_GETFL, 0);
    if (flags < 0) return fail_host_errno(errno);
    if (enabled) {
        flags |= O_NONBLOCK;
    } else {
        flags &= ~O_NONBLOCK;
    }
    if (::fcntl(host_fd, F_SETFL, flags) != 0) return fail_host_errno(errno);
#else
    (void)host_fd;
    (void)enabled;
#endif
    return 0;
}

std::shared_ptr<OpenFile> make_socket_file(int host_fd, bool nonblock) {
    auto file = std::make_shared<OpenFile>();
    file->kind = OpenFile::Kind::Socket;
    file->host_fd = host_fd;
    file->owns_host_fd = true;
    file->linux_flags = linux_abi::kORdwr | (nonblock ? linux_abi::kONonblock : 0);
    file->virtual_path = socket_virtual_path(host_fd);
    return file;
}

void erase_fd(Impl& impl, int guest_fd) {
    if (guest_fd < 0) return;
    std::lock_guard<std::mutex> lock(impl.mutex);
    impl.fds.erase(guest_fd);
    impl.fd_cloexec.erase(guest_fd);
}

std::int64_t install_socket_fd(Impl& impl, int host_fd, bool nonblock, bool cloexec) {
    auto file = make_socket_file(host_fd, nonblock);
    const int guest_fd = install_fd(impl, std::move(file), cloexec);
    if (guest_fd < 0) return -linux_abi::kEmfile;
    return guest_fd;
}

// Read a guest sockaddr into a host sockaddr_storage. AF_UNIX pathname
// addresses are not mapped to host paths in v0; callers return -ENOSYS for
// AF_UNIX bind/connect/sendto destinations.
std::int64_t guest_to_host_address(std::uint64_t address, std::uint32_t length,
                                   sockaddr_storage& out, socklen_t& out_length,
                                   int& guest_family) {
    if (address == 0) return -linux_abi::kEfault;
    if (length < 2 || length > kSockaddrMax) return -linux_abi::kEinval;
    std::array<unsigned char, kSockaddrMax> bytes{};
    const std::int64_t copy_error = read_guest_bytes(address, bytes.data(), length);
    if (copy_error != 0) return copy_error;
    guest_family = static_cast<int>(load_le16(bytes.data()));
    std::memset(&out, 0, sizeof(out));
    if (guest_family == linux_abi::kAfUnix) {
        auto* unix_address = reinterpret_cast<sockaddr_un*>(&out);
        unix_address->sun_family = AF_UNIX;
        const std::size_t path_bytes = std::min<std::size_t>(length - 2, sizeof(unix_address->sun_path));
        if (path_bytes > 0) {
            std::memcpy(unix_address->sun_path, bytes.data() + 2, path_bytes);
        }
        out_length = static_cast<socklen_t>(offsetof(sockaddr_un, sun_path) + path_bytes);
#ifdef __APPLE__
        unix_address->sun_len = static_cast<unsigned char>(out_length);
#endif
        return 0;
    }
    if (guest_family == linux_abi::kAfInet) {
        if (length < 16) return -linux_abi::kEinval;
        auto* ipv4 = reinterpret_cast<sockaddr_in*>(&out);
        ipv4->sin_family = AF_INET;
#ifdef __APPLE__
        ipv4->sin_len = static_cast<unsigned char>(sizeof(sockaddr_in));
#endif
        std::memcpy(&ipv4->sin_port, bytes.data() + 2, 2);
        std::memcpy(&ipv4->sin_addr, bytes.data() + 4, 4);
        out_length = sizeof(sockaddr_in);
        return 0;
    }
    if (guest_family == linux_abi::kAfInet6) {
        if (length < 28) return -linux_abi::kEinval;
        auto* ipv6 = reinterpret_cast<sockaddr_in6*>(&out);
        ipv6->sin6_family = AF_INET6;
#ifdef __APPLE__
        ipv6->sin6_len = static_cast<unsigned char>(sizeof(sockaddr_in6));
#endif
        std::memcpy(&ipv6->sin6_port, bytes.data() + 2, 2);
        std::memcpy(&ipv6->sin6_flowinfo, bytes.data() + 4, 4);
        std::memcpy(&ipv6->sin6_addr, bytes.data() + 8, 16);
        ipv6->sin6_scope_id = load_le32(bytes.data() + 24);
        out_length = sizeof(sockaddr_in6);
        return 0;
    }
    return -linux_abi::kEafnosupport;
}

std::int64_t host_to_guest_address(const sockaddr* host_address, socklen_t host_length,
                                   unsigned char* bytes, std::size_t capacity,
                                   std::uint32_t& written_length) {
    if (host_address == nullptr || host_length < 2) {
        written_length = 0;
        return 0;
    }
    std::array<unsigned char, kSockaddrMax> guest{};
    std::size_t actual = 0;
    if (host_address->sa_family == AF_INET && host_length >= sizeof(sockaddr_in)) {
        const auto* ipv4 = reinterpret_cast<const sockaddr_in*>(host_address);
        store_le16(guest.data(), static_cast<std::uint16_t>(linux_abi::kAfInet));
        std::memcpy(guest.data() + 2, &ipv4->sin_port, 2);
        std::memcpy(guest.data() + 4, &ipv4->sin_addr, 4);
        actual = 16;
    } else if (host_address->sa_family == AF_INET6 && host_length >= sizeof(sockaddr_in6)) {
        const auto* ipv6 = reinterpret_cast<const sockaddr_in6*>(host_address);
        store_le16(guest.data(), static_cast<std::uint16_t>(linux_abi::kAfInet6));
        std::memcpy(guest.data() + 2, &ipv6->sin6_port, 2);
        std::memcpy(guest.data() + 4, &ipv6->sin6_flowinfo, 4);
        std::memcpy(guest.data() + 8, &ipv6->sin6_addr, 16);
        store_le32(guest.data() + 24, static_cast<std::uint32_t>(ipv6->sin6_scope_id));
        actual = 28;
    } else if (host_address->sa_family == AF_UNIX) {
        const auto* unix_address = reinterpret_cast<const sockaddr_un*>(host_address);
        const std::size_t host_path_bytes =
            host_length > offsetof(sockaddr_un, sun_path)
                ? static_cast<std::size_t>(host_length - offsetof(sockaddr_un, sun_path))
                : 0;
        const std::size_t path_bytes =
            std::min({host_path_bytes, sizeof(unix_address->sun_path), kGuestUnixPathMax});
        store_le16(guest.data(), static_cast<std::uint16_t>(linux_abi::kAfUnix));
        if (path_bytes > 0) {
            const std::size_t copy_bytes =
                std::min<std::size_t>(path_bytes, sizeof(unix_address->sun_path));
            std::memcpy(guest.data() + 2, unix_address->sun_path, copy_bytes);
        }
        actual = 2 + path_bytes;
    } else {
        written_length = 0;
        return 0;
    }
    const std::size_t copy_bytes = std::min<std::size_t>(actual, capacity);
    written_length = static_cast<std::uint32_t>(actual);
    if (copy_bytes > 0) {
        std::memcpy(bytes, guest.data(), copy_bytes);
    }
    return 0;
}

std::int64_t write_address_result(std::uint64_t address, std::uint64_t length_address,
                                  const sockaddr* host_address, socklen_t host_length) {
    if (length_address == 0) return -linux_abi::kEfault;
    if (address == 0) return -linux_abi::kEfault;
    std::uint32_t capacity = 0;
    const std::int64_t capacity_error = read_guest<std::uint32_t>(length_address, capacity);
    if (capacity_error != 0) return capacity_error;
    std::array<unsigned char, kSockaddrMax> bytes{};
    std::uint32_t actual_length = 0;
    const std::size_t copy_capacity =
        std::min<std::size_t>(capacity, kSockaddrMax);
    const std::int64_t convert_error =
        host_to_guest_address(host_address, host_length, bytes.data(), copy_capacity,
                              actual_length);
    if (convert_error != 0) return convert_error;
    const std::size_t copy_length =
        std::min<std::size_t>(capacity, static_cast<std::size_t>(actual_length));
    const std::int64_t copy_error = write_guest_bytes(address, bytes.data(), copy_length);
    if (copy_error != 0) return copy_error;
    return write_guest<std::uint32_t>(length_address, actual_length);
}

enum class SocketOptionKind {
    Integer,
    Linger,
    Timeval,
};

struct HostSocketOption {
    int level = 0;
    int name = 0;
    std::size_t size = 0;
    SocketOptionKind kind = SocketOptionKind::Integer;
    bool readable = true;
    bool writable = true;
};

bool known_socket_level(int guest_level) {
    return guest_level == linux_abi::kSolSocket || guest_level == linux_abi::kIpprotoIp ||
           guest_level == linux_abi::kIpprotoIpv6 || guest_level == linux_abi::kIpprotoTcp;
}

bool map_socket_option(int guest_level, int guest_name, HostSocketOption& out) {
    out = HostSocketOption{};
    if (guest_level == linux_abi::kSolSocket) {
        out.level = SOL_SOCKET;
        switch (guest_name) {
            case linux_abi::kSoReuseaddr: out.name = SO_REUSEADDR; out.size = 4; return true;
            case linux_abi::kSoType:
                out.name = SO_TYPE; out.size = 4; out.writable = false; return true;
            case linux_abi::kSoError:
                out.name = SO_ERROR; out.size = 4; out.writable = false; return true;
            case linux_abi::kSoBroadcast: out.name = SO_BROADCAST; out.size = 4; return true;
            case linux_abi::kSoSndbuf: out.name = SO_SNDBUF; out.size = 4; return true;
            case linux_abi::kSoRcvbuf: out.name = SO_RCVBUF; out.size = 4; return true;
            case linux_abi::kSoKeepalive: out.name = SO_KEEPALIVE; out.size = 4; return true;
            case linux_abi::kSoLinger:
                out.name = SO_LINGER; out.size = 8; out.kind = SocketOptionKind::Linger;
                return true;
            case linux_abi::kSoReuseport:
#ifdef SO_REUSEPORT
                out.name = SO_REUSEPORT; out.size = 4; return true;
#else
                return false;
#endif
            case linux_abi::kSoRcvtimeo:
                out.name = SO_RCVTIMEO; out.size = 16; out.kind = SocketOptionKind::Timeval;
                return true;
            case linux_abi::kSoSndtimeo:
                out.name = SO_SNDTIMEO; out.size = 16; out.kind = SocketOptionKind::Timeval;
                return true;
            default: return false;
        }
    }
    if (guest_level == linux_abi::kIpprotoIp) {
        out.level = IPPROTO_IP;
        switch (guest_name) {
            case linux_abi::kIpTos: out.name = IP_TOS; out.size = 4; return true;
            case linux_abi::kIpTtl: out.name = IP_TTL; out.size = 4; return true;
            default: return false;
        }
    }
    if (guest_level == linux_abi::kIpprotoIpv6) {
        out.level = IPPROTO_IPV6;
        switch (guest_name) {
            case linux_abi::kIpv6V6only: out.name = IPV6_V6ONLY; out.size = 4; return true;
            default: return false;
        }
    }
    if (guest_level == linux_abi::kIpprotoTcp) {
        out.level = IPPROTO_TCP;
        switch (guest_name) {
            case linux_abi::kTcpNodelay: out.name = TCP_NODELAY; out.size = 4; return true;
#ifdef TCP_MAXSEG
            case linux_abi::kTcpMaxseg: out.name = TCP_MAXSEG; out.size = 4; return true;
#endif
#ifdef TCP_KEEPIDLE
            case linux_abi::kTcpKeepidle: out.name = TCP_KEEPIDLE; out.size = 4; return true;
#elif defined(TCP_KEEPALIVE)
            case linux_abi::kTcpKeepidle: out.name = TCP_KEEPALIVE; out.size = 4; return true;
#endif
#ifdef TCP_KEEPINTVL
            case linux_abi::kTcpKeepintvl: out.name = TCP_KEEPINTVL; out.size = 4; return true;
#endif
#ifdef TCP_KEEPCNT
            case linux_abi::kTcpKeepcnt: out.name = TCP_KEEPCNT; out.size = 4; return true;
#endif
            default: return false;
        }
    }
    return false;
}

std::int64_t do_getsockopt(Impl& impl, int fd, int level, int name,
                           std::uint64_t value_address, std::uint64_t length_address) {
    std::shared_ptr<OpenFile> file;
    std::int64_t error = resolve_socket(impl, fd, file);
    if (error != 0) return error;
    if (!known_socket_level(level)) return -linux_abi::kEopnotsupp;
    HostSocketOption option;
    if (!map_socket_option(level, name, option) || !option.readable) {
        return -linux_abi::kEnoprotoopt;
    }
    if (length_address == 0) return -linux_abi::kEfault;
    std::uint32_t guest_length = 0;
    error = read_guest<std::uint32_t>(length_address, guest_length);
    if (error != 0) return error;
    if (guest_length > 0 && value_address == 0) return -linux_abi::kEfault;
    if (guest_length == 0) {
        return write_guest<std::uint32_t>(length_address, 0);
    }

    std::array<unsigned char, 32> host_bytes{};
    socklen_t host_length = static_cast<socklen_t>(option.size);
    if (::getsockopt(file->host_fd, option.level, option.name, host_bytes.data(),
                     &host_length) != 0) {
        return fail_host_errno(errno);
    }
    std::array<unsigned char, 32> guest_bytes{};
    std::size_t actual = 0;
    if (option.kind == SocketOptionKind::Integer && host_length >= 4) {
        int value = 0;
        std::memcpy(&value, host_bytes.data(), sizeof(value));
        store_le32(guest_bytes.data(), static_cast<std::uint32_t>(value));
        actual = 4;
    } else if (option.kind == SocketOptionKind::Linger && host_length >= 8) {
        struct linger value {};
        std::memcpy(&value, host_bytes.data(), sizeof(value));
        store_le32(guest_bytes.data(), static_cast<std::uint32_t>(value.l_onoff));
        store_le32(guest_bytes.data() + 4, static_cast<std::uint32_t>(value.l_linger));
        actual = 8;
    } else if (option.kind == SocketOptionKind::Timeval && host_length >= 8) {
        struct timeval value {};
        std::memcpy(&value, host_bytes.data(), sizeof(value));
        store_le64(guest_bytes.data(), static_cast<std::uint64_t>(value.tv_sec));
        store_le64(guest_bytes.data() + 8, static_cast<std::uint64_t>(value.tv_usec));
        actual = 16;
    } else {
        return -linux_abi::kEio;
    }
    const std::size_t copy_length = std::min<std::size_t>(guest_length, actual);
    error = write_guest_bytes(value_address, guest_bytes.data(), copy_length);
    if (error != 0) return error;
    return write_guest<std::uint32_t>(length_address,
                                      static_cast<std::uint32_t>(copy_length));
}

std::int64_t do_setsockopt(Impl& impl, int fd, int level, int name,
                           std::uint64_t value_address, std::uint32_t length) {
    std::shared_ptr<OpenFile> file;
    std::int64_t error = resolve_socket(impl, fd, file);
    if (error != 0) return error;
    if (!known_socket_level(level)) return -linux_abi::kEopnotsupp;
    HostSocketOption option;
    if (!map_socket_option(level, name, option) || !option.writable) {
        return -linux_abi::kEnoprotoopt;
    }
    if (length < option.size) return -linux_abi::kEinval;
    if (value_address == 0) return -linux_abi::kEfault;
    std::array<unsigned char, 32> guest_bytes{};
    error = read_guest_bytes(value_address, guest_bytes.data(), option.size);
    if (error != 0) return error;

    int int_value = 0;
    struct linger linger_value {};
    struct timeval timeval_value {};
    const void* host_value = nullptr;
    socklen_t host_length = static_cast<socklen_t>(option.size);
    if (option.kind == SocketOptionKind::Integer) {
        int_value = static_cast<int>(static_cast<std::int32_t>(load_le32(guest_bytes.data())));
        host_value = &int_value;
    } else if (option.kind == SocketOptionKind::Linger) {
        linger_value.l_onoff =
            static_cast<int>(static_cast<std::int32_t>(load_le32(guest_bytes.data())));
        linger_value.l_linger =
            static_cast<int>(static_cast<std::int32_t>(load_le32(guest_bytes.data() + 4)));
        host_value = &linger_value;
    } else {
        const std::int64_t sec =
            static_cast<std::int64_t>(load_le64(guest_bytes.data()));
        const std::int64_t usec =
            static_cast<std::int64_t>(load_le64(guest_bytes.data() + 8));
        (void)sec;
        if (usec < 0 || usec >= 1000000) return -linux_abi::kEdom;
        timeval_value.tv_sec = static_cast<time_t>(sec);
        timeval_value.tv_usec = static_cast<suseconds_t>(usec);
        host_value = &timeval_value;
    }
    if (::setsockopt(file->host_fd, option.level, option.name, host_value, host_length) != 0) {
        return fail_host_errno(errno);
    }
    return 0;
}

std::int64_t do_sendmsg(Impl& impl, const std::uint64_t* args) {
    const int fd = static_cast<std::int32_t>(args[0]);
    std::shared_ptr<OpenFile> file;
    std::int64_t error = resolve_socket(impl, fd, file);
    if (error != 0) return error;
    const std::uint32_t flags = static_cast<std::uint32_t>(args[2]);
    bool flags_valid = true;
    int host_flags = host_send_flags(flags, false, flags_valid);
    if (!flags_valid) return -linux_abi::kEinval;
    if (args[1] == 0) return -linux_abi::kEfault;
    linux_abi::LinuxMsghdr header{};
    error = read_guest(args[1], header);
    if (error != 0) return error;
    if (header.msg_controllen != 0) {
        if (header.msg_control == 0) return -linux_abi::kEfault;
        return -linux_abi::kEnosys;
    }
    std::vector<struct iovec> host_iovs;
    error = read_guest_iov(header.msg_iov, header.msg_iovlen, host_iovs);
    if (error != 0) return error;
    sockaddr_storage destination{};
    socklen_t destination_length = 0;
    int guest_family = 0;
    // Linux treats a non-null msg_name with msg_namelen == 0 as no
    // destination and lets the protocol decide (connected sends succeed).
    const bool want_destination = header.msg_name != 0 && header.msg_namelen != 0;
    if (want_destination) {
        error = guest_to_host_address(header.msg_name, header.msg_namelen, destination,
                                      destination_length, guest_family);
        if (error != 0) return error;
        if (guest_family == linux_abi::kAfUnix) return -linux_abi::kEnosys;
    }
#ifdef MSG_NOSIGNAL
    // Signals are not delivered yet: never let a broken peer raise host
    // SIGPIPE from a guest send, even when the guest did not ask for
    // MSG_NOSIGNAL. The error is still returned as -EPIPE.
    host_flags |= MSG_NOSIGNAL;
#endif
    struct msghdr host{};
    host.msg_name = want_destination ? reinterpret_cast<void*>(&destination) : nullptr;
    host.msg_namelen =
        want_destination ? static_cast<decltype(host.msg_namelen)>(destination_length) : 0;
    host.msg_iov = host_iovs.empty() ? nullptr : host_iovs.data();
    host.msg_iovlen = static_cast<decltype(host.msg_iovlen)>(host_iovs.size());
    host.msg_control = nullptr;
    host.msg_controllen = 0;
    host.msg_flags = 0;
    const ssize_t result = ::sendmsg(file->host_fd, &host, host_flags);
    if (result < 0) return fail_host_errno(errno);
    return static_cast<std::int64_t>(result);
}

std::int64_t do_recvmsg(Impl& impl, const std::uint64_t* args) {
    const int fd = static_cast<std::int32_t>(args[0]);
    std::shared_ptr<OpenFile> file;
    std::int64_t error = resolve_socket(impl, fd, file);
    if (error != 0) return error;
    const std::uint32_t flags = static_cast<std::uint32_t>(args[2]);
    bool flags_valid = true;
    const int host_flags = host_send_flags(flags, true, flags_valid);
    if (!flags_valid) return -linux_abi::kEinval;
    if (args[1] == 0) return -linux_abi::kEfault;
    linux_abi::LinuxMsghdr header{};
    error = read_guest(args[1], header);
    if (error != 0) return error;
    std::vector<struct iovec> host_iovs;
    error = read_guest_iov(header.msg_iov, header.msg_iovlen, host_iovs);
    if (error != 0) return error;
    const bool want_name = header.msg_name != 0;
    const std::uint32_t name_capacity = header.msg_namelen;
    sockaddr_storage source{};
    struct msghdr host{};
    host.msg_name = want_name ? reinterpret_cast<void*>(&source) : nullptr;
    host.msg_namelen = want_name ? static_cast<decltype(host.msg_namelen)>(sizeof(source)) : 0;
    host.msg_iov = host_iovs.empty() ? nullptr : host_iovs.data();
    host.msg_iovlen = static_cast<decltype(host.msg_iovlen)>(host_iovs.size());
    host.msg_control = nullptr;
    host.msg_controllen = 0;
    host.msg_flags = 0;
    const ssize_t result = ::recvmsg(file->host_fd, &host, host_flags);
    if (result < 0) return fail_host_errno(errno);
    if (want_name) {
        std::array<unsigned char, kSockaddrMax> address_bytes{};
        std::uint32_t actual_length = 0;
        const std::size_t copy_capacity =
            std::min<std::size_t>(name_capacity, address_bytes.size());
        error = host_to_guest_address(reinterpret_cast<const sockaddr*>(&source),
                                      static_cast<socklen_t>(host.msg_namelen),
                                      address_bytes.data(), copy_capacity, actual_length);
        if (error != 0) return error;
        const std::size_t copy_length =
            std::min<std::size_t>(name_capacity, actual_length);
        error = write_guest_bytes(header.msg_name, address_bytes.data(), copy_length);
        if (error != 0) return error;
        header.msg_namelen = actual_length;
    }
    // Ancillary control data is not implemented: the receive buffer is
    // ignored and no control bytes are reported.
    header.msg_controllen = 0;
    header.msg_flags =
        static_cast<std::int32_t>(guest_msg_flags_from_host(host.msg_flags));
    error = write_guest(args[1], header);
    if (error != 0) return error;
    return static_cast<std::int64_t>(result);
}

}  // namespace

std::int64_t Impl::handle_sockets(std::uint64_t number, const std::uint64_t* args) {
    if (number == linux_abi::kSysSocket) {
        const int domain = static_cast<std::int32_t>(args[0]);
        const int type = static_cast<std::int32_t>(args[1]);
        const int protocol = static_cast<std::int32_t>(args[2]);
        const int host_dom = host_domain(domain);
        if (host_dom < 0) return -linux_abi::kEafnosupport;
        const std::uint64_t flags = static_cast<std::uint32_t>(args[1]) &
                                    ~static_cast<std::uint64_t>(0x0f);
        if ((flags & ~static_cast<std::uint64_t>(linux_abi::kSockNonblock |
                                                  linux_abi::kSockCloexec)) != 0) {
            return -linux_abi::kEinval;
        }
        const int base_type = type & 0x0f;
        if (base_type == linux_abi::kSockRaw) return -linux_abi::kEperm;
        const int host_type = host_socket_type(base_type);
        if (host_type < 0) return -linux_abi::kEinval;
        if (domain == linux_abi::kAfUnix) {
            if (protocol != 0) return -linux_abi::kEprotonosupport;
        } else if (protocol != 0 && protocol != linux_abi::kIpprotoTcp &&
                   protocol != linux_abi::kIpprotoUdp) {
            return -linux_abi::kEprotonosupport;
        }
        if (base_type == linux_abi::kSockStream && protocol == linux_abi::kIpprotoUdp) {
            return -linux_abi::kEprotonosupport;
        }
        if (base_type == linux_abi::kSockDgram && protocol == linux_abi::kIpprotoTcp) {
            return -linux_abi::kEprotonosupport;
        }
        const int host_fd = ::socket(host_dom, host_type, protocol);
        if (host_fd < 0) return fail_host_errno(errno);
        const bool nonblock = (flags & linux_abi::kSockNonblock) != 0;
        const bool cloexec = (flags & linux_abi::kSockCloexec) != 0;
        std::int64_t result = 0;
        if (nonblock) result = set_host_nonblock(host_fd, true);
        if (result != 0) {
            ::close(host_fd);
            return result;
        }
        const std::int64_t socket_config = configure_host_socket(host_fd);
        if (socket_config != 0) {
            ::close(host_fd);
            return socket_config;
        }
        // install_socket_fd consumes host_fd on both success and failure.
        const std::int64_t installed = install_socket_fd(*this, host_fd, nonblock, cloexec);
        if (installed < 0) return installed;
        return installed;
    }

    if (number == linux_abi::kSysSocketpair) {
        const int domain = static_cast<std::int32_t>(args[0]);
        const int type = static_cast<std::int32_t>(args[1]);
        const int protocol = static_cast<std::int32_t>(args[2]);
        const std::uint64_t sv_address = args[3];
        if (domain != linux_abi::kAfUnix) return -linux_abi::kEafnosupport;
        const std::uint64_t flags = static_cast<std::uint32_t>(args[1]) &
                                    ~static_cast<std::uint64_t>(0x0f);
        if ((flags & ~static_cast<std::uint64_t>(linux_abi::kSockNonblock |
                                                  linux_abi::kSockCloexec)) != 0) {
            return -linux_abi::kEinval;
        }
        const int base_type = type & 0x0f;
        if (base_type == linux_abi::kSockRaw) return -linux_abi::kEperm;
        const int host_type = host_socket_type(base_type);
        if (host_type < 0) return -linux_abi::kEinval;
        if (protocol != 0 && protocol != linux_abi::kIpprotoUdp) {
            return -linux_abi::kEprotonosupport;
        }
        if (sv_address == 0 || sv_address + 8 < sv_address) return -linux_abi::kEfault;
        int host_pair[2] = {-1, -1};
        if (::socketpair(AF_UNIX, host_type, protocol, host_pair) != 0) {
            return fail_host_errno(errno);
        }
        const bool nonblock = (flags & linux_abi::kSockNonblock) != 0;
        const bool cloexec = (flags & linux_abi::kSockCloexec) != 0;
        const std::int64_t pair_config0 = configure_host_socket(host_pair[0]);
        const std::int64_t pair_config1 =
            pair_config0 == 0 ? configure_host_socket(host_pair[1]) : pair_config0;
        if (pair_config0 != 0 || pair_config1 != 0) {
            ::close(host_pair[0]);
            ::close(host_pair[1]);
            return pair_config0 != 0 ? pair_config0 : pair_config1;
        }
        if (nonblock) {
            const std::int64_t first = set_host_nonblock(host_pair[0], true);
            const std::int64_t second = first == 0 ? set_host_nonblock(host_pair[1], true) : first;
            if (first != 0 || second != 0) {
                ::close(host_pair[0]);
                ::close(host_pair[1]);
                return first != 0 ? first : second;
            }
        }
        // install_socket_fd consumes each host fd on both success and failure.
        const std::int64_t first_fd = install_socket_fd(*this, host_pair[0], nonblock, cloexec);
        if (first_fd < 0) {
            ::close(host_pair[1]);
            return first_fd;
        }
        const std::int64_t second_fd = install_socket_fd(*this, host_pair[1], nonblock, cloexec);
        if (second_fd < 0) {
            erase_fd(*this, static_cast<int>(first_fd));
            return second_fd;
        }
        std::int32_t guest_pair[2] = {static_cast<std::int32_t>(first_fd),
                                      static_cast<std::int32_t>(second_fd)};
        const std::int64_t write_error = write_guest_bytes(sv_address, guest_pair, sizeof(guest_pair));
        if (write_error != 0) {
            erase_fd(*this, static_cast<int>(first_fd));
            erase_fd(*this, static_cast<int>(second_fd));
            return write_error;
        }
        return 0;
    }

    if (number == linux_abi::kSysBind || number == linux_abi::kSysConnect) {
        const int fd = static_cast<std::int32_t>(args[0]);
        std::shared_ptr<OpenFile> file;
        std::int64_t error = resolve_socket(*this, fd, file);
        if (error != 0) return error;
        sockaddr_storage host_address{};
        socklen_t host_length = 0;
        int guest_family = 0;
        error = guest_to_host_address(args[1], static_cast<std::uint32_t>(args[2]),
                                      host_address, host_length, guest_family);
        if (error != 0) return error;
        if (guest_family == linux_abi::kAfUnix) return -linux_abi::kEnosys;
        const int result =
            number == linux_abi::kSysBind
                ? ::bind(file->host_fd, reinterpret_cast<const sockaddr*>(&host_address),
                         host_length)
                : ::connect(file->host_fd, reinterpret_cast<const sockaddr*>(&host_address),
                            host_length);
        if (result != 0) return fail_host_errno(errno);
        return 0;
    }

    if (number == linux_abi::kSysListen) {
        const int fd = static_cast<std::int32_t>(args[0]);
        std::shared_ptr<OpenFile> file;
        const std::int64_t error = resolve_socket(*this, fd, file);
        if (error != 0) return error;
        const int backlog = static_cast<std::int32_t>(args[1]);
        if (::listen(file->host_fd, backlog) != 0) return fail_host_errno(errno);
        return 0;
    }

    if (number == linux_abi::kSysAccept || number == linux_abi::kSysAccept4) {
        const int fd = static_cast<std::int32_t>(args[0]);
        std::shared_ptr<OpenFile> file;
        std::int64_t error = resolve_socket(*this, fd, file);
        if (error != 0) return error;
        std::uint64_t flags = 0;
        if (number == linux_abi::kSysAccept4) {
            flags = static_cast<std::uint32_t>(args[3]);
            if ((flags & ~static_cast<std::uint64_t>(linux_abi::kSockNonblock |
                                                     linux_abi::kSockCloexec)) != 0) {
                return -linux_abi::kEinval;
            }
        }
        sockaddr_storage peer{};
        socklen_t peer_length = sizeof(peer);
        const bool want_address = args[1] != 0;
        const int host_fd =
            ::accept(file->host_fd, want_address ? reinterpret_cast<sockaddr*>(&peer) : nullptr,
                     want_address ? &peer_length : nullptr);
        if (host_fd < 0) return fail_host_errno(errno);
        const bool nonblock = (flags & linux_abi::kSockNonblock) != 0;
        const bool cloexec = (flags & linux_abi::kSockCloexec) != 0;
        const std::int64_t accept_config = configure_host_socket(host_fd);
        if (accept_config != 0) {
            ::close(host_fd);
            return accept_config;
        }
        const std::int64_t nonblock_error = set_host_nonblock(host_fd, nonblock);
        if (nonblock_error != 0) {
            ::close(host_fd);
            return nonblock_error;
        }
        // install_socket_fd consumes host_fd on both success and failure.
        const std::int64_t accepted = install_socket_fd(*this, host_fd, nonblock, cloexec);
        if (accepted < 0) return accepted;
        if (want_address) {
            error = write_address_result(args[1], args[2], reinterpret_cast<sockaddr*>(&peer),
                                         peer_length);
            if (error != 0) {
                erase_fd(*this, static_cast<int>(accepted));
                return error;
            }
        }
        return accepted;
    }

    if (number == linux_abi::kSysGetsockname || number == linux_abi::kSysGetpeername) {
        const int fd = static_cast<std::int32_t>(args[0]);
        std::shared_ptr<OpenFile> file;
        std::int64_t error = resolve_socket(*this, fd, file);
        if (error != 0) return error;
        sockaddr_storage address{};
        socklen_t address_length = sizeof(address);
        const int result =
            number == linux_abi::kSysGetsockname
                ? ::getsockname(file->host_fd, reinterpret_cast<sockaddr*>(&address),
                                &address_length)
                : ::getpeername(file->host_fd, reinterpret_cast<sockaddr*>(&address),
                                &address_length);
        if (result != 0) return fail_host_errno(errno);
        return write_address_result(args[1], args[2], reinterpret_cast<sockaddr*>(&address),
                                    address_length);
    }

    if (number == linux_abi::kSysShutdown) {
        const int fd = static_cast<std::int32_t>(args[0]);
        std::shared_ptr<OpenFile> file;
        std::int64_t error = resolve_socket(*this, fd, file);
        if (error != 0) return error;
        const int how = static_cast<std::int32_t>(args[1]);
        if (how < linux_abi::kShutRd || how > linux_abi::kShutRdwr) {
            return -linux_abi::kEinval;
        }
        if (::shutdown(file->host_fd, how) != 0) return fail_host_errno(errno);
        return 0;
    }

    if (number == linux_abi::kSysSendto) {
        const int fd = static_cast<std::int32_t>(args[0]);
        std::shared_ptr<OpenFile> file;
        std::int64_t error = resolve_socket(*this, fd, file);
        if (error != 0) return error;
        const std::uint32_t flags = static_cast<std::uint32_t>(args[3]);
        bool flags_valid = true;
        int host_flags = host_send_flags(flags, false, flags_valid);
        if (!flags_valid) return -linux_abi::kEinval;
        std::size_t count = static_cast<std::size_t>(args[2]);
        error = validate_guest_buffer(args[1], count);
        if (error != 0) return error;
        sockaddr_storage destination{};
        socklen_t destination_length = 0;
        int guest_family = 0;
        if (args[4] != 0) {
            error = guest_to_host_address(args[4], static_cast<std::uint32_t>(args[5]),
                                          destination, destination_length, guest_family);
            if (error != 0) return error;
            if (guest_family == linux_abi::kAfUnix) return -linux_abi::kEnosys;
        }
#ifdef MSG_NOSIGNAL
        // Signals are not delivered yet: never let a broken peer raise host
        // SIGPIPE from a guest send, even when the guest did not ask for
        // MSG_NOSIGNAL. The error is still returned as -EPIPE.
        host_flags |= MSG_NOSIGNAL;
#endif
        const void* buffer =
            count == 0 ? nullptr
                       : reinterpret_cast<const void*>(static_cast<std::uintptr_t>(args[1]));
        const ssize_t result = ::sendto(
            file->host_fd, buffer, count, host_flags,
            args[4] != 0 ? reinterpret_cast<const sockaddr*>(&destination) : nullptr,
            args[4] != 0 ? destination_length : 0);
        if (result < 0) return fail_host_errno(errno);
        return static_cast<std::int64_t>(result);
    }

    if (number == linux_abi::kSysRecvfrom) {
        const int fd = static_cast<std::int32_t>(args[0]);
        std::shared_ptr<OpenFile> file;
        std::int64_t error = resolve_socket(*this, fd, file);
        if (error != 0) return error;
        const std::uint32_t flags = static_cast<std::uint32_t>(args[3]);
        bool flags_valid = true;
        const int host_flags = host_send_flags(flags, true, flags_valid);
        if (!flags_valid) return -linux_abi::kEinval;
        std::size_t count = static_cast<std::size_t>(args[2]);
        error = validate_guest_buffer(args[1], count);
        if (error != 0) return error;
        const bool want_address = args[4] != 0;
        sockaddr_storage source{};
        socklen_t source_length = sizeof(source);
        void* buffer =
            count == 0 ? nullptr
                       : reinterpret_cast<void*>(static_cast<std::uintptr_t>(args[1]));
        const ssize_t result = ::recvfrom(
            file->host_fd, buffer, count, host_flags,
            want_address ? reinterpret_cast<sockaddr*>(&source) : nullptr,
            want_address ? &source_length : nullptr);
        if (result < 0) return fail_host_errno(errno);
        if (want_address) {
            error = write_address_result(args[4], args[5],
                                         reinterpret_cast<sockaddr*>(&source), source_length);
            if (error != 0) return error;
        }
        return static_cast<std::int64_t>(result);
    }

    if (number == linux_abi::kSysSetsockopt) {
        return do_setsockopt(*this, static_cast<std::int32_t>(args[0]),
                             static_cast<std::int32_t>(args[1]),
                             static_cast<std::int32_t>(args[2]), args[3],
                             static_cast<std::uint32_t>(args[4]));
    }

    if (number == linux_abi::kSysGetsockopt) {
        return do_getsockopt(*this, static_cast<std::int32_t>(args[0]),
                             static_cast<std::int32_t>(args[1]),
                             static_cast<std::int32_t>(args[2]), args[3], args[4]);
    }

    if (number == linux_abi::kSysSendmsg) return do_sendmsg(*this, args);
    if (number == linux_abi::kSysRecvmsg) return do_recvmsg(*this, args);

    return -linux_abi::kEnosys;
}

}  // namespace peakarium::syscall
