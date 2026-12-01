//! The host interface: what the kernel core needs from the OS it runs on.
//!
//! Everything the kernel does to the outside world goes through [`Host`], so
//! that the same core runs on a Linux or a macOS host. The operations are
//! deliberately narrow:
//!
//! * console output and input for the app's standard streams. Input never
//!   blocks the kernel: [`Host::console_read`] returns what has arrived and
//!   reports `WouldBlock` otherwise, and the host calls the [`Waker`] it was
//!   given when more arrives (the kernel serves every process of the
//!   sandbox from one thread and must not stall on one of them);
//! * read-only access to the image, the sandbox's lower filesystem layer,
//!   by [`ImagePath`]: a path the core has already resolved itself, made of
//!   plain names only (no `.`, `..`, empty components or `/`). The host
//!   never sees a path the guest supplied, never follows a symlink on the
//!   core's behalf (symlinks are reported, the core interprets them), and
//!   never writes to the image;
//! * random bytes and clocks. The kernel never sleeps itself: timeouts are
//!   deadlines on [`Host::clock_monotonic`] that bound its wait for app
//!   events;
//! * optional outbound byte streams ([`Host::open_stream`]). The kernel asks
//!   the host to connect to its configured endpoint (the egress proxy) for
//!   a flow it names by hostname, and never passes a guest IP as a dial
//!   address. The connect, read, and write run off the kernel
//!   thread (`WouldBlock` plus a [`Waker`]), including a write-side
//!   half-close.
//! * optional inbound byte streams ([`Host::take_inbound`]): connections
//!   the host side opened to a port a guest process listens on (ingress).
//!   The host hands each one over with the port; the kernel queues it on
//!   the listener (or refuses it) and answers with
//!   [`Host::answer_inbound`]. From then on it is a stream like an
//!   outbound one. Nothing the guest does can open one.
//!
//! Host errors are `std::io::Error`s; the core translates them by kind
//! ([`crate::errno::Errno::from_host`]), never by host errno number.

use std::fmt;
use std::io;
use std::time::Duration;

use crate::platform::Waker;

/// Identifies one host byte stream opened by [`Host::open_stream`].
///
/// The kernel treats the value as opaque. It never encodes a guest address.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub struct HostStreamId(pub u64);

/// One outbound guest TCP flow, as the kernel describes it to the host.
///
/// Everything here is derived by the kernel itself. `host` is the name the
/// kernel's virtual DNS bound to `dest_ip`, taken from the kernel's own
/// table, never from guest memory at connect time. `dest_ip` is **audit
/// only**: an implementation must not dial it. With an egress proxy the
/// host dials the proxy's Unix socket and names the flow by `host` and
/// `dest_port`; a flow without a `host` is refused.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct OutboundFlow {
    /// Sandbox id ([`crate::Kernel::with_sandbox_id`]; 0 by default).
    pub sandbox_id: u64,
    /// Guest pid that called `connect`.
    pub guest_pid: u32,
    /// Guest destination IPv4, network byte order. Never a dial address.
    pub dest_ip: [u8; 4],
    /// Guest destination port.
    pub dest_port: u16,
    /// The hostname bound to `dest_ip` by virtual DNS: lowercase LDH labels,
    /// at most 253 bytes. `None` for a fake IP issued without a name (by
    /// [`crate::Kernel::issue_fake_ip`], for tests).
    pub host: Option<String>,
}

/// A connection the host side opened to a guest port (ingress), waiting
/// for the kernel to queue it on a listener or refuse it.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct InboundConn {
    /// The guest port it is for.
    pub port: u16,
    /// The stream, readable and writable once [`Host::answer_inbound`]
    /// accepted it.
    pub stream: HostStreamId,
}

/// Non-blocking view of a host byte stream.
///
/// `readable` means a read returns data or EOF rather than `WouldBlock`.
/// `writable` means a short write can accept bytes. `broken` means the peer
/// is gone and further writes fail. `failed` means the connect itself failed.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct StreamStatus {
    /// The connect attempt has finished, successfully or not.
    pub established: bool,
    /// The connect attempt failed. Implies `established`.
    pub failed: bool,
    pub readable: bool,
    pub writable: bool,
    pub broken: bool,
    /// The local write side has been shut down.
    pub shut_write: bool,
}

/// The sandbox console stream a guest write goes to.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ConsoleStream {
    Stdout,
    Stderr,
}

/// A path inside the image, relative to its root. The empty path is the
/// root. Every component is a plain name: non-empty, without `/` or NUL,
/// and neither `.` nor `..`.
#[derive(Clone, Debug, Default, PartialEq, Eq, Hash)]
pub struct ImagePath(Vec<u8>);

impl ImagePath {
    /// The image root.
    pub fn root() -> ImagePath {
        ImagePath(Vec::new())
    }

    /// Whether `name` may be a component of an image path.
    pub fn valid_name(name: &[u8]) -> bool {
        !name.is_empty()
            && name != b"."
            && name != b".."
            && !name.contains(&b'/')
            && !name.contains(&0)
    }

    /// This path with `name` appended, if `name` is a valid component.
    pub fn join(&self, name: &[u8]) -> Option<ImagePath> {
        if !Self::valid_name(name) {
            return None;
        }
        let mut path = self.0.clone();
        if !path.is_empty() {
            path.push(b'/');
        }
        path.extend_from_slice(name);
        Some(ImagePath(path))
    }

    pub fn is_root(&self) -> bool {
        self.0.is_empty()
    }

    /// The path as bytes (`a/b/c`; empty for the root).
    pub fn as_bytes(&self) -> &[u8] {
        &self.0
    }

    /// The components, each a valid name.
    pub fn components(&self) -> impl Iterator<Item = &[u8]> {
        self.0.split(|&b| b == b'/').filter(|c| !c.is_empty())
    }
}

impl fmt::Display for ImagePath {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&String::from_utf8_lossy(&self.0))
    }
}

/// The type of an image entry.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum HostFileKind {
    File,
    Directory,
    Symlink,
    /// Devices, sockets, FIFOs: present in the image but not usable.
    Other,
}

/// Metadata of an image entry (the entry itself, never a symlink target).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct HostStat {
    pub kind: HostFileKind,
    /// Permission bits (`0o7777`).
    pub mode: u32,
    pub size: u64,
    pub nlink: u64,
    /// Modification time: seconds and nanoseconds since the Unix epoch.
    pub mtime: (i64, u32),
}

fn no_image() -> io::Error {
    io::Error::new(io::ErrorKind::NotFound, "no image")
}

pub trait Host {
    /// Writes guest output to the sandbox console. Returns how many bytes of
    /// `data` were accepted, like a host `write`.
    fn console_write(&mut self, stream: ConsoleStream, data: &[u8]) -> io::Result<usize>;

    /// Reads console input (the app's standard input) that has already
    /// arrived. 0 is end of input; an error of kind `WouldBlock` means that
    /// nothing has arrived yet, and the waker set with
    /// [`Host::set_console_waker`] will be called when something does.
    fn console_read(&mut self, _buf: &mut [u8]) -> io::Result<usize> {
        Ok(0)
    }

    /// Sets the waker to call when console input arrives after
    /// [`Host::console_read`] reported `WouldBlock`.
    fn set_console_waker(&mut self, _waker: Waker) {}

    /// Whether there is an image at all. Without one, the sandbox
    /// filesystem starts empty.
    fn has_image(&self) -> bool {
        false
    }

    /// Metadata of an image entry, without following a final symlink.
    fn image_stat(&mut self, _path: &ImagePath) -> io::Result<HostStat> {
        Err(no_image())
    }

    /// The target of an image symlink, uninterpreted.
    fn image_read_link(&mut self, _path: &ImagePath) -> io::Result<Vec<u8>> {
        Err(no_image())
    }

    /// The names in an image directory, without `.` and `..`.
    fn image_read_dir(&mut self, _path: &ImagePath) -> io::Result<Vec<Vec<u8>>> {
        Err(no_image())
    }

    /// Reads from an image file at `offset`; 0 is end of file.
    fn image_read(
        &mut self,
        _path: &ImagePath,
        _offset: u64,
        _buf: &mut [u8],
    ) -> io::Result<usize> {
        Err(no_image())
    }

    /// Opens an image file for reading, for the platform to map
    /// ([`crate::platform::AddressSpace::map_file`]), possibly executable.
    /// Hosts that have no host files to hand out refuse. A host also
    /// refuses a file whose mapping would not be like a copy: one it does
    /// not let be mapped executable (on a `noexec` mount), or one whose
    /// mapping could be longer than asked for (on hugetlbfs).
    fn image_open(&mut self, _path: &ImagePath) -> io::Result<std::fs::File> {
        Err(no_image())
    }

    /// Fills `buf` with cryptographically secure random bytes.
    fn random(&mut self, buf: &mut [u8]) -> io::Result<()>;

    /// Wall-clock time since the Unix epoch.
    fn clock_realtime(&mut self) -> Duration;

    /// A monotonic clock, starting at some arbitrary point.
    fn clock_monotonic(&mut self) -> Duration;

    /// Whether outbound flows can leave the sandbox: an egress proxy is
    /// configured (`--egress`), or a test splice endpoint. When this is
    /// false, virtual DNS answers NXDOMAIN, a guest `connect` to an issued
    /// fake IP fails with `ENETUNREACH`, and the kernel does not call
    /// [`Host::open_stream`].
    fn egress_configured(&self) -> bool {
        false
    }

    /// Opens a byte stream to the **configured** endpoint for `flow`.
    ///
    /// Must not block the caller and must not dial `flow.dest_ip`. A
    /// refusal (by the egress proxy, or because it cannot be reached) is a
    /// connect result of kind `ConnectionRefused`; a timeout is `TimedOut`.
    /// An error from this call itself makes the guest `connect` fail with
    /// `ENETUNREACH` (or `EAGAIN` for `WouldBlock`: too many streams). The
    /// connect itself runs off the kernel thread. [`Host::stream_connect_result`]
    /// reports `WouldBlock` until it finishes; the `waker` is called when
    /// the result, or later readability or room for a write, may have changed.
    ///
    /// The default refuses: no endpoint is configured.
    fn open_stream(&mut self, flow: OutboundFlow, waker: Waker) -> io::Result<HostStreamId> {
        let _ = (flow, waker);
        Err(io::Error::new(
            io::ErrorKind::NotConnected,
            "no splice endpoint configured",
        ))
    }

    /// Whether `id`'s connect has finished.
    ///
    /// `Ok(())` means the stream is connected. `WouldBlock` means the
    /// attempt is still running. Any other error is a failed connect (the
    /// guest observes it as `SO_ERROR`).
    fn stream_connect_result(&mut self, id: HostStreamId) -> io::Result<()> {
        let _ = id;
        Err(io::Error::new(
            io::ErrorKind::NotConnected,
            "no splice endpoint configured",
        ))
    }

    /// Current readiness. Does not consume bytes.
    fn stream_status(&mut self, id: HostStreamId) -> io::Result<StreamStatus> {
        let _ = id;
        Err(io::Error::new(
            io::ErrorKind::NotConnected,
            "no splice endpoint configured",
        ))
    }

    /// Reads bytes the peer has already sent. 0 is EOF (the peer half-closed
    /// or closed). `WouldBlock` means nothing is buffered yet.
    fn stream_read(&mut self, id: HostStreamId, buf: &mut [u8]) -> io::Result<usize> {
        let _ = (id, buf);
        Err(io::Error::new(
            io::ErrorKind::NotConnected,
            "no splice endpoint configured",
        ))
    }

    /// Writes bytes toward the peer. `WouldBlock` means the buffer is full.
    /// `BrokenPipe` or `ConnectionReset` means the peer is gone: the guest
    /// observes `EPIPE`.
    fn stream_write(&mut self, id: HostStreamId, data: &[u8]) -> io::Result<usize> {
        let _ = (id, data);
        Err(io::Error::new(
            io::ErrorKind::NotConnected,
            "no splice endpoint configured",
        ))
    }

    /// Half-closes the write side. The peer reads EOF; the guest can still
    /// receive. Further writes fail.
    fn stream_shutdown_write(&mut self, id: HostStreamId) -> io::Result<()> {
        let _ = id;
        Err(io::Error::new(
            io::ErrorKind::NotConnected,
            "no splice endpoint configured",
        ))
    }

    /// Drops the stream. Further use of `id` fails. Idempotent.
    fn stream_close(&mut self, id: HostStreamId) {
        let _ = id;
    }

    /// Sets the waker to call when an inbound connection arrives.
    fn set_inbound_waker(&mut self, _waker: Waker) {}

    /// Whether an inbound connection waits for [`Host::take_inbound`].
    /// Cheap: called on every turn of the event loop.
    fn inbound_pending(&self) -> bool {
        false
    }

    /// The next inbound connection that arrived, if any. The kernel must
    /// answer it with [`Host::answer_inbound`].
    fn take_inbound(&mut self) -> Option<InboundConn> {
        None
    }

    /// Accepts (`true`: the connection is queued on a listener; the host
    /// tells its opener, and bytes flow from now on) or refuses (`false`:
    /// no listener, a full backlog, too many streams; the host tells its
    /// opener and drops it) an inbound connection.
    fn answer_inbound(&mut self, stream: HostStreamId, accepted: bool) {
        let _ = (stream, accepted);
    }

    /// Waits at most `limit` until no outbound stream is open or still
    /// delivering bytes after its close, and returns whether that is so.
    /// A warm-clone template freezes only then: a stream (and its helper
    /// threads) cannot be copied into a clone.
    fn settle_streams(&mut self, limit: Duration) -> bool {
        let _ = limit;
        true
    }
}

impl<H: Host + ?Sized> Host for &mut H {
    fn console_write(&mut self, stream: ConsoleStream, data: &[u8]) -> io::Result<usize> {
        (**self).console_write(stream, data)
    }
    fn console_read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        (**self).console_read(buf)
    }
    fn set_console_waker(&mut self, waker: Waker) {
        (**self).set_console_waker(waker)
    }
    fn has_image(&self) -> bool {
        (**self).has_image()
    }
    fn image_stat(&mut self, path: &ImagePath) -> io::Result<HostStat> {
        (**self).image_stat(path)
    }
    fn image_read_link(&mut self, path: &ImagePath) -> io::Result<Vec<u8>> {
        (**self).image_read_link(path)
    }
    fn image_read_dir(&mut self, path: &ImagePath) -> io::Result<Vec<Vec<u8>>> {
        (**self).image_read_dir(path)
    }
    fn image_read(&mut self, path: &ImagePath, offset: u64, buf: &mut [u8]) -> io::Result<usize> {
        (**self).image_read(path, offset, buf)
    }
    fn image_open(&mut self, path: &ImagePath) -> io::Result<std::fs::File> {
        (**self).image_open(path)
    }
    fn random(&mut self, buf: &mut [u8]) -> io::Result<()> {
        (**self).random(buf)
    }
    fn clock_realtime(&mut self) -> Duration {
        (**self).clock_realtime()
    }
    fn clock_monotonic(&mut self) -> Duration {
        (**self).clock_monotonic()
    }
    fn egress_configured(&self) -> bool {
        (**self).egress_configured()
    }
    fn open_stream(&mut self, flow: OutboundFlow, waker: Waker) -> io::Result<HostStreamId> {
        (**self).open_stream(flow, waker)
    }
    fn stream_connect_result(&mut self, id: HostStreamId) -> io::Result<()> {
        (**self).stream_connect_result(id)
    }
    fn stream_status(&mut self, id: HostStreamId) -> io::Result<StreamStatus> {
        (**self).stream_status(id)
    }
    fn stream_read(&mut self, id: HostStreamId, buf: &mut [u8]) -> io::Result<usize> {
        (**self).stream_read(id, buf)
    }
    fn stream_write(&mut self, id: HostStreamId, data: &[u8]) -> io::Result<usize> {
        (**self).stream_write(id, data)
    }
    fn stream_shutdown_write(&mut self, id: HostStreamId) -> io::Result<()> {
        (**self).stream_shutdown_write(id)
    }
    fn stream_close(&mut self, id: HostStreamId) {
        (**self).stream_close(id)
    }
    fn settle_streams(&mut self, limit: Duration) -> bool {
        (**self).settle_streams(limit)
    }
    fn set_inbound_waker(&mut self, waker: Waker) {
        (**self).set_inbound_waker(waker)
    }
    fn inbound_pending(&self) -> bool {
        (**self).inbound_pending()
    }
    fn take_inbound(&mut self) -> Option<InboundConn> {
        (**self).take_inbound()
    }
    fn answer_inbound(&mut self, stream: HostStreamId, accepted: bool) {
        (**self).answer_inbound(stream, accepted)
    }
}

// The snapshot of a frozen template (see `crate::snap`).
crate::snap_enum!(ConsoleStream { 0 => Stdout, 1 => Stderr });
crate::snap_newtype!(HostStreamId);

impl crate::snap::Snap for ImagePath {
    fn put(&self, w: &mut crate::snap::Writer) {
        crate::snap::Snap::put(&self.0, w);
    }
    fn get(r: &mut crate::snap::Reader<'_>) -> Result<Self, crate::snap::Bad> {
        let bytes: Vec<u8> = crate::snap::Snap::get(r)?;
        // Only what `join` makes: plain names separated by single `/`.
        if !bytes.is_empty() && !bytes.split(|&b| b == b'/').all(ImagePath::valid_name) {
            return crate::snap::bad("an image path that is not a plain path");
        }
        Ok(ImagePath(bytes))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn image_paths_only_hold_plain_names() {
        let root = ImagePath::root();
        assert!(root.is_root());
        let p = root.join(b"etc").unwrap().join(b"passwd").unwrap();
        assert_eq!(p.as_bytes(), b"etc/passwd");
        assert_eq!(
            p.components().collect::<Vec<_>>(),
            vec![&b"etc"[..], b"passwd"]
        );
        for bad in [&b""[..], b".", b"..", b"a/b", b"a\0"] {
            assert!(root.join(bad).is_none(), "{bad:?}");
        }
        assert!(root.join(b"...").is_some());
    }
}
