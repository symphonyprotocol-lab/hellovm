//! Memory syscalls: thin wrappers around [`crate::mm::Mm`], applied to the
//! address space of the calling thread's process.

use crate::errno::{Errno, SysResult, EINVAL, ENOMEM};
use crate::host::Host;
use crate::mm::{Mm, MmError, MmResult, MAP_ANONYMOUS, MAP_PRIVATE, MAP_TYPE};
use crate::platform::{GuestAddr, Platform, TaskMem};
use crate::vfs::FileType;

use super::Ctx;

impl<H: Host + ?Sized, P: Platform + ?Sized> Ctx<'_, H, P> {
    /// The address space and a handle to change it.
    fn mm_and_space(&mut self) -> SysResult<(&mut Mm, TaskMem<'_, P>)> {
        let id = self.proc().mm.ok_or(Errno(ENOMEM))?;
        let mm = &mut self.st.mms.get_mut(id).mm;
        Ok((mm, TaskMem::new(self.plat, self.task)))
    }

    /// The result of a change to this thread's memory. If it lost the
    /// task, the sandbox ends ([`Ctx::lost`]).
    fn mm_result<T>(&mut self, result: MmResult<T>) -> SysResult<T> {
        result.map_err(|err| match err {
            MmError::Errno(errno) => errno,
            MmError::Lost(err) => {
                self.lost = Some(err);
                // Never seen by the app.
                Errno(ENOMEM)
            }
        })
    }

    pub fn sys_brk(&mut self, addr: GuestAddr) -> SysResult<u64> {
        let (mm, mut space) = self.mm_and_space()?;
        let brk = mm.brk(&mut space, addr).map_err(MmError::Lost);
        self.mm_result(brk)
    }

    pub fn sys_mmap(
        &mut self,
        addr: GuestAddr,
        len: u64,
        prot: u64,
        flags: u64,
        fd: i64,
        offset: u64,
    ) -> SysResult<u64> {
        if flags & MAP_ANONYMOUS == 0 {
            if let Some(addr) = self.mmap_image(addr, len, prot, flags, fd, offset)? {
                return Ok(addr);
            }
        }
        let contents = if flags & MAP_ANONYMOUS == 0 {
            let (mm, _) = self.mm_and_space()?;
            if !offset.is_multiple_of(mm.page_size()) {
                return Err(Errno(EINVAL));
            }
            Some(self.mapping_contents(fd, offset, len, flags)?)
        } else {
            None
        };
        let (mm, mut space) = self.mm_and_space()?;
        let mapped = mm.mmap(&mut space, addr, len, prot, flags, contents.as_deref());
        self.mm_result(mapped)
    }

    /// `mmap` of a file that can be mapped instead of copied: an image
    /// file the sandbox has not changed, open for reading, and the mapping
    /// private or of an fd that is not open for writing. Whole pages of
    /// the file are mapped (always privately, so a mapping here behaves
    /// like a copy), the rest is copied. `None`: not such a file, nothing
    /// to map or the platform would not; `sys_mmap` then copies it and
    /// reports what is wrong with the arguments. If that lost the task,
    /// the sandbox ends ([`Ctx::lost`]).
    fn mmap_image(
        &mut self,
        addr: GuestAddr,
        len: u64,
        prot: u64,
        flags: u64,
        fd: i64,
        offset: u64,
    ) -> SysResult<Option<u64>> {
        if !self.plat.maps_files(Some(self.task)) {
            return Ok(None);
        }
        let (mm, _) = self.mm_and_space()?;
        let page = mm.page_size();
        let (Some(len_up), true) = (mm.page_up(len), offset.is_multiple_of(page)) else {
            return Ok(None);
        };
        let Ok((_, file)) = self.file(fd) else {
            return Ok(None);
        };
        let private = flags & MAP_TYPE == MAP_PRIVATE;
        let Some(ino) = file
            .node()
            .filter(|_| file.access.readable() && (private || !file.access.writable()))
        else {
            return Ok(None);
        };
        if self.vfs.file_type(ino) != FileType::Regular {
            return Ok(None);
        }
        let in_file = self.vfs.size(ino).saturating_sub(offset);
        let whole = len_up.min(in_file) & !(page - 1);
        if whole == 0 {
            return Ok(None);
        }
        let Some(host_file) = self.vfs.image_file(self.host, ino) else {
            return Ok(None);
        };
        let tail = if whole < len_up.min(in_file) {
            self.mapping_contents(fd, offset + whole, len_up - whole, flags)?
        } else {
            Vec::new()
        };
        let (mm, mut space) = self.mm_and_space()?;
        let source = (&host_file, offset, whole);
        let mapped = mm.mmap_image(&mut space, addr, len, prot, flags, source, &tail);
        self.mm_result(mapped)
    }

    pub fn sys_munmap(&mut self, addr: GuestAddr, len: u64) -> SysResult<u64> {
        let (mm, mut space) = self.mm_and_space()?;
        let unmapped = mm.munmap(&mut space, addr, len);
        self.mm_result(unmapped).map(|()| 0)
    }

    pub fn sys_mprotect(&mut self, addr: GuestAddr, len: u64, prot: u64) -> SysResult<u64> {
        let (mm, mut space) = self.mm_and_space()?;
        let changed = mm.mprotect(&mut space, addr, len, prot);
        self.mm_result(changed).map(|()| 0)
    }

    pub fn sys_mremap(
        &mut self,
        old: GuestAddr,
        old_len: u64,
        new_len: u64,
        flags: u64,
        new_addr: GuestAddr,
    ) -> SysResult<u64> {
        let (mm, mut space) = self.mm_and_space()?;
        let remapped = mm.mremap(&mut space, old, old_len, new_len, flags, new_addr);
        self.mm_result(remapped)
    }
}
