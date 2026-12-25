/* ###
 * IP: GHIDRA
 *
 * Licensed under the Apache License, Version 2.0 (the "License");
 * you may not use this file except in compliance with the License.
 * You may obtain a copy of the License at
 *
 *      http://www.apache.org/licenses/LICENSE-2.0
 *
 * Unless required by applicable law or agreed to in writing, software
 * distributed under the License is distributed on an "AS IS" BASIS,
 * WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
 * See the License for the specific language governing permissions and
 * limitations under the License.
 */

#include "loadimage_macho.hh"

#include <mach-o/loader.h>
#include <mach-o/nlist.h>
#include <mach-o/fat.h>
#include <libkern/OSByteOrder.h>

#include <sys/mman.h>
#include <sys/stat.h>
#include <fcntl.h>
#include <unistd.h>
#include <cstring>

namespace ghidra {

MachOLoadImage::MachOLoadImage(const string &f) : LoadImage(f)
{
  mapped = (uint1 *)0;
  mapped_size = 0;
  mapped_fd = -1;
  vma_adjust = 0;
  spaceid = (AddrSpace *)0;
  cputype = 0;
  cpusubtype = 0;
  entryaddr = 0;
  sym_index = 0;
  sec_index = 0;
}

MachOLoadImage::~MachOLoadImage(void)
{
  if (mapped != (uint1 *)0)
    munmap(mapped, mapped_size);
  if (mapped_fd >= 0)
    close(mapped_fd);
}

void MachOLoadImage::open(void)
{
  if (mapped != (uint1 *)0)
    throw LowlevelError("Mach-O loadimage is already open");

  int fd = ::open(filename.c_str(), O_RDONLY);
  if (fd < 0) {
    string err = "Unable to open Mach-O image file: " + filename;
    throw LowlevelError(err);
  }
  struct stat st;
  if (fstat(fd, &st) != 0 || st.st_size <= (off_t)sizeof(struct mach_header_64)) {
    close(fd);
    throw LowlevelError("Not a valid Mach-O image: " + filename);
  }
  uintb total = (uintb)st.st_size;
  uint1 *base = (uint1 *)mmap(0, total, PROT_READ, MAP_PRIVATE, fd, 0);
  if (base == MAP_FAILED) {
    close(fd);
    throw LowlevelError("Unable to mmap Mach-O image: " + filename);
  }
  mapped_fd = fd;
  mapped = base;
  mapped_size = total;

  uint32_t magic;
  memcpy(&magic, base, sizeof(magic));
  if (magic == FAT_MAGIC || magic == FAT_CIGAM) {
    if (total < sizeof(struct fat_header))
      throw LowlevelError("Truncated fat Mach-O header: " + filename);
    const struct fat_header *fh = (const struct fat_header *)base;
    uint32_t nfat = (magic == FAT_CIGAM) ? OSSwapInt32(fh->nfat_arch) : fh->nfat_arch;
    if (total < sizeof(struct fat_header) + (uintb)nfat * sizeof(struct fat_arch))
      throw LowlevelError("Truncated fat_arch table: " + filename);
    const struct fat_arch *arch = (const struct fat_arch *)(base + sizeof(struct fat_header));
    uintb slice_off = 0;
    uintb slice_size = 0;
    bool found = false;
    for (uint32_t i = 0; i < nfat; ++i) {
      uint32_t ct = (magic == FAT_CIGAM) ? OSSwapInt32(arch[i].cputype) : arch[i].cputype;
      uint32_t cs = (magic == FAT_CIGAM) ? OSSwapInt32(arch[i].cpusubtype) : arch[i].cpusubtype;
      if (ct == CPU_TYPE_ARM64) {
        slice_off = (magic == FAT_CIGAM) ? OSSwapInt32(arch[i].offset) : arch[i].offset;
        slice_size = (magic == FAT_CIGAM) ? OSSwapInt32(arch[i].size) : arch[i].size;
        cputype = CPU_TYPE_ARM64;
        cpusubtype = cs;
        found = true;
        break;
      }
    }
    if (!found || slice_off + slice_size > total)
      throw LowlevelError("Fat Mach-O has no usable arm64 slice: " + filename);
    mapped = base + slice_off;
    mapped_size = slice_size;
  }
  parseMachO();
}

void MachOLoadImage::parseMachO(void)
{
  if (mapped_size < sizeof(struct mach_header_64))
    throw LowlevelError("Truncated Mach-O header: " + filename);
  const struct mach_header_64 *hdr = (const struct mach_header_64 *)mapped;
  if (hdr->magic != MH_MAGIC_64)
    throw LowlevelError("Unsupported Mach-O magic (need little-endian 64-bit): " + filename);
  cputype = hdr->cputype;
  cpusubtype = hdr->cpusubtype;

  uintb cur = sizeof(struct mach_header_64);
  uintb cmds_end = cur + hdr->sizeofcmds;
  if (cmds_end > mapped_size)
    throw LowlevelError("Truncated Mach-O load commands: " + filename);

  const uint1 *symtab_strings = (const uint1 *)0;
  uintb symtab_strsize = 0;
  uint32_t symoff = 0, nsyms = 0;

  for (uint32_t i = 0; i < hdr->ncmds; ++i) {
    if (cur + sizeof(struct load_command) > cmds_end)
      throw LowlevelError("Corrupt Mach-O load command: " + filename);
    const struct load_command *lc = (const struct load_command *)(mapped + cur);
    if (lc->cmdsize < sizeof(struct load_command) || cur + lc->cmdsize > cmds_end)
      throw LowlevelError("Corrupt Mach-O load command size: " + filename);

    if (lc->cmd == LC_SEGMENT_64) {
      if (lc->cmdsize < sizeof(struct segment_command_64))
        throw LowlevelError("Corrupt LC_SEGMENT_64: " + filename);
      const struct segment_command_64 *sc = (const struct segment_command_64 *)(mapped + cur);
      Segment seg;
      seg.vmaddr = sc->vmaddr;
      seg.vmsize = sc->vmsize;
      seg.fileoff = sc->fileoff;
      seg.filesize = sc->filesize;
      seg.maxprot = sc->maxprot;
      seg.initprot = sc->initprot;
      segments.push_back(seg);

      if (lc->cmdsize < sizeof(struct segment_command_64) +
                        (uintb)sc->nsects * sizeof(struct section_64))
        throw LowlevelError("Corrupt section_64 table: " + filename);
      const struct section_64 *sects = (const struct section_64 *)(sc + 1);
      for (uint32_t j = 0; j < sc->nsects; ++j) {
        Section sec;
        sec.address = sects[j].addr;
        sec.size = sects[j].size;
        sec.flags = 0;
        if ((sects[j].flags & SECTION_TYPE) == S_ZEROFILL)
          sec.flags |= LoadImageSection::noload;
        if ((sects[j].flags & S_ATTR_PURE_INSTRUCTIONS) ||
            (sects[j].flags & S_ATTR_SOME_INSTRUCTIONS))
          sec.flags |= LoadImageSection::code;
        if ((sc->initprot & VM_PROT_WRITE) == 0)
          sec.flags |= LoadImageSection::readonly;
        sections.push_back(sec);
      }
    }
    else if (lc->cmd == LC_MAIN) {
      if (lc->cmdsize >= sizeof(struct entry_point_command)) {
        const struct entry_point_command *ep = (const struct entry_point_command *)(mapped + cur);
        uintb text_vm = 0;
        for (size_t s = 0; s < segments.size(); ++s) {
          if (segments[s].fileoff == 0 && segments[s].filesize != 0) {
            text_vm = segments[s].vmaddr;
            break;
          }
        }
        entryaddr = text_vm + ep->entryoff + vma_adjust;
      }
    }
    else if (lc->cmd == LC_SYMTAB) {
      if (lc->cmdsize < sizeof(struct symtab_command))
        throw LowlevelError("Corrupt LC_SYMTAB: " + filename);
      const struct symtab_command *st = (const struct symtab_command *)(mapped + cur);
      symoff = st->symoff;
      nsyms = st->nsyms;
      if ((uintb)st->stroff + st->strsize <= mapped_size) {
        symtab_strings = mapped + st->stroff;
        symtab_strsize = st->strsize;
      }
    }
    cur += lc->cmdsize;
  }

  if (entryaddr == 0 && !segments.empty())
    entryaddr = segments[0].vmaddr + vma_adjust;

  if (symtab_strings != (const uint1 *)0 &&
      (uintb)symoff + (uintb)nsyms * sizeof(struct nlist_64) <= mapped_size) {
    const struct nlist_64 *nl = (const struct nlist_64 *)(mapped + symoff);
    for (uint32_t i = 0; i < nsyms; ++i) {
      if ((nl[i].n_type & N_STAB) != 0 || (nl[i].n_type & N_TYPE) != N_SECT)
        continue;
      if (nl[i].n_sect == NO_SECT)
        continue;
      Symbol sym;
      sym.address = nl[i].n_value + vma_adjust;
      if (nl[i].n_un.n_strx < symtab_strsize) {
        const char *s = (const char *)(symtab_strings + nl[i].n_un.n_strx);
        uintb maxlen = symtab_strsize - nl[i].n_un.n_strx;
        sym.name = string(s, strnlen(s, maxlen));
      }
      else
        sym.name = "";
      if (!sym.name.empty())
        symbols.push_back(sym);
    }
  }
}

void MachOLoadImage::loadFill(uint1 *ptr,int4 size,const Address &addr)
{
  uintb curaddr = addr.getOffset();
  uintb offset = 0;
  if (curaddr >= vma_adjust)
    curaddr -= vma_adjust;
  else
    curaddr = 0;

  while (size > 0) {
    const Segment *found = (const Segment *)0;
    for (size_t i = 0; i < segments.size(); ++i) {
      const Segment &seg = segments[i];
      if (curaddr >= seg.vmaddr && curaddr < seg.vmaddr + seg.vmsize) {
        found = &seg;
        break;
      }
    }
    if (found == (const Segment *)0) {
      if (offset == 0)
        break;
      memset(ptr + offset, 0, size);
      return;
    }
    uintb rel = curaddr - found->vmaddr;
    uintb avail = found->vmsize - rel;
    uintb take = (uintb)size;
    if (take > avail)
      take = avail;
    uintb file_avail = (rel < found->filesize) ? (found->filesize - rel) : 0;
    uintb from_file = (take < file_avail) ? take : file_avail;
    if (from_file > 0 && found->fileoff + rel + from_file <= mapped_size)
      memcpy(ptr + offset, mapped + found->fileoff + rel, from_file);
    else
      from_file = 0;
    if (take > from_file)
      memset(ptr + offset + from_file, 0, take - from_file);
    offset += take;
    size -= (int4)take;
    curaddr += take;
  }
  if (size > 0) {
    ostringstream errmsg;
    errmsg << "Unable to load " << dec << size << " bytes at " << addr.getShortcut();
    addr.printRaw(errmsg);
    throw DataUnavailError(errmsg.str());
  }
}

string MachOLoadImage::getArchType(void) const
{
  if (cputype == CPU_TYPE_ARM64)
    return "AARCH64:LE:64:v8A:default";
  if (cputype == CPU_TYPE_ARM)
    return "ARM:LE:32:v8:default";
  return "unknown";
}

void MachOLoadImage::adjustVma(long adjust)
{
  vma_adjust += (uintb)adjust;
  for (size_t i = 0; i < sections.size(); ++i)
    sections[i].address += (uintb)adjust;
  for (size_t i = 0; i < symbols.size(); ++i)
    symbols[i].address += (uintb)adjust;
  entryaddr += (uintb)adjust;
}

void MachOLoadImage::openSymbols(void) const
{
  sym_index = 0;
}

void MachOLoadImage::closeSymbols(void) const
{
  sym_index = 0;
}

bool MachOLoadImage::getNextSymbol(LoadImageFunc &record) const
{
  while (sym_index < symbols.size()) {
    const Symbol &sym = symbols[sym_index++];
    if (sym.address == 0)
      continue;
    record.address = Address(spaceid, sym.address);
    record.name = sym.name;
    return true;
  }
  return false;
}

void MachOLoadImage::openSectionInfo(void) const
{
  sec_index = 0;
}

void MachOLoadImage::closeSectionInfo(void) const
{
  sec_index = 0;
}

bool MachOLoadImage::getNextSection(LoadImageSection &record) const
{
  if (sec_index >= sections.size())
    return false;
  const Section &sec = sections[sec_index++];
  record.address = Address(spaceid, sec.address + vma_adjust);
  record.size = sec.size;
  record.flags = sec.flags;
  return true;
}

} // End namespace ghidra
