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
/// \file loadimage_macho.hh
/// \brief Native Mach-O load image for the iOS CLI decompiler (no GNU BFD dependency)

#ifndef __LOADIMAGE_MACHO_HH__
#define __LOADIMAGE_MACHO_HH__

#include "loadimage.hh"
#include <vector>

namespace ghidra {

/// \brief A Mach-O (thin or fat arm64) load image backed by mmap
///
/// Replaces LoadImageBfd on iOS, where GNU BFD is unavailable.  Segment
/// vmaddr/fileoff translation, LC_SYMTAB function symbols and section
/// information are provided directly from the Mach-O load commands.
class MachOLoadImage : public LoadImage {
public:
  struct Segment {
    uintb vmaddr;
    uintb vmsize;
    uintb fileoff;
    uintb filesize;
    uint4 maxprot;
    uint4 initprot;
  };
  struct Section {
    uintb address;
    uintb size;
    uint4 flags;
  };
  struct Symbol {
    uintb address;
    string name;
  };
private:
  uint1 *mapped;              ///< mmap base of the Mach-O slice
  uintb mapped_size;          ///< size of the mapping
  int mapped_fd;              ///< file descriptor (-1 if closed)
  uintb vma_adjust;           ///< optional global VM adjustment
  AddrSpace *spaceid;         ///< default code address space
  uint4 cputype;              ///< Mach-O CPU_TYPE_*
  uint4 cpusubtype;           ///< Mach-O CPU_SUBTYPE_*
  uintb entryaddr;            ///< entry point (from LC_MAIN or __TEXT + __TEXT:__text)
  vector<Segment> segments;   ///< LC_SEGMENT_64 records
  vector<Section> sections;   ///< section records
  vector<Symbol> symbols;     ///< N_FUN symbol records
  mutable uint4 sym_index;    ///< iteration cursor for getNextSymbol
  mutable uint4 sec_index;    ///< iteration cursor for getNextSection

  void parseMachO(void);
public:
  MachOLoadImage(const string &f);
  virtual ~MachOLoadImage(void);
  void open(void);
  void attachToSpace(AddrSpace *id) { spaceid = id; }
  virtual void loadFill(uint1 *ptr,int4 size,const Address &addr);
  virtual string getArchType(void) const;
  virtual void adjustVma(long adjust);
  virtual void openSymbols(void) const;
  virtual void closeSymbols(void) const;
  virtual bool getNextSymbol(LoadImageFunc &record) const;
  virtual void openSectionInfo(void) const;
  virtual void closeSectionInfo(void) const;
  virtual bool getNextSection(LoadImageSection &record) const;
  uintb getEntryPoint(void) const { return entryaddr; }
};

} // End namespace ghidra

#endif
