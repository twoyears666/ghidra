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
/// \file macho_arch.hh
/// \brief Architecture capability for native Mach-O binaries on iOS

#ifndef __MACHO_ARCH_HH__
#define __MACHO_ARCH_HH__

#include "sleigh_arch.hh"
#include "loadimage_macho.hh"

namespace ghidra {

extern ElementId ELEM_MACHO_SAVEFILE;	///< Marshaling element \<macho_savefile>

class MachOArchitectureCapability : public ArchitectureCapability {
  static MachOArchitectureCapability machoArchitectureCapability;
  MachOArchitectureCapability(void);
  MachOArchitectureCapability(const MachOArchitectureCapability &op2);
  MachOArchitectureCapability &operator=(const MachOArchitectureCapability &op2);
public:
  static void ensureRegistered(void);
  virtual ~MachOArchitectureCapability(void);
  virtual Architecture *buildArchitecture(const string &filename,const string &target,ostream *estream);
  virtual bool isFileMatch(const string &filename) const;
  virtual bool isXmlMatch(Document *doc) const;
};

class MachOArchitecture : public SleighArchitecture {
  long adjustvma;
  virtual void buildLoader(DocumentStorage &store);
  virtual void resolveArchitecture(void);
  virtual void postSpecFile(void);
public:
  virtual void encode(Encoder &encoder) const;
  virtual void restoreXml(DocumentStorage &store);
  MachOArchitecture(const string &fname,const string &targ,ostream *estream);
  virtual ~MachOArchitecture(void) {}
};

} // End namespace ghidra

#endif
