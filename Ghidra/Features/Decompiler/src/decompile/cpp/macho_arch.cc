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

#include "macho_arch.hh"
#include <mach-o/loader.h>
#include <mach-o/fat.h>
#include <cstring>

namespace ghidra {

ElementId ELEM_MACHO_SAVEFILE = ElementId("macho_savefile",240);

MachOArchitectureCapability MachOArchitectureCapability::machoArchitectureCapability;

MachOArchitectureCapability::MachOArchitectureCapability(void)
{
  name = "macho";
}

MachOArchitectureCapability::~MachOArchitectureCapability(void)
{
  SleighArchitecture::shutdown();
}

void MachOArchitectureCapability::ensureRegistered(void)
{
  (void)&machoArchitectureCapability;
}

Architecture *MachOArchitectureCapability::buildArchitecture(const string &filename,
    const string &target,ostream *estream)
{
  return new MachOArchitecture(filename,target,estream);
}

bool MachOArchitectureCapability::isFileMatch(const string &filename) const
{
  ifstream s(filename.c_str(),ios::binary);
  if (!s)
    return false;
  uint32_t magic = 0;
  s.read((char *)&magic,sizeof(magic));
  if (!s)
    return false;
  return (magic == MH_MAGIC_64 || magic == FAT_MAGIC || magic == FAT_CIGAM);
}

bool MachOArchitectureCapability::isXmlMatch(Document *doc) const
{
  return (doc->getRoot()->getName() == "macho_savefile");
}

void MachOArchitecture::buildLoader(DocumentStorage &store)
{
  collectSpecFiles(*errorstream);
  std::unique_ptr<MachOLoadImage> ldr(new MachOLoadImage(getFilename()));
  ldr->open();
  if (adjustvma != 0)
    ldr->adjustVma(adjustvma);
  loader = ldr.release();
}

void MachOArchitecture::resolveArchitecture(void)
{
  if (getTarget().empty() || getTarget() == "default")
    archid = loader->getArchType();
  else
    archid = getTarget();
  SleighArchitecture::resolveArchitecture();
}

void MachOArchitecture::postSpecFile(void)
{
  Architecture::postSpecFile();
  ((MachOLoadImage *)loader)->attachToSpace(getDefaultCodeSpace());
}

MachOArchitecture::MachOArchitecture(const string &fname,const string &targ,ostream *estream)
  : SleighArchitecture(fname,targ,estream)
{
  adjustvma = 0;
}

void MachOArchitecture::encode(Encoder &encoder) const
{
  encoder.openElement(ELEM_MACHO_SAVEFILE);
  encodeHeader(encoder);
  encoder.writeUnsignedInteger(ATTRIB_ADJUSTVMA,adjustvma);
  types->encodeCoreTypes(encoder);
  SleighArchitecture::encode(encoder);
  encoder.closeElement(ELEM_MACHO_SAVEFILE);
}

void MachOArchitecture::restoreXml(DocumentStorage &store)
{
  const Element *el = store.getTag("macho_savefile");
  if (el == (const Element *)0)
    throw LowlevelError("Could not find macho_savefile tag");
  restoreXmlHeader(el);
  {
    istringstream s(el->getAttributeValue("adjustvma"));
    s.unsetf(ios::dec | ios::hex | ios::oct);
    s >> adjustvma;
  }
  const List &list(el->getChildren());
  List::const_iterator iter = list.begin();
  if (iter != list.end() && (*iter)->getName() == "coretypes") {
    store.registerTag(*iter);
    ++iter;
  }
  init(store);
  if (iter != list.end()) {
    store.registerTag(*iter);
    SleighArchitecture::restoreXml(store);
  }
}

} // End namespace ghidra
