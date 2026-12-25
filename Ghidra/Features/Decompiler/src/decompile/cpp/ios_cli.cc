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
/// \file ios_cli.cc
/// \brief Minimal iOS CLI driver for Ghidra's native decompiler (Mach-O, no BFD/Java)

#include <iostream>
#include <fstream>
#include <sstream>
#include <cstdlib>
#include "libdecomp.hh"
#include "ifacedecomp.hh"
#include "ifaceterm.hh"
#include "macho_arch.hh"

namespace ghidra {

using std::cin;
using std::cout;
using std::cerr;

class IfcLoadFile : public IfaceDecompCommand {
public:
  virtual void execute(istream &s);
};

class IfcAddpath : public IfaceDecompCommand {
public:
  virtual void execute(istream &s);
};

class IfcSave : public IfaceDecompCommand {
public:
  virtual void execute(istream &s);
};

class IfcRestore : public IfaceDecompCommand {
public:
  virtual void execute(istream &s);
};

/// \brief Select the Mach-O entry point as the current function
class IfcEntry : public IfaceDecompCommand {
public:
  virtual void execute(istream &s) {
    if (dcp->conf == (Architecture *)0)
      throw IfaceExecutionError("No image loaded");
    MachOLoadImage *ldr = dynamic_cast<MachOLoadImage *>(dcp->conf->loader);
    if (ldr == (MachOLoadImage *)0)
      throw IfaceExecutionError("Not a Mach-O image");
    uintb addr = ldr->getEntryPoint();
    Address offset(dcp->conf->getDefaultCodeSpace(), addr);
    string name;
    dcp->conf->nameFunction(offset, name);
    dcp->fd = dcp->conf->symboltab->getGlobalScope()->addFunction(offset, name)->getFunction();
    dcp->followFlow(*status->optr, 0);
    *status->optr << "Entry point: 0x" << std::hex << addr << std::dec << endl;
  }
};

static string savefile;

void IfcLoadFile::execute(istream &s)
{
  string filename,target;
  if (dcp->conf != (Architecture *)0)
    throw IfaceExecutionError("Load image already present");
  s >> filename;
  if (!s.eof()) {
    target = filename;
    s >> filename;
  }
  else
    target = "default";

  ArchitectureCapability *capa = ArchitectureCapability::findCapability(filename);
  if (capa == (ArchitectureCapability *)0)
    throw IfaceExecutionError("Unable to recognize imagefile " + filename);
  dcp->conf = capa->buildArchitecture(filename,target,status->optr);
  DocumentStorage store;
#ifdef CPUI_RULECOMPILE
  if (dcp->experimental_file.size() != 0) {
    *status->optr << "Trying to parse " << dcp->experimental_file << " for experimental rules" << endl;
    try {
      Element *root = store.openDocument(dcp->experimental_file)->getRoot();
      if (root->getName() == "experimental_rules")
        store.registerTag(root);
      else
        *status->optr << "Wrong tag type for experimental rules: " + root->getName() << endl;
    }
    catch(DecoderError &err) {
      *status->optr << err.explain << endl;
    }
  }
#endif
  string errmsg;
  bool iserror = false;
  try {
    dcp->conf->init(store);
  }
  catch(DecoderError &err) {
    errmsg = err.explain;
    iserror = true;
  }
  catch(LowlevelError &err) {
    errmsg = err.explain;
    iserror = true;
  }
  if (iserror) {
    *status->optr << errmsg << endl << "Could not create architecture" << endl;
    delete dcp->conf;
    dcp->conf = (Architecture *)0;
    return;
  }
  if (capa->getName() == "xml")
    dcp->conf->readLoaderSymbols("");
  *status->optr << filename << " successfully loaded: " << dcp->conf->getDescription() << endl;
}

void IfcAddpath::execute(istream &s)
{
  string newpath;
  s >> newpath;
  if (newpath.empty())
    throw IfaceParseError("Missing path name");
  SleighArchitecture::specpaths.addDir2Path(newpath);
}

void IfcSave::execute(istream &s)
{
  ofstream fs;
  s >> ws;
  if (!s.eof())
    s >> savefile;
  if (savefile.size() == 0)
    throw IfaceParseError("Missing savefile name");
  fs.open(savefile.c_str());
  if (!fs)
    throw IfaceExecutionError("Unable to open file: " + savefile);
  XmlEncode encoder(fs);
  dcp->conf->encode(encoder);
  fs.close();
}

void IfcRestore::execute(istream &s)
{
  s >> savefile;
  if (savefile.size() == 0)
    throw IfaceParseError("Missing file name");
  DocumentStorage store;
  Document *doc = store.openDocument(savefile);
  store.registerTag(doc->getRoot());
  dcp->clearArchitecture();
  ArchitectureCapability *capa = ArchitectureCapability::findCapability(doc);
  if (capa == (ArchitectureCapability *)0)
    throw IfaceExecutionError("Could not find savefile tag");
  dcp->conf = capa->buildArchitecture("","",status->optr);
  dcp->conf->restoreXml(store);
  *status->optr << savefile << " successfully loaded: " << dcp->conf->getDescription() << endl;
}

} // End namespace ghidra

int main(int argc,char **argv)
{
  using namespace ghidra;

  const char *initscript = (const char *)0;
  const char *commands = (const char *)0;
  vector<string> extrapaths;
  const char *sleighhome = (const char *)0;

  int4 i = 1;
  while (i < argc && argv[i][0] == '-') {
    switch (argv[i][1]) {
    case 'i':
      initscript = argv[++i];
      break;
    case 'c':
      commands = argv[++i];
      break;
    case 's':
      extrapaths.push_back(argv[++i]);
      break;
    case 'h':
      cout << "Usage: ghidra-decomp [-s specdir] [-i script] [-c command]\n"
           << "       ghidra-decomp [-s specdir]            (interactive console)\n"
           << "Examples:\n"
           << "  ghidra-decomp -c 'load file /path/to/bin; entry; decompile; print C; quit'\n"
           << "  ghidra-decomp -c 'load file /path/to/bin; load addr 0x100001234; decompile; print C; quit'\n"
           << "  ghidra-decomp -i /path/to/script.gdc\n";
      return 0;
    default:
      cerr << "Unknown option: " << argv[i] << endl;
      return 2;
    }
    ++i;
  }

  // Ensure the native Mach-O capability is registered before capabilities are sorted
  MachOArchitectureCapability::ensureRegistered();

  if (sleighhome == (const char *)0)
    sleighhome = getenv("SLEIGHHOME");
  startDecompilerLibrary(sleighhome,extrapaths);

  int4 retval = 2;
  {
    std::unique_ptr<IfaceStatus> status(new IfaceTerm("[decomp]> ",cin,cout));
    IfaceCapability::registerAllCommands(status.get());
    status->registerCom(new IfcLoadFile(),"load","file");
    status->registerCom(new IfcAddpath(),"addpath");
    status->registerCom(new IfcSave(),"save");
    status->registerCom(new IfcRestore(),"restore");
    status->registerCom(new IfcEntry(),"entry");

    istringstream cmdstream;
    if (commands != (const char *)0) {
      string script(commands);
      for (size_t p = 0; p < script.size(); ++p)
        if (script[p] == ';') script[p] = '\n';
      cmdstream.str(script + "\nquit\n");
      status->pushScript(&cmdstream,"ios> ");
    }
    else if (initscript != (const char *)0) {
      try {
        status->pushScript(initscript,"init> ");
      }
      catch(IfaceParseError &err) {
        *status->optr << err.explain << endl;
        status->done = true;
      }
    }
    if (!status->done)
      mainloop(status.get());
    retval = status->isInError() ? 1 : 0;
  }
  shutdownDecompilerLibrary();
  exit(retval);
}
