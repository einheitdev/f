/// @file test_policy_files.cc
/// @brief A policy directory, assembled as the compiler assembles it,
/// and an edit of the whole text put back into the files it came from.

#include "f/policy/files.h"

#include <unistd.h>

#include <filesystem>
#include <fstream>
#include <sstream>
#include <string>

#include <gtest/gtest.h>
#include <nlohmann/json.hpp>

namespace f::policy {
namespace {

using json = nlohmann::json;

auto Vectors() -> json {
  std::ifstream in(F_POLICYDIR_VECTORS);
  std::stringstream ss;
  ss << in.rdbuf();
  return json::parse(ss.str());
}

auto FilesOf(const json& j) -> PolicyFiles {
  PolicyFiles out;
  for (const auto& [name, text] : j.items()) {
    out.push_back({name, text.get<std::string>()});
  }
  return out;
}

auto AsJson(const PolicyFiles& files) -> json {
  json out = json::object();
  for (const auto& f : files) out[f.name] = f.text;
  return out;
}

// The vectors fwl's own test holds policydir.py to.
TEST(PolicyFiles, AssemblesAsTheCompilerDoes) {
  for (const auto& c : Vectors()["assemble"]) {
    const auto name = c["name"].get<std::string>();
    const auto got = Assemble(FilesOf(c["files"]));
    ASSERT_TRUE(got) << name << ": " << got.error();
    EXPECT_EQ(got->text, c["text"].get<std::string>()) << name;
    json segments = json::array();
    for (const auto& s : got->segments) {
      segments.push_back({s.name, s.first_line, s.lines, s.file_line});
    }
    EXPECT_EQ(segments, c["segments"]) << name;
    std::vector<std::string> order;
    for (const auto& f : *OrderFiles(FilesOf(c["files"]))) {
      order.push_back(f.name);
    }
    EXPECT_EQ(json(order), c["order"]) << name;
  }
}

TEST(PolicyFiles, RefusesWhatTheCompilerRefuses) {
  for (const auto& c : Vectors()["refuse"]) {
    const auto name = c["name"].get<std::string>();
    const auto got = Assemble(FilesOf(c["files"]));
    ASSERT_FALSE(got) << name;
    auto lower = got.error();
    for (auto& ch : lower) ch = static_cast<char>(std::tolower(ch));
    auto word = c["word"].get<std::string>();
    for (auto& ch : word) ch = static_cast<char>(std::tolower(ch));
    EXPECT_NE(lower.find(word), std::string::npos)
        << name << ": " << got.error();
    // Named in its file, at its line.
    if (c.contains("line")) {
      const auto at = std::format("{}:{}:", c["file"].get<std::string>(),
                                  c["line"].get<int>());
      EXPECT_TRUE(got.error().starts_with(at)) << name << ": " << got.error();
    } else if (c.contains("file")) {
      EXPECT_NE(got.error().find(c["file"].get<std::string>()),
                std::string::npos)
          << name << ": " << got.error();
    }
  }
}

TEST(PolicyFiles, SplitsWhereTheCompilerSplits) {
  for (const auto& c : Vectors()["split"]) {
    const auto name = c["name"].get<std::string>();
    const auto got = SplitPolicy(c["text"].get<std::string>());
    ASSERT_TRUE(got) << name << ": " << got.error();
    EXPECT_EQ(AsJson(*got), c["files"]) << name;
  }
}

// The same rules as fwl's `path_error` (test_policydir.py).
TEST(PolicyFiles, FileNamesAreWhatThePathRulesTake) {
  for (const char* yes :
       {"main.fw", "zones/wan.fw", "zones/_a1.fw", "rules.fw", "a.fw",
        "servers/Web-1.v2.fw", "_x/y_.fw", "zones/1wan.fw",
        "a/b/c/d/e/f/g/h.fw"}) {
    EXPECT_TRUE(IsPolicyFileName(yes)) << yes;
  }
  for (const char* no :
       {"", "zones/.fw", "zones/wan.pkt", "zones/../main.fw", ".fw",
        "/etc/f/main.fw", "zones/wan.fw/", "../main.fw", "main.fw.bak",
        "a", ".a.fw", "-a.fw", "./a.fw", "a//b.fw", "a b.fw", "a\\b.fw",
        "a\n.fw", "a/b/c/d/e/f/g/h/i.fw"}) {
    EXPECT_FALSE(IsPolicyFileName(no)) << no;
  }
  EXPECT_FALSE(IsPolicyFileName("zones/" + std::string(65, 'a') + ".fw"));
  EXPECT_FALSE(IsPolicyFileName(std::string(250, 'a') + "/b.fw"));
  EXPECT_NE(PathError("/a.fw").find("absolute"), std::string::npos);
  EXPECT_NE(PathError("a/../b.fw").find("`..`"), std::string::npos);
  EXPECT_EQ(ZoneOfFile("zones/lan.fw"), "lan");
  EXPECT_EQ(ZoneOfFile("main.fw"), "");
  EXPECT_EQ(ZoneFileName("dmz"), "zones/dmz.fw");
}

TEST(PolicyFiles, LocateAndLineOfAreEachOthersInverse) {
  const auto a = Assemble({{"main.fw", "zone wan = [eth0]\n\n"},
                           {"zones/wan.fw", "@xdp(wan)\ndefault drop\n"}});
  ASSERT_TRUE(a);
  EXPECT_EQ(a->Locate(3), (std::pair<std::string, int>{"zones/wan.fw", 1}));
  EXPECT_EQ(a->Locate(2), (std::pair<std::string, int>{"main.fw", 2}));
  EXPECT_EQ(a->LineOf("zones/wan.fw", 2), 4);
  EXPECT_EQ(a->LineOf("zones/lan.fw", 1), 0);
}

constexpr const char* kMain =
    "zone wan = [eth0]\n"
    "zone lan = [eth1]\n"
    "# the end of main\n";
constexpr const char* kWan =
    "@xdp(wan)\n"
    "allow if pkt.proto == tcp and pkt.dst_port == 22\n"
    "default drop\n";
constexpr const char* kLan =
    "# the inside\n"
    "@xdp(lan)\n"
    "allow if pkt.proto == udp and pkt.dst_port == 53\n"
    "default drop\n";

auto Dir() -> PolicyFiles {
  return {{"main.fw", kMain}, {"zones/wan.fw", kWan}, {"zones/lan.fw", kLan}};
}

auto Text() -> std::string { return Assemble(Dir())->text; }

// What the default rule would move (the comment at the end of main.fw
// directly above wan's block) stays where it was: an edit elsewhere
// leaves every other file as it is.
TEST(MapEdit, AnEditInOneZoneChangesThatFileAlone) {
  auto text = Text();
  const std::string from = "allow if pkt.proto == udp and pkt.dst_port == 53\n";
  text.replace(text.find(from), from.size(),
               from + "allow if pkt.proto == icmp\n");
  const auto got = MapEdit(Dir(), text);
  ASSERT_TRUE(got) << got.error();
  EXPECT_EQ(ChangedFiles(Dir(), *got),
            std::vector<std::string>{"zones/lan.fw"});
  EXPECT_EQ(*FileText(*got, "main.fw"), kMain);
  EXPECT_EQ(*FileText(*got, "zones/wan.fw"), kWan);
  EXPECT_NE(FileText(*got, "zones/lan.fw")->find("icmp"), std::string::npos);
}

TEST(MapEdit, ADeclarationGoesIntoMain) {
  auto text = Text();
  text.insert(0, "table t {\n  kind = ipv4\n  max = 8\n  ttl = 9\n}\n");
  const auto got = MapEdit(Dir(), text);
  ASSERT_TRUE(got) << got.error();
  EXPECT_EQ(ChangedFiles(Dir(), *got), std::vector<std::string>{"main.fw"});
}

TEST(MapEdit, ANewZoneGetsItsFileAndAGoneOneLosesIt) {
  auto text = Text();
  text.insert(text.find("# the end"), "zone dmz = [eth2]\n");
  text += "\n@xdp(dmz)\ndefault drop\n";
  const auto got = MapEdit(Dir(), text);
  ASSERT_TRUE(got) << got.error();
  EXPECT_EQ(ChangedFiles(Dir(), *got),
            (std::vector<std::string>{"main.fw", "zones/lan.fw",
                                      "zones/dmz.fw"}));
  // The empty line above the new block was lan's last: it stays there.
  EXPECT_EQ(*FileText(*got, "zones/dmz.fw"), "@xdp(dmz)\ndefault drop\n");
  EXPECT_EQ(*FileText(*got, "zones/lan.fw"), std::string(kLan) + "\n");
  // Taking it out again gives back the three files.
  const auto back = MapEdit(*got, Text());
  ASSERT_TRUE(back) << back.error();
  EXPECT_EQ(AsJson(*back), AsJson(Dir()));
}

TEST(MapEdit, RefusesWhatTheFilesCannotHold) {
  // lan's block above wan's: main.fw declares wan first.
  const std::string swapped =
      std::string(kMain) + kLan + kWan;
  const auto got = MapEdit(Dir(), swapped);
  ASSERT_FALSE(got);
  EXPECT_NE(got.error().find("order"), std::string::npos) << got.error();
  // A zone's blocks apart.
  const auto apart = MapEdit(
      {}, "endpoints p\nendpoints q\n@tc_ingress(p)\nallow\n"
          "@tc_ingress(q)\nallow\n@tc_egress(p)\nallow\n");
  ASSERT_FALSE(apart);
  EXPECT_NE(apart.error().find("not together"), std::string::npos);
}

TEST(PolicyFiles, ReadsADirectoryAndRefusesAStrayFile) {
  namespace fs = std::filesystem;
  const auto dir = fs::temp_directory_path() /
                   std::format("f-policy-files-{}", ::getpid());
  fs::remove_all(dir);
  fs::create_directories(dir / "zones");
  for (const auto& f : Dir()) {
    std::ofstream(dir / f.name) << f.text;
  }
  std::ofstream(dir / "zones" / ".lan.fw.swp") << "x";
  std::ofstream(dir / "README") << "notes";
  const auto read = ReadPolicyDir(dir.string());
  ASSERT_TRUE(read) << read.error();
  EXPECT_EQ(AsJson(*read), AsJson(Dir()));
  EXPECT_EQ((*read)[1].name, "zones/wan.fw");
  EXPECT_EQ(PolicyText(*read), Text());
  std::ofstream(dir / "old.fw") << "@xdp(x)\n";
  const auto stray = ReadPolicyDir(dir.string());
  ASSERT_FALSE(stray);
  EXPECT_NE(stray.error().find("old.fw is not compiled"), std::string::npos);
  fs::remove_all(dir);
}

// ---- the import form: files the owner names and orders ------------------

constexpr const char* kImportMain =
    "zone wan = [eth0]\n"
    "zone lan = [eth1]\n"
    "import \"office.fw\"  # the uplink\n"
    "# the inside\n"
    "import \"servers/web.fw\"\n";
constexpr const char* kOffice =
    "@xdp(wan)\n"
    "default drop\n";
constexpr const char* kWeb =
    "@xdp(lan)\n"
    "allow if pkt.proto == udp and pkt.dst_port == 53\n"
    "default drop\n";

auto Imported() -> PolicyFiles {
  return {{"main.fw", kImportMain},
          {"servers/web.fw", kWeb},
          {"office.fw", kOffice}};
}

TEST(Imports, ReplaceTheirLinesInTheOrderWritten) {
  const auto a = Assemble(Imported());
  ASSERT_TRUE(a) << a.error();
  EXPECT_TRUE(a->explicit_imports);
  EXPECT_EQ(a->text, std::string("zone wan = [eth0]\nzone lan = [eth1]\n") +
                         kOffice + "# the inside\n" + kWeb);
  EXPECT_EQ(a->Locate(3), (std::pair<std::string, int>{"office.fw", 1}));
  EXPECT_EQ(a->Locate(5), (std::pair<std::string, int>{"main.fw", 4}));
  EXPECT_EQ(a->Locate(6), (std::pair<std::string, int>{"servers/web.fw", 1}));
  EXPECT_EQ(a->LineOf("main.fw", 4), 5);
  EXPECT_EQ(a->LineOf("main.fw", 3), 0);
  EXPECT_EQ(a->LineOf("servers/web.fw", 2), 7);
  const auto ordered = OrderFiles(Imported());
  ASSERT_TRUE(ordered);
  EXPECT_EQ((*ordered)[1].name, "office.fw");
  EXPECT_EQ(FileOfZone(Imported(), "lan"), "servers/web.fw");
  EXPECT_EQ(FileOfZone(Imported(), "wan"), "office.fw");
  EXPECT_EQ(FileOfZone(Imported(), "dmz"), "");
  EXPECT_EQ(FileOfZone(Dir(), "lan"), "zones/lan.fw");
}

TEST(Imports, SplitWritesTheImportLines) {
  const auto got = SplitPolicy(Text());
  ASSERT_TRUE(got) << got.error();
  // The comment directly above wan's block goes with it, as in fwl.
  EXPECT_EQ(*FileText(*got, "main.fw"),
            "zone wan = [eth0]\nzone lan = [eth1]\n"
            "import \"zones/wan.fw\"\nimport \"zones/lan.fw\"\n");
  EXPECT_EQ(Assemble(*got)->text, Text());
}

TEST(Imports, TheOlderFormTakesItsImportsWithTheSameText) {
  const auto got = WithImports(Dir());
  ASSERT_TRUE(got) << got.error();
  EXPECT_TRUE(HasImports(*FileText(*got, "main.fw")));
  EXPECT_EQ(Assemble(*got)->text, Text());
  // Already in the form: as it is.
  EXPECT_EQ(AsJson(*WithImports(Imported())), AsJson(Imported()));
}

TEST(Imports, AddRenameAndRemoveKeepMainInStep) {
  const auto added = AddFile(Imported(), "dmz/new.fw");
  ASSERT_TRUE(added) << added.error();
  EXPECT_NE(FileText(*added, "dmz/new.fw"), nullptr);
  EXPECT_TRUE(FileText(*added, "main.fw")->ends_with(
      "import \"dmz/new.fw\"\n"));
  EXPECT_EQ(Assemble(*added)->text, Assemble(Imported())->text);
  EXPECT_FALSE(AddFile(Imported(), "office.fw"));
  EXPECT_FALSE(AddFile(Imported(), "../x.fw"));
  EXPECT_FALSE(AddFile(Imported(), "main.fw"));
  // The older form is taken to the import form first.
  const auto older = AddFile(Dir(), "tables.fw", "# none yet\n");
  ASSERT_TRUE(older) << older.error();
  EXPECT_EQ(*FileText(*older, "main.fw"),
            std::string(kMain) + "import \"zones/wan.fw\"\n"
                                 "import \"zones/lan.fw\"\n"
                                 "import \"tables.fw\"\n");

  const auto renamed = RenameFile(Imported(), "office.fw", "zones/wan.fw");
  ASSERT_TRUE(renamed) << renamed.error();
  EXPECT_EQ(FileText(*renamed, "office.fw"), nullptr);
  EXPECT_EQ(*FileText(*renamed, "zones/wan.fw"), kOffice);
  // The comment after the line stays.
  EXPECT_NE(FileText(*renamed, "main.fw")->find(
                "import \"zones/wan.fw\"  # the uplink\n"),
            std::string::npos);
  EXPECT_EQ(Assemble(*renamed)->text, Assemble(Imported())->text);
  EXPECT_FALSE(RenameFile(Imported(), "main.fw", "x.fw"));
  EXPECT_FALSE(RenameFile(Imported(), "office.fw", "servers/web.fw"));
  EXPECT_FALSE(RenameFile(Imported(), "nope.fw", "x.fw"));
  EXPECT_FALSE(RenameFile(Imported(), "office.fw", "x.txt"));

  const auto removed = RemoveFile(Imported(), "servers/web.fw");
  ASSERT_TRUE(removed) << removed.error();
  EXPECT_EQ(removed->size(), 2u);
  EXPECT_EQ(FileText(*removed, "main.fw")->find("servers/web.fw"),
            std::string::npos);
  EXPECT_FALSE(RemoveFile(Imported(), "main.fw"));
  // The older form loses the file alone.
  const auto zone_gone = RemoveFile(Dir(), "zones/lan.fw");
  ASSERT_TRUE(zone_gone) << zone_gone.error();
  EXPECT_EQ(*FileText(*zone_gone, "main.fw"), kMain);
}

TEST(Imports, AnEditGoesBackIntoTheFilesTheLinesCameFrom) {
  auto text = Assemble(Imported())->text;
  const std::string from = "default drop\n# the inside\n";
  text.replace(text.find(from), from.size(),
               "allow if pkt.proto == icmp\n" + from);
  const auto got = MapEdit(Imported(), text);
  ASSERT_TRUE(got) << got.error();
  EXPECT_EQ(ChangedFiles(Imported(), *got),
            std::vector<std::string>{"office.fw"});
  EXPECT_EQ(*FileText(*got, "main.fw"), kImportMain);
  // A line above the first import goes into main.fw.
  auto decl = Assemble(Imported())->text;
  decl.insert(0, "zone dmz = [eth2]\n");
  const auto in_main = MapEdit(Imported(), decl);
  ASSERT_TRUE(in_main) << in_main.error();
  EXPECT_EQ(ChangedFiles(Imported(), *in_main),
            std::vector<std::string>{"main.fw"});
}

TEST(Imports, ANewZoneAtAFilesEndGetsAFileOfItsOwn) {
  auto text = Assemble(Imported())->text;
  text.insert(0, "zone dmz = [eth2]\n");
  text += "# the dmz\n@xdp(dmz)\ndefault drop\n";
  const auto got = MapEdit(Imported(), text);
  ASSERT_TRUE(got) << got.error();
  EXPECT_EQ(*FileText(*got, "zones/dmz.fw"),
            "# the dmz\n@xdp(dmz)\ndefault drop\n");
  EXPECT_EQ(*FileText(*got, "servers/web.fw"), kWeb);
  EXPECT_TRUE(FileText(*got, "main.fw")->ends_with(
      "import \"servers/web.fw\"\nimport \"zones/dmz.fw\"\n"));
  // And out again: the file and its import go.
  const auto back = MapEdit(*got, Assemble(Imported())->text);
  ASSERT_TRUE(back) << back.error();
  EXPECT_EQ(AsJson(*back), AsJson(Imported()));
}

TEST(Imports, AnEmptyFileKeepsItsImport) {
  auto files = *AddFile(Imported(), "later.fw");
  auto text = Assemble(files)->text;
  text += "# more\n";
  const auto got = MapEdit(files, text);
  ASSERT_TRUE(got) << got.error();
  EXPECT_NE(FileText(*got, "later.fw"), nullptr);
  EXPECT_NE(FileText(*got, "main.fw")->find("import \"later.fw\""),
            std::string::npos);
  EXPECT_EQ(Assemble(*got)->text, text);
}

TEST(Imports, ReadsAnyNameAndRefusesALinkOut) {
  namespace fs = std::filesystem;
  const auto base = fs::temp_directory_path() /
                    std::format("f-policy-imports-{}", ::getpid());
  const auto dir = base / "policy";
  fs::remove_all(base);
  fs::create_directories(dir / "servers");
  for (const auto& f : Imported()) std::ofstream(dir / f.name) << f.text;
  std::ofstream(dir / "servers" / "notes.txt") << "x";
  const auto read = ReadPolicyDir(dir.string());
  ASSERT_TRUE(read) << read.error();
  EXPECT_EQ(AsJson(*read), AsJson(Imported()));
  EXPECT_EQ((*read)[1].name, "office.fw");
  // A file main.fw does not import is refused.
  std::ofstream(dir / "servers" / "old.fw") << "@xdp(lan)\n";
  const auto stray = ReadPolicyDir(dir.string());
  ASSERT_FALSE(stray);
  EXPECT_NE(stray.error().find("servers/old.fw is not compiled"),
            std::string::npos)
      << stray.error();
  fs::remove(dir / "servers" / "old.fw");
  // A link out of the directory is refused; one within it is a file.
  std::ofstream(base / "far.fw") << kOffice;
  fs::remove(dir / "office.fw");
  fs::create_symlink(base / "far.fw", dir / "office.fw");
  const auto out = ReadPolicyDir(dir.string());
  ASSERT_FALSE(out);
  EXPECT_NE(out.error().find("link out of the policy directory"),
            std::string::npos)
      << out.error();
  fs::remove(dir / "office.fw");
  std::ofstream(dir / "servers" / "office.txt") << kOffice;
  fs::create_symlink(dir / "servers" / "office.txt", dir / "office.fw");
  const auto in = ReadPolicyDir(dir.string());
  ASSERT_TRUE(in) << in.error();
  EXPECT_EQ(*FileText(*in, "office.fw"), kOffice);
  fs::create_directories(base / "elsewhere");
  fs::create_directory_symlink(base / "elsewhere", dir / "far");
  const auto far = ReadPolicyDir(dir.string());
  ASSERT_FALSE(far);
  EXPECT_NE(far.error().find("far is a link out"), std::string::npos)
      << far.error();
  // A name a policy file cannot have is refused, not left out.
  fs::remove(dir / "far");
  std::ofstream(dir / "servers" / ".web.fw") << "x\n";
  const auto hidden = ReadPolicyDir(dir.string());
  ASSERT_FALSE(hidden);
  EXPECT_NE(hidden.error().find("servers/.web.fw is not compiled"),
            std::string::npos)
      << hidden.error();
  fs::remove_all(base);
}

}  // namespace
}  // namespace f::policy
