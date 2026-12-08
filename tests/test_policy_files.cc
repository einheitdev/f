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
      segments.push_back({s.name, s.first_line, s.lines});
    }
    EXPECT_EQ(segments, c["segments"]) << name;
    std::vector<std::string> order;
    for (const auto& s : got->segments) order.push_back(s.name);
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

TEST(PolicyFiles, FileNamesAreMainAndZoneFilesOnly) {
  EXPECT_TRUE(IsPolicyFileName("main.fw"));
  EXPECT_TRUE(IsPolicyFileName("zones/wan.fw"));
  EXPECT_TRUE(IsPolicyFileName("zones/_a1.fw"));
  for (const char* no :
       {"", "rules.fw", "zones/.fw", "zones/Wan.fw", "zones/wan.pkt",
        "zones/../main.fw", "zones/a/b.fw", "/etc/f/main.fw",
        "zones/wan.fw/", "../main.fw", "zones/1wan.fw", "main.fw.bak"}) {
    EXPECT_FALSE(IsPolicyFileName(no)) << no;
  }
  EXPECT_FALSE(IsPolicyFileName("zones/" + std::string(65, 'a') + ".fw"));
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

}  // namespace
}  // namespace f::policy
