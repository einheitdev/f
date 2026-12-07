/// @file test_ui_policy_tables.cc
/// @brief Table declarations as candidate edits, and pasted entries.

#include <string>
#include <vector>

#include <gtest/gtest.h>
#include <nlohmann/json.hpp>

#include "adapters/fw/policy_tables.h"

namespace einheit::adapters::fw {
namespace {

using json = nlohmann::json;

const std::vector<std::string> kKinds = {"cidr4", "cidr6", "ipv4", "ipv6",
                                         "ident", "port"};

constexpr const char* kPolicy =
    "# A gateway.\n"
    "\n"
    "# Sources that touched telnet.\n"
    "table banned {\n"
    "  kind = ipv4\n"
    "  max = 65536\n"
    "  ttl = 600\n"
    "}\n"
    "\n"
    "# The uplink.\n"
    "zone wan = [eth0]\n"
    "zone lan = [lan0]\n"
    "\n"
    "# What the uplink may reach.\n"
    "@xdp(wan)\n"
    "drop if pkt.src_ip in banned\n"
    "remember pkt.src_ip in banned if pkt.proto == tcp and pkt.dst_port == "
    "23\n"
    "default drop\n"
    "\n"
    "@xdp(lan)\n"
    "allow if pkt.proto == icmp\n"
    "default drop\n";

auto Fed(const std::string& name) -> TableDecl {
  TableDecl d;
  d.name = name;
  d.kind = "cidr4";
  d.max = "1024";
  d.source = "/etc/f/tables/" + name + ".txt";
  d.writable = true;
  return d;
}

TEST(ReadTables, ReadsWhatIsDeclaredAndWhereItIs) {
  const std::string doc =
      std::string("table one { kind = ipv4 max = 10 ttl = 60 }  # short\n"
                  "table two = one\n"
                  "table svc {\n  kind = service\n  max = 8\n"
                  "  source = \"/etc/f/svc # 1.txt\"\n  backends = be\n}\n") +
      kPolicy;
  const auto t = ReadTables(doc);
  ASSERT_EQ(t.size(), 4U);
  EXPECT_EQ(t[0].name, "one");
  EXPECT_EQ(t[0].kind, "ipv4");
  EXPECT_EQ(t[0].ttl, "60");
  EXPECT_EQ(t[0].lines, 1);
  EXPECT_TRUE(t[0].simple);
  EXPECT_EQ(t[1].alias_of, "one");
  // A `#` in a quoted path is part of the path; an attribute the form
  // does not hold makes the table one the form cannot hold whole.
  EXPECT_EQ(t[2].source, "/etc/f/svc # 1.txt");
  EXPECT_FALSE(t[2].simple);
  EXPECT_EQ(t[2].line, 3);
  EXPECT_EQ(t[2].lines, 6);
  EXPECT_EQ(t[3].name, "banned");
  EXPECT_EQ(t[3].max, "65536");
  EXPECT_EQ(t[3].line, 12);
  EXPECT_EQ(t[3].lines, 5);
  // The word in a rule is not a declaration.
  EXPECT_TRUE(ReadTables("zone wan = [eth0]\n@xdp(wan)\n"
                         "count table_hits\ndefault drop\n")
                  .empty());
}

TEST(AddTable, GoesAfterTheLastTableAndBeforeTheFirstBlock) {
  const auto e = AddTable(kPolicy, Fed("blocked"), kKinds);
  ASSERT_TRUE(e.has_value()) << e.error();
  EXPECT_NE(e->document.find(
                "  ttl = 600\n"
                "}\n"
                "\n"
                "table blocked {\n"
                "  kind = cidr4\n"
                "  max = 1024\n"
                "  source = \"/etc/f/tables/blocked.txt\"\n"
                "  writable = true\n"
                "}\n"
                "\n"
                "# The uplink.\n"
                "zone wan = [eth0]\n"),
            std::string::npos)
      << e->document;
  EXPECT_EQ(e->summary, "declare table blocked: kind cidr4, max 1024, fed "
                        "from /etc/f/tables/blocked.txt");
  // Everything else is as it was, and it reads back as declared.
  EXPECT_TRUE(e->document.starts_with("# A gateway.\n\n# Sources that"));
  EXPECT_TRUE(e->document.ends_with("@xdp(lan)\nallow if pkt.proto == icmp\n"
                                    "default drop\n"));
  const auto t = ReadTables(e->document);
  ASSERT_EQ(t.size(), 2U);
  EXPECT_EQ(t[1].name, "blocked");
  EXPECT_TRUE(t[1].writable);
  EXPECT_LT(e->document.find("table blocked"), e->document.find("@xdp"));
}

TEST(AddTable, WithNoTableYetItGoesAboveTheFirstDeclarationAndItsComment) {
  const std::string doc =
      "# A gateway.\n\n# The uplink.\nzone wan = [eth0]\n\n@xdp(wan)\n"
      "default drop\n";
  TableDecl d;
  d.name = "seen";
  d.kind = "ipv4";
  d.max = "100";
  d.ttl = "30";
  const auto e = AddTable(doc, d, kKinds);
  ASSERT_TRUE(e.has_value()) << e.error();
  EXPECT_EQ(e->document,
            "# A gateway.\n\n"
            "table seen {\n  kind = ipv4\n  max = 100\n  ttl = 30\n}\n\n"
            "# The uplink.\nzone wan = [eth0]\n\n@xdp(wan)\ndefault drop\n");
  // A policy that is one block and nothing else.
  const auto bare = AddTable("@xdp\ndefault drop\n", d, kKinds);
  ASSERT_TRUE(bare.has_value());
  EXPECT_TRUE(bare->document.starts_with("table seen {"));
  EXPECT_TRUE(bare->document.ends_with("}\n\n@xdp\ndefault drop\n"));
}

TEST(AddTable, RefusesWhatTheCompilerWould) {
  auto refused = [](TableDecl d) {
    const auto e = AddTable(kPolicy, d, kKinds);
    return e.has_value() ? std::string() : e.error();
  };
  auto d = Fed("blocked");
  d.name = "banned";
  EXPECT_NE(refused(d).find("already declares"), std::string::npos);
  d = Fed("9lives");
  EXPECT_NE(refused(d).find("named with letters"), std::string::npos);
  d = Fed("x y");
  EXPECT_FALSE(refused(d).empty());
  d = Fed("blocked");
  d.kind = "mac";
  EXPECT_NE(refused(d).find("no table kind 'mac'"), std::string::npos);
  d = Fed("blocked");
  d.max = "0";
  EXPECT_NE(refused(d).find("max"), std::string::npos);
  d.max = "lots";
  EXPECT_NE(refused(d).find("max"), std::string::npos);
  d = Fed("blocked");
  d.ttl = "60";
  EXPECT_NE(refused(d).find("not both"), std::string::npos);
  d = Fed("blocked");
  d.source = "";
  d.writable = false;
  EXPECT_NE(refused(d).find("neither"), std::string::npos);
  d = Fed("blocked");
  d.source = "tables/blocked.txt";
  EXPECT_NE(refused(d).find("absolute path"), std::string::npos);
  // A path cannot close the string and carry FWL of its own.
  d.source = "/etc/f/x\" }\n@xdp(wan)\nallow\n";
  EXPECT_FALSE(refused(d).empty());
}

TEST(ReplaceTable, RewritesInPlaceKeepingCommentsAndWhatTheFormDoesNotHold) {
  TableDecl d;
  d.name = "banned";
  d.kind = "ipv4";
  d.max = "1000";
  d.ttl = "3600";
  const auto e = ReplaceTable(kPolicy, "banned", d, kKinds);
  ASSERT_TRUE(e.has_value()) << e.error();
  EXPECT_NE(e->document.find("# Sources that touched telnet.\n"
                             "table banned {\n  kind = ipv4\n  max = 1000\n"
                             "  ttl = 3600\n}\n\n# The uplink.\n"),
            std::string::npos)
      << e->document;
  EXPECT_EQ(e->summary, "change table banned: kind ipv4, max 1000, ttl 3600s");
  // The same values again are no edit.
  d.max = "65536";
  d.ttl = "600";
  const auto same = ReplaceTable(kPolicy, "banned", d, kKinds);
  ASSERT_TRUE(same.has_value());
  EXPECT_EQ(same->document, kPolicy);
  EXPECT_EQ(same->summary, "");
  // An attribute outside the form survives the form.
  const std::string valued =
      "table svc {\n  kind = ipv4\n  max = 8\n  ttl = 5\n  value = u32\n}"
      "  # numbered\nzone wan = [eth0]\n";
  d.name = "svc";
  d.max = "16";
  d.ttl = "5";
  const auto kept = ReplaceTable(valued, "svc", d, kKinds);
  ASSERT_TRUE(kept.has_value()) << kept.error();
  EXPECT_EQ(kept->document,
            "table svc {\n  kind = ipv4\n  max = 16\n  ttl = 5\n"
            "  value = u32\n}  # numbered\nzone wan = [eth0]\n");
  // No renaming, no unknown table, no alias.
  d.name = "other";
  EXPECT_FALSE(ReplaceTable(kPolicy, "banned", d, kKinds).has_value());
  EXPECT_FALSE(ReplaceTable(kPolicy, "nope", d, kKinds).has_value());
  EXPECT_FALSE(
      ReplaceTable("table a = b\n", "a", d, kKinds).has_value());
}

TEST(RemoveTable, IsRefusedWhileARuleNamesTheTableAndSaysWhich) {
  const auto refs = TableReferences(kPolicy, "banned");
  ASSERT_EQ(refs.size(), 2U);
  EXPECT_EQ(refs[0].zone, "wan");
  EXPECT_EQ(refs[0].block, "@xdp(wan)");
  EXPECT_EQ(refs[0].line, 16);
  EXPECT_EQ(refs[0].text, "drop if pkt.src_ip in banned");
  EXPECT_FALSE(refs[0].writes);
  EXPECT_TRUE(refs[1].writes);

  const auto refused = RemoveTable(kPolicy, "banned");
  ASSERT_FALSE(refused.has_value());
  EXPECT_NE(refused.error().find("line 16 in @xdp(wan): drop if pkt.src_ip "
                                 "in banned"),
            std::string::npos)
      << refused.error();
  EXPECT_NE(refused.error().find("line 17"), std::string::npos);

  // Once nothing names it, it goes, with its comment and one of the
  // empty lines around it.
  std::string doc = kPolicy;
  for (const char* line :
       {"drop if pkt.src_ip in banned\n",
        "remember pkt.src_ip in banned if pkt.proto == tcp and "
        "pkt.dst_port == 23\n"}) {
    doc.erase(doc.find(line), std::string(line).size());
  }
  const auto gone = RemoveTable(doc, "banned");
  ASSERT_TRUE(gone.has_value()) << gone.error();
  EXPECT_TRUE(gone->document.starts_with(
      "# A gateway.\n\n# The uplink.\nzone wan = [eth0]\n"));
  EXPECT_EQ(gone->summary, "delete table banned");
  EXPECT_FALSE(RemoveTable(doc, "nope").has_value());
}

TEST(TableReferences, AWordInACommentAPathOrALongerNameIsNotAReference) {
  const std::string doc =
      "table ban { kind = ipv4 max = 4 ttl = 9 }\n"
      "table banned { kind = ipv4 max = 4 source = \"/etc/f/ban\" }\n"
      "endpoints pods { services = ban }\n"
      "@tc_ingress(pods)\n"
      "# ban the rest\n"
      "drop if pkt.src_ip in banned  # not ban\n"
      "default drop\n";
  const auto refs = TableReferences(doc, "ban");
  ASSERT_EQ(refs.size(), 1U);
  // A declaration that names the table is a reference too.
  EXPECT_EQ(refs[0].line, 3);
  EXPECT_EQ(refs[0].zone, "");
  EXPECT_EQ(TableReferences(doc, "banned").size(), 1U);
  EXPECT_EQ(TableReferences(doc, "banned")[0].block, "@tc_ingress(pods)");
  EXPECT_TRUE(TableReferences(doc, "no such").empty());
}

TEST(Entries, AreValidatedByTheTablesKind) {
  auto ok = [](const char* kind, const char* text) {
    const auto e = NormaliseEntry(kind, text);
    return e.has_value() ? *e : "REFUSED: " + e.error();
  };
  EXPECT_EQ(ok("ipv4", " 192.0.2.7 "), "192.0.2.7");
  EXPECT_NE(ok("ipv4", "192.0.2.0/24").find("not prefixes"),
            std::string::npos);
  EXPECT_NE(ok("ipv4", "192.0.2.300").find("REFUSED"), std::string::npos);
  EXPECT_NE(ok("ipv4", "2001:db8::1").find("REFUSED"), std::string::npos);
  EXPECT_EQ(ok("ipv6", "2001:DB8:0:0::1"), "2001:db8::1");
  EXPECT_EQ(ok("cidr4", "198.51.100.0/24"), "198.51.100.0/24");
  // A bare address is the prefix of itself.
  EXPECT_EQ(ok("cidr4", "198.51.100.7"), "198.51.100.7/32");
  EXPECT_NE(ok("cidr4", "198.51.100.7/24").find("beyond the prefix"),
            std::string::npos);
  EXPECT_NE(ok("cidr4", "198.51.100.0/33").find("at most 32"),
            std::string::npos);
  EXPECT_NE(ok("cidr4", "198.51.100.0/x").find("REFUSED"), std::string::npos);
  EXPECT_EQ(ok("cidr6", "2001:db8::/32"), "2001:db8::/32");
  EXPECT_NE(ok("cidr6", "2001:db8::/129").find("at most 128"),
            std::string::npos);
  EXPECT_EQ(ok("port", "443"), "443");
  EXPECT_NE(ok("port", "0").find("REFUSED"), std::string::npos);
  EXPECT_NE(ok("port", "65536").find("REFUSED"), std::string::npos);
  EXPECT_NE(ok("port", "http").find("REFUSED"), std::string::npos);
  EXPECT_EQ(ok("ident", "0x10"), "16");
  EXPECT_NE(ok("ident", "4294967296").find("REFUSED"), std::string::npos);
  // A kind with a shape of its own is fd's to judge.
  EXPECT_EQ(ok("service", "10.0.0.1:80/tcp=3"), "10.0.0.1:80/tcp=3");
  EXPECT_NE(ok("ipv4", "").find("REFUSED"), std::string::npos);
}

TEST(Entries, APastedListIsCountedLineByLine) {
  const auto r = ParseEntries("cidr4",
                              "# office\n"
                              "203.0.113.0/24\n"
                              "\n"
                              "198.51.100.7   # one host\n"
                              "not-an-address\n"
                              "203.0.113.0/24\n"
                              "10.0.0.1/8\n");
  EXPECT_EQ(r["accepted"],
            json::array({"203.0.113.0/24", "198.51.100.7/32"}));
  ASSERT_EQ(r["refused"].size(), 3U);
  EXPECT_EQ(r["refused"][0]["line"], 5);
  EXPECT_EQ(r["refused"][0]["text"], "not-an-address");
  EXPECT_EQ(r["refused"][1]["line"], 6);
  EXPECT_EQ(r["refused"][1]["why"], "listed twice");
  EXPECT_EQ(r["refused"][2]["line"], 7);
  EXPECT_TRUE(ParseEntries("ipv4", "")["accepted"].empty());
}

TEST(Entries, EveryKindSaysWhatAnEntryOfItLooksLike) {
  EXPECT_EQ(HintForKind("cidr4").example, "203.0.113.0/24");
  EXPECT_NE(HintForKind("cidr4").words.find("or a single address"),
            std::string::npos);
  EXPECT_EQ(HintForKind("port").example, "8443");
  EXPECT_NE(HintForKind("ipv6").words.find("IPv6"), std::string::npos);
  // A kind with a shape of its own gets words, and no invented example.
  EXPECT_TRUE(HintForKind("service").example.empty());
  EXPECT_NE(HintForKind("service").words.find("service"),
            std::string::npos);
  // What it calls an example is one.
  for (const char* kind : {"ipv4", "ipv6", "cidr4", "cidr6", "port",
                           "ident"}) {
    EXPECT_TRUE(NormaliseEntry(kind, HintForKind(kind).example).has_value())
        << kind;
  }
}

TEST(EntriesAccess, AWritableLoadedTableIsWrittenAndSaysNothingMore) {
  EntryFacts f{.may_change = true, .may_declare = true, .fd_up = true,
               .loaded = true, .declared = true, .simple = true,
               .learned = false, .run_writable = true,
               .cand_writable = true, .dirty = false,
               .source = "/etc/f/tables/b.txt"};
  const auto a = EntriesAccess(f);
  EXPECT_TRUE(a.can_write);
  EXPECT_TRUE(a.can_reload);
  EXPECT_FALSE(a.can_forget);
  EXPECT_TRUE(a.why.empty());
  EXPECT_TRUE(a.step.empty());
}

TEST(EntriesAccess, ATableThatCannotBeWrittenSaysWhyAndOffersTheStep) {
  const EntryFacts writable{
      .may_change = true, .may_declare = true, .fd_up = true,
      .loaded = true, .declared = true, .simple = true, .learned = false,
      .run_writable = true, .cand_writable = true, .dirty = false,
      .source = "/etc/f/tables/b.txt"};

  // Only in the candidate: apply it.
  auto f = writable;
  f.loaded = false;
  f.run_writable = false;
  f.dirty = true;
  auto a = EntriesAccess(f);
  EXPECT_FALSE(a.can_write);
  EXPECT_EQ(a.step, "review");
  EXPECT_NE(a.why.find("not on the box yet"), std::string::npos);

  // Fed from a file and not writable: declare it writable.
  f = writable;
  f.run_writable = false;
  f.cand_writable = false;
  a = EntriesAccess(f);
  EXPECT_FALSE(a.can_write);
  EXPECT_TRUE(a.can_reload);
  EXPECT_EQ(a.step, "writable");
  EXPECT_NE(a.why.find("/etc/f/tables/b.txt"), std::string::npos);
  EXPECT_NE(a.why.find("writable = true"), std::string::npos);
  // A declaration the form does not hold whole is the editor's.
  f.simple = false;
  EXPECT_TRUE(EntriesAccess(f).step.empty());

  // Made writable in the candidate, not applied yet: apply it.
  f = writable;
  f.run_writable = false;
  f.dirty = true;
  a = EntriesAccess(f);
  EXPECT_EQ(a.step, "review");
  EXPECT_NE(a.why.find("Your candidate makes this table writable"),
            std::string::npos);

  // Written by rules: entries are forgotten, and a list kept by hand
  // is a table of its own.
  f = writable;
  f.learned = true;
  f.run_writable = false;
  a = EntriesAccess(f);
  EXPECT_FALSE(a.can_write);
  EXPECT_TRUE(a.can_forget);
  EXPECT_FALSE(a.can_reload);
  EXPECT_EQ(a.step, "new");
  EXPECT_NE(a.why.find("remember"), std::string::npos);

  // A viewer is told it is the role, and offered nothing.
  f = writable;
  f.may_change = false;
  f.may_declare = false;
  a = EntriesAccess(f);
  EXPECT_FALSE(a.can_write);
  EXPECT_TRUE(a.step.empty());
  EXPECT_NE(a.why.find("Your role"), std::string::npos);

  // fd gone is not a fault of the table.
  f = writable;
  f.fd_up = false;
  a = EntriesAccess(f);
  EXPECT_FALSE(a.can_write);
  EXPECT_FALSE(a.can_reload);
  EXPECT_NE(a.why.find("fd is not answering"), std::string::npos);
}

TEST(TableFromForm, TakesTheFormsFieldsAndNothingElse) {
  const auto d = TableFromForm({{"name", " blocked "},
                                {"kind", "cidr4"},
                                {"max", 1024},
                                {"ttl", ""},
                                {"source", "/etc/f/tables/blocked.txt"},
                                {"writable", "true"},
                                {"attrs", "value = u32"}});
  EXPECT_EQ(d.name, "blocked");
  EXPECT_EQ(d.max, "1024");
  EXPECT_TRUE(d.writable);
  EXPECT_TRUE(d.attrs.empty());
  EXPECT_EQ(TableRefusal(d, kKinds), "");
  EXPECT_EQ(RenderTable(d),
            "table blocked {\n  kind = cidr4\n  max = 1024\n"
            "  source = \"/etc/f/tables/blocked.txt\"\n  writable = true\n}");
}

}  // namespace
}  // namespace einheit::adapters::fw
