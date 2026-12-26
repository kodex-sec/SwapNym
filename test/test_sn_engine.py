"""Tests for detection, replacement and the way back. All names are invented."""
import os
import random
import sqlite3
import stat
import subprocess
import sys
import tempfile
import unittest

ROOT = os.path.join(os.path.dirname(os.path.abspath(__file__)), "..")
sys.path.insert(0, os.path.join(ROOT, "swapnym"))

import sn_engine  # noqa: E402
import sn_inventory  # noqa: E402
import sn_store  # noqa: E402


class Base(unittest.TestCase):
    def setUp(self):
        self.s = sn_store.Store(":memory:")
        self.addCleanup(self.s.close)

    def mask(self, text):
        return sn_engine.mask(text, self.s)["text"]

    def back(self, text):
        return sn_engine.restore(text, self.s)["text"]

    def trip(self, text, *gone):
        out = self.mask(text)
        for g in gone:
            self.assertNotIn(g.lower(), out.lower())
        self.assertEqual(self.back(out), text)
        return out


class Names(Base):
    def test_same_value_same_name(self):
        self.s.add("host", "vienna-web1")
        a = self.mask("vienna-web1 up")
        self.assertEqual(a, "srv-001 up")
        self.assertEqual(self.mask("again vienna-web1"), "again srv-001")

    def test_longer_names_win_and_borders(self):
        for h in ("web1", "web10", "web1-old"):
            self.s.add("host", h)
        self.assertEqual(self.trip("web1 web10 web1-old web100"), "srv-001 srv-002 srv-003 web100")

    def test_short_name_and_fqdn_match(self):
        sn_engine.learn_name(self.s, "vienna-web1.corp.acme.example", "import")
        out = self.trip("vienna-web1 vienna-web1.corp.acme.example.", "vienna", "acme")
        self.assertEqual(out, "srv-001 srv-001.dom-01.example.")

    def test_upper_case_underscore_lvm(self):
        self.s.add("host", "graz-db1")
        self.assertEqual(self.trip("ADMINS_GRAZ-DB1 graz-db1_vg /dev/mapper/graz--db1--vg-root"),
                         "ADMINS_SRV-001 srv-001_vg /dev/mapper/srv--001--vg-root")

    def test_company_name_inside_other_words(self):
        self.s.add("org", "Acme")
        self.s.add("org", "XYZ")
        out = self.trip("AcmeRootCA.pem ACME_Coll myAcme2024 XYZRootCA /xyz/", "acme", "xyz")
        self.assertIn("Org001coRootCA.pem", out)

    def test_spelling_survives(self):
        self.s.add("org", "Acme GmbH")
        self.s.add("host", "tower")
        self.trip("Acme GmbH, ACME GMBH, acme gmbh, Tower TOWER tower", "acme", "tower")

    def test_overlong_name_is_cut_out(self):
        out = self.mask("x " + "a1." * 100 + "corp.local y")
        self.assertEqual(out, "x [REDACTED-NAME] y")

    def test_known_plain_name_everywhere(self):
        text = "tower.lab.local cat /etc/tower.conf TOWER www.lab.local www-data www\nDec 25 09:14:02 tower x"
        out = sn_engine.mask(text, self.s)
        self.assertEqual(out["text"], "srv-001.dom-01.example cat /etc/srv-001.conf SRV-001 "
                                      "srv-002.dom-01.example www-data www\nDec 25 09:14:02 srv-001 x")
        self.assertEqual(out["suggestions"], [])
        self.assertEqual(self.back(out["text"]), text)

    def test_plain_name_from_older_version(self):
        self.s.add("host", "swapnym", "auto", fqdn_only=True)
        self.s.add("host", "backup", "auto", fqdn_only=True)
        self.s.add("domain", "intern.acme.example")
        self.assertEqual(self.mask("swapnym.conf backup.intern.acme.example backup"),
                         "srv-001.conf srv-002.dom-01.example backup")

    def test_internal_names_without_list(self):
        out = self.trip("db7.lab.local printer.lab.local lab.local www.lab.local, www stays", "db7", "lab.local")
        self.assertIn("www stays", out)

    def test_subdomain_of_known_domain(self):
        self.s.add("domain", "acme.example")
        self.trip("a1.dmz.acme.example and dmz.acme.example and acme.example", "dmz", "acme")

    def test_restore_in_new_context(self):
        self.s.add("host", "graz-db1")
        self.assertEqual(self.back("Run `ssh srv-001`, then edit srv-001-data. srv-0011 and srv-002 are unknown."),
                         "Run `ssh graz-db1`, then edit graz-db1-data. srv-0011 and srv-002 are unknown.")

    def test_real_name_that_looks_like_a_pseudonym(self):
        self.s.add("host", "graz-db1")
        self.s.add("host", "srv-001")
        self.trip("graz-db1 srv-001 graz-db1")

    def test_collision_is_reported(self):
        self.s.add("host", "graz-db1")
        self.assertEqual(sn_engine.mask("srv-001 down", self.s)["collisions"], ["srv-001"])
        self.assertEqual(sn_engine.mask("graz-db1 down", self.s)["collisions"], [])

    def test_name_inside_overlapping_hits(self):
        self.s.add("host", "graz-db1")
        self.s.add("domain", "corp.acme.example")
        self.s.add("org", "Acme")
        self.trip("10.0.0.1_graz--db1_x.corp.acme.example.", "graz", "acme", "10.0.")

    def test_numbers_are_not_reused(self):
        self.s.add("host", "old1")
        self.s.delete(self.s.rows()[0]["id"])
        self.assertEqual(self.s.add("host", "new1")[0], "srv-002")


class OwnPseudonyms(Base):
    def own(self, kind, value, fake):
        return sn_engine.set_pseudonym(self.s, kind, value, fake)

    def test_new_name(self):
        self.assertEqual(self.own("host", "SRV1", "WebA"), ("srv1", "weba", None))
        out = self.trip("[root@srv1 ~]# ssh SRV1; Srv1-data srv10 srv1.corp.local", "srv1 ")
        self.assertEqual(out, "[root@weba ~]# ssh WEBA; Weba-data srv10 weba.dom-01.example")
        self.assertEqual(self.back("weba webapp weba_x"), "srv1 webapp srv1_x")
        self.assertEqual(sn_engine.mask("weba is new", self.s)["collisions"], ["weba"])

    def test_replaces_automatic_one(self):
        sn_engine.learn_name(self.s, "tower.corp.acme.example", "import")
        self.assertEqual(self.own("host", "tower", "db-main"), ("tower", "db-main", "srv-001"))
        self.assertEqual(self.trip("tower.corp.acme.example /var/tower.log"),
                         "db-main.dom-01.example /var/db-main.log")
        self.assertEqual(self.back("srv-001"), "srv-001")
        self.assertEqual(self.s.add("host", "tower"), ("db-main", False))
        self.assertEqual(self.own("host", "tower", "db-main")[2], None)

    def test_generic_word_everywhere_after_own_name(self):
        self.mask("backup.lab.local")                   # learned: only in front of the domain
        self.assertEqual(self.mask("backup.lab.local backup"), "srv-001.dom-01.example backup")
        self.own("host", "backup", "bk-host")
        self.assertEqual(self.mask("backup.lab.local backup"), "bk-host.dom-01.example bk-host")

    def test_company_inside_words(self):
        self.s.add("org", "Acme")
        self.own("org", "acme", "ContosoAG")
        self.assertEqual(self.trip("AcmeRootCA.pem acme ACME", "acme"), "ContosoAGRootCA.pem contosoag CONTOSOAG")

    def test_refused(self):
        self.s.add("host", "graz-db1")
        self.s.add("org", "Acme")
        self.own("host", "srv1", "weba")
        self.mask("ops@acme.example")                    # an e-mail row: fixed format
        for kind, value, fake, code in [
            ("host", "srv2", "srv2", "fake_real"), ("host", "srv2", "graz-db1-new", "fake_real"),
            ("host", "srv2", "my-acme", "fake_real"), ("host", "srv2", "srv1", "fake_real"),
            ("host", "srv2", "srv-007", "fake_auto"), ("org", "Bigco", "Org002co", "fake_auto"),
            ("host", "srv2", "WEBA", "fake_taken"), ("word", "x-ray", "Weba", "fake_taken"),
            ("host", "srv2", "a.b", "bad_host"), ("net", "10.1.2", "xy", "bad_kind"),
            ("word", "ops@acme.example", "x-ops", "bad_kind"),
        ]:
            with self.assertRaises(sn_store.StoreError, msg=fake) as c:
                self.own(kind, value, fake)
            self.assertEqual(c.exception.code, code, fake)
        self.assertIsNone(self.s.find("srv2"))


class Addresses(Base):
    def test_ip_keeps_subnet(self):
        out = self.trip("10.20.30.5 10.20.30.0/24 10.20.31.5 10.20.30.x.", "10.20.")
        self.assertEqual(out, "198.18.1.5 198.18.1.0/24 198.18.2.5 198.18.1.x.")
        # an address the AI derived from the subnet comes back correctly
        self.assertEqual(self.back("use 198.18.1.77"), "use 10.20.30.77")

    def test_ip_positions(self):
        self.trip("end 10.1.2.3. v10.1.2.4 x_10.1.2.5:22 [10.1.2.6] ip=10.1.2.7,", "10.1.2")

    def test_ip_in_cloud_names(self):
        self.assertEqual(self.trip("ip-10-20-30-11 10.20.30.11"), "ip-198-18-1-11 198.18.1.11")

    def test_harmless_addresses_stay(self):
        t = "127.0.0.1 0.0.0.0 255.255.255.0 224.0.0.1 ::1 5.14.0-427.13.1.el9 12:34:56 1.2.3.4.5"
        self.assertEqual(self.mask(t), t)

    def test_ip6_mac_mail(self):
        out = self.trip("fd12:3456:789a::17 52:54:00:ab:cd:ef 52-54-00-AB-CD-EF ops@acme.example",
                        "fd12", "ab:cd", "ab-cd", "acme")
        self.assertIn("mail-001@mail.example", out)

    def test_ssh_target_is_no_mail(self):
        self.s.add("domain", "corp.acme.example")
        self.assertEqual(self.trip("ssh root@db7.corp.acme.example"), "ssh root@srv-001.dom-01.example")

    def test_many_networks_are_unique(self):
        got = {self.s.add("net", "10.%d.%d" % (i // 256, i % 256))[0] for i in range(1500)}
        self.assertEqual(len(got), 1500)


class Secrets(Base):
    CASES = [
        "password=%s", "DB_PASSWORD: %s", "  - password: '%s'", '{"user": "x", "api_key": "%s"}',
        "export TOKEN=%s", "x secret=%s, next=1", "postgresql://app:%s@h1/db", "Authorization: Bearer %s",
        "mysql --password %s -h x", "bind_password = \"%s\"", "client_secret => %s", "ldap_default_authtok_password=%s",
        "Kennwort: %s", "$6$salt$%s", "snmp community: %s", "PASSWORD='%s'",
        "curl -u admin:%s https://h1/", "sshpass -p %s ssh h1", "sshpass -p%s ssh h1", "<bindPassword>%s</bindPassword>",
        "machine h1 login x password %s", "enable secret 5 %s", "CREATE USER a IDENTIFIED BY '%s'",
        "https://user:p@%s@h1/", "mount -o username=a,password=%s,vers=3",
    ]

    def test_removed_and_never_stored(self):
        with tempfile.TemporaryDirectory() as d:
            path = os.path.join(d, "x.db")
            s = sn_store.Store(path)
            for i, c in enumerate(self.CASES):
                value = "Zq7vR2mK9xT4bW8n%02dLp" % i
                out = sn_engine.mask(c % value, s)
                self.assertNotIn("Zq7vR2mK", out["text"], c)
                self.assertNotIn("Zq7vR2mK", str(out["suggestions"]), c)
                self.assertIn("[REDACTED-SECRET]", out["text"], c)
            s.close()
            with open(path, "rb") as f:
                self.assertNotIn(b"Zq7vR2mK", f.read())

    def test_blanks_in_config_lines(self):
        self.assertEqual(self.mask("password: correct horse battery\nuser: x"),
                         "password: [REDACTED-SECRET]\nuser: x")

    def test_pem(self):
        key = "a\n-----BEGIN OPENSSH PRIVATE KEY-----\nb3Bl\nAAAA\n-----END OPENSSH PRIVATE KEY-----\nb"
        self.assertEqual(self.mask(key), "a\n[REDACTED-SECRET]\nb")
        self.assertNotIn("b3Bl", self.mask(key[:60]))              # cut off while copying

    def test_known_name_in_secret(self):
        self.s.add("host", "graz-db1")
        self.assertEqual(self.mask("password=graz-db1!x"), "password=[REDACTED-SECRET]")

    def test_no_false_alarm(self):
        for t in ("Failed password for root", "PWD=/tmp", "password: {{ vault_pw }}", "PasswordAuthentication no", "password authentication failed", "secret key missing",
                  "password: ${DB_PW}"):
            self.assertEqual(self.mask(t), t)


class Suggestions(Base):
    def values(self, text):
        return {(x["kind"], x["value"]) for x in sn_engine.mask(text, self.s)["suggestions"]}

    def test_found(self):
        v = self.values("Dec 25 09:14:02 bigben sshd[1]: session opened for user j.huber by (uid=0)\n"
                        "[mia@tower ~]# cat /home/k.maier/x\nlinz-backup7 is down, see wiki.acme-it.at")
        for x in (("host", "bigben"), ("user", "j.huber"), ("host", "tower"), ("user", "mia"),
                  ("user", "k.maier"), ("host", "linz-backup7"), ("domain", "acme-it.at")):
            self.assertIn(x, v)

    def test_quiet_on_technical_words(self):
        self.assertEqual(self.values(
            "x86_64 sha256 el9 python3.11 sshd.service nginx.conf /etc/yum.repos.d/rocky.repo utf8 eth0 "
            "github.com docs.python.org error404 rhel9 debian12 ipv6 os.path.join(a) /home/root/"), set())

    def test_ignore(self):
        self.s.ignore("linz-backup7")
        self.assertEqual(self.values("linz-backup7 down"), set())


class Inventory(Base):
    def test_yaml(self):
        with open(os.path.join(ROOT, "demo", "inventory.yml")) as f:
            names, users = sn_inventory.parse(f.read())
        self.assertEqual(set(names), {"vienna-web1.corp.acme.example", "vienna-web2.corp.acme.example",
                                      "graz-db1", "bigben", "10.20.30.11", "10.20.30.12", "10.20.31.21"})
        self.assertEqual(users, ["svc.deploy"])

    def test_ini(self):
        names, _ = sn_inventory.parse("[web]\nweb[01:03] ansible_host=10.1.1.1\n[all:vars]\nx=1\n[a:children]\nweb\n")
        self.assertEqual(names, ["web01", "web02", "web03", "10.1.1.1"])

    def test_json_and_list(self):
        names, _ = sn_inventory.parse('{"_meta": {"hostvars": {"h1x": {"ansible_host": "10.9.9.9"}}}, "g": {"hosts": ["h2x"]}}')
        self.assertEqual(set(names), {"h1x", "h2x", "10.9.9.9"})
        self.assertEqual(sn_inventory.parse("h1x,10.1.2.3/24\n# c\nh2x\n")[0], ["h1x", "10.1.2.3", "h2x"])

    def test_load_twice(self):
        self.assertEqual(sn_inventory.load("aa1\naa2\n%%\n", self.s)["rejected"], ["%%"])
        self.assertEqual(sn_inventory.load("aa1\naa2\n", self.s)["new"], 0)


class RoundTrip(Base):
    def test_random(self):
        rnd = random.Random(99)
        hosts = ["web1", "graz-db1", "db-1", "db-1-old", "k3s-node", "a1"]
        for h in hosts:
            self.s.add("host", h)
        self.s.add("domain", "corp.acme.example")
        self.s.add("org", "Acme")
        self.s.add("user", "j.huber")
        bits = hosts + ["corp.acme.example", "x.corp.acme.example", "10.0.0.1", "10.0.1.0/24", "Acme", "ACME", "j.huber",
                        "fd00::12", "ops@acme.example", "GRAZ-DB1", "graz--db1", "text", "12"]
        for _ in range(5000):
            t = "".join(rnd.choice(bits) + rnd.choice([" ", "\n", ":", "/", "_", ", ", " = ", "'", ". "])
                        for _ in range(rnd.randint(1, 9)))
            if "fd00::12:" in t:                        # reads as one longer address
                continue
            out = sn_engine.mask(t, self.s)["text"]
            # host names have no case: ACME_x comes back as Acme_x
            self.assertEqual(self.back(out).lower(), t.lower(), out)
            for g in ("acme", "graz", "huber", "10.0."):
                self.assertNotIn(g, out.lower(), t)


class LastUse(Base):
    """The day a name was last replaced or restored, to find old entries."""

    def age(self, **days):
        # every row 200 days old, or what is given
        for real, d in dict({r["real"]: 200 for r in self.s.rows()}, **days).items():
            self.s.db.execute("UPDATE mapping SET used = ? WHERE real = ?", (sn_store.today() - d * sn_store.DAY, real))
        self.s.db.commit()

    def used(self):
        return {r["real"]: (sn_store.today() - r["used"]) // sn_store.DAY for r in self.s.rows()}

    def test_new_names_count_as_used_today(self):
        self.s.add("host", "graz-db1")
        r = self.s.rows()[0]
        self.assertEqual((r["used"], r["created"]), (sn_store.today(), sn_store.today()))
        self.assertEqual(r["used"] % sn_store.DAY, 0)                   # the day only

    def test_mask_and_restore_mark_what_they_used(self):
        for v in ("graz-db1", "linz-db2", "vienna-web1"):
            self.s.add("host", v)
        self.s.add("org", "acme")
        self.mask("10.20.30.11 ops@acme.example")                       # learned today
        self.age()
        out = self.mask("ssh graz-db1 ACME")
        self.assertEqual(self.used(), {"graz-db1": 0, "linz-db2": 200, "vienna-web1": 200, "acme": 0,
                                       "10.20.30": 200, "ops@acme.example": 200})
        self.age()
        self.mask("from 10.20.30.12 to ops@acme.example")               # addresses: found again
        self.back(out.replace("ssh", "on") + " and " + sn_engine.mask("vienna-web1", self.s)["text"])
        self.assertEqual(self.used(), {"graz-db1": 0, "linz-db2": 200, "vienna-web1": 0, "acme": 0,
                                       "10.20.30": 0, "ops@acme.example": 0})

    def test_restore_alone_marks(self):
        fake = self.s.add("host", "graz-db1")[0]
        self.age()
        self.back("on " + fake)
        self.assertEqual(self.used(), {"graz-db1": 0})

    def test_import_and_own_pseudonym_mark(self):
        self.s.add("host", "graz-db1")
        self.s.add("host", "linz-db2")
        self.age()
        sn_inventory.load("graz-db1\n", self.s)
        sn_engine.set_pseudonym(self.s, "host", "linz-db2", "db-b")
        self.assertEqual(self.used(), {"graz-db1": 0, "linz-db2": 0})

    def test_file_of_an_older_version(self):
        with tempfile.TemporaryDirectory() as d:
            p = os.path.join(d, "s.db")
            db = sqlite3.connect(p)
            db.executescript("""
                CREATE TABLE mapping (id INTEGER PRIMARY KEY, kind TEXT NOT NULL, real TEXT NOT NULL,
                    key TEXT NOT NULL UNIQUE, fake TEXT NOT NULL UNIQUE, source TEXT NOT NULL,
                    fqdn_only INTEGER NOT NULL DEFAULT 0, created INTEGER NOT NULL);
                INSERT INTO mapping VALUES (1, 'host', 'graz-db1', 'graz-db1', 'srv-001', 'import', 0, 1600000000);
            """)
            db.commit()
            db.close()
            s = sn_store.Store(p)
            try:
                r = s.rows()[0]
                # starts with today, or everything would look unused at once
                self.assertEqual((r["used"], r["created"]), (sn_store.today(), 1600000000))
                self.assertEqual(sn_engine.mask("graz-db1", s)["text"], "srv-001")
            finally:
                s.close()               # before the folder goes: Windows cannot delete an open file


class Files(unittest.TestCase):
    def test_permissions_and_persistence(self):
        with tempfile.TemporaryDirectory() as d:
            p = os.path.join(d, "sub", "s.db")
            s = sn_store.Store(p)
            fake = s.add("host", "graz-db1")[0]
            s.close()
            if os.name != "nt":
                self.assertEqual(stat.S_IMODE(os.stat(p).st_mode), 0o600)
                self.assertEqual(stat.S_IMODE(os.stat(os.path.dirname(p)).st_mode), 0o700)
            s = sn_store.Store(p)
            self.assertEqual(s.add("host", "GRAZ-DB1"), (fake, False))
            s.delete(1)
            s.close()
            with open(p, "rb") as f:                                # really gone
                self.assertNotIn(b"graz", f.read())

    def test_wipe_overwrites_the_names(self):
        with tempfile.TemporaryDirectory() as d:
            p = os.path.join(d, "s.db")
            s = sn_store.Store(p)
            for i in range(200):
                s.add("host", "graz-db%d" % i)
            s.wipe()
            with open(p, "rb") as f:
                self.assertNotIn(b"graz", f.read())

    def test_command_line(self):
        exe = [sys.executable, os.path.join(ROOT, "swapnym", "swapnym.py")]
        with tempfile.TemporaryDirectory() as d:
            db = os.path.join(d, "s.db")
            src = "bigben 10.20.30.11\r\nümlaut\n".encode()
            subprocess.check_output(exe + ["import", "--db", db, os.path.join(ROOT, "demo", "inventory.yml")])
            out = subprocess.check_output(exe + ["mask", "--db", db], input=src)
            self.assertNotIn(b"bigben", out)
            self.assertEqual(subprocess.check_output(exe + ["restore", "--db", db], input=out), src)
            os.mkdir(os.path.join(d, ".git"))
            r = subprocess.run(exe + ["mask", "--db", db], input=b"x", stderr=subprocess.PIPE)
            self.assertNotEqual(r.returncode, 0)
            self.assertIn(b"git repository", r.stderr)

    def test_sqlite_available(self):
        self.assertTrue(sqlite3.sqlite_version)


if __name__ == "__main__":
    unittest.main()
