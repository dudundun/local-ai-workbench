import tempfile
import unittest
from pathlib import Path
from evidence_harness import EvidenceScope, endpoint, snapshot, HarnessIncomplete

class EvidenceTests(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.root = Path(self.temp.name)
        self.a = self.root / "a.md"
        self.b = self.root / "b.txt"
        self.a.write_text("Alpha requirement\n\nValue 37\n", encoding="utf-8")
        self.b.write_text("Beta value 19\n", encoding="utf-8")
    def tearDown(self):
        self.temp.cleanup()
    def scope(self):
        return EvidenceScope([snapshot(self.a),snapshot(self.b)])
    def test_all_documents_and_exact_refs_required(self):
        s=self.scope()
        self.assertEqual(s.catalog(),{"d1":"a.md","d2":"b.txt"})
        self.assertIn("d1:L3 Value 37",s.read("d1"))
        with self.assertRaises(ValueError):s.verify("Alpha d1:L3 and beta d2:L1")
        s.read("d2")
        with self.assertRaises(ValueError):s.verify("Alpha d1:L2 and beta d2:L1")
        with self.assertRaises(ValueError):s.verify("Alpha d1:L3 only")
        self.assertEqual(s.verify("Alpha d1:L3 and beta d2:L1"),{"d1":(3,),"d2":(1,)})
        self.assertIn("Value 37",s.render("Alpha d1:L3 and beta d2:L1",3,"demo"))
    def test_orphan_line_reference_rejected(self):
        s=self.scope();s.read('d1');s.read('d2')
        with self.assertRaises(ValueError):s.verify('Alpha d1:L1, L3 and Beta d2:L1')
        with self.assertRaises(ValueError):s.verify('Alpha d1:L1, d9:L3 and Beta d2:L1')
    def test_rechecks_changed_sources(self):
        s=self.scope();s.read("d1");s.read("d2")
        self.a.write_text("changed",encoding="utf-8")
        with self.assertRaises(HarnessIncomplete):s.render("Alpha d1:L3 and beta d2:L1",3,"demo")
    def test_only_authorized_ids(self):
        s=self.scope()
        with self.assertRaises(ValueError):s.read("../c.txt")
        s.read("d1")
        self.assertNotIn("Value 37",s.read("d1"))
    def test_block_protected_and_binary_inputs(self):
        for name,text in [("credentials.txt","sample"),("secret.md","sample"),(".env","sample"),("blob.exe","sample"),("x.txt","password=example")]:
            f=self.root/name;f.write_text(text,encoding="utf-8")
            with self.subTest(name=name),self.assertRaises(ValueError):snapshot(f)
    def test_duplicate_and_size_bounds(self):
        with self.assertRaises(ValueError):EvidenceScope([snapshot(self.a),snapshot(self.a)])
        self.a.write_text("a"*15000,encoding="utf-8")
        with self.assertRaises(ValueError):EvidenceScope([snapshot(self.a),snapshot(self.b)])
    def test_endpoint_strict_ipv4_v6_loopback(self):
        self.assertEqual(endpoint("http://127.0.0.1:8080"),"/v1/chat/completions")
        self.assertEqual(endpoint("http://[::1]:8080/v1"),"/v1/chat/completions")
        for url in ["https://example.com","http://localhost:80","http://127.0.0.1:80@evil.local","http://127.0.0.1:80/other","http://127.0.0.1:80?x=1","http://127.0.0.2:80"]:
            with self.subTest(url=url),self.assertRaises(ValueError):endpoint(url)
if __name__=="__main__":unittest.main()

