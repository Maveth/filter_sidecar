"""The settings page checks rules and explains the Knots lines."""
import json
import threading
import unittest
import urllib.request
from pathlib import Path
from tempfile import TemporaryDirectory

import board
import settings
import ui


class StateDirTest(unittest.TestCase):
    def test_state_dir_is_beside_the_code_until_set(self):
        import os
        previous = os.environ.pop("SIFT_DIR", None)
        try:
            self.assertEqual(board._base(), Path(__file__).resolve().parent)
        finally:
            if previous is not None:
                os.environ["SIFT_DIR"] = previous

    def test_state_dir_follows_the_environment(self):
        import os
        previous = os.environ.get("SIFT_DIR")
        os.environ["SIFT_DIR"] = "/tmp/sift-state-test"
        try:
            self.assertEqual(board._base(), Path("/tmp/sift-state-test"))
        finally:
            if previous is None:
                os.environ.pop("SIFT_DIR", None)
            else:
                os.environ["SIFT_DIR"] = previous


class PublishedTest(unittest.TestCase):
    def test_published_address_rejects_a_wildcard(self):
        with self.assertRaises(ValueError):
            board.clean_published("0.0.0.0", 8337)
        host, port = board.clean_published("203.0.113.9", "8337")
        self.assertEqual((host, port), ("203.0.113.9", 8337))
        self.assertEqual(board.clean_whitelist_delta("1000"), 1000)
        with self.assertRaises(ValueError):
            board.clean_whitelist_delta(-1)

    def test_blank_name_and_address_still_save_the_switches(self):
        saved = board.apply_local({}, {
            "accept_packages": True,
            "import_received": True,
            "search_port_plus_2": False,
            "name": "",
            "publish_host": "",
            "publish_port": "",
            "port_offset": 4,
            "whitelist_delta_sats": 1000,
        })
        self.assertIs(saved["accept_packages"], True)
        self.assertIs(saved["import_received"], True)
        self.assertIs(saved["search_port_plus_2"], False)
        self.assertNotIn("name", saved)
        self.assertNotIn("publish_host", saved)
        self.assertNotIn("publish_port", saved)

    def test_peer_switches_warn_when_the_box_cannot_be_found(self):
        blank = {
            "accept_packages": True,
            "import_received": True,
            "name": "",
            "publish_host": "",
            "publish_port": "",
        }
        note = board.reach_note(blank)
        self.assertIn("name", note)
        self.assertIn("published address", note)
        self.assertEqual(board.reach_note({**blank, "accept_packages": False, "import_received": False}), "")
        ready = board.reach_note({
            "accept_packages": True,
            "name": "sift",
            "publish_host": "203.0.113.9",
            "publish_port": 8337,
        })
        self.assertEqual(ready, "")

    def test_a_typed_bad_address_still_rejects(self):
        with self.assertRaises(ValueError):
            board.apply_local({"accept_packages": False}, {
                "accept_packages": True,
                "publish_host": "0.0.0.0",
                "publish_port": "8337",
            })


class NoticeTest(unittest.TestCase):
    def test_whitelist_off_has_no_knots_notice(self):
        self.assertIsNone(settings.knots_notice(False))

    def test_whitelist_on_names_the_startup_lines(self):
        notice = settings.knots_notice(True)
        conf = "\n".join(line["conf"] for line in notice["lines"])
        for required in (
            "sendrawtransaction <parent-hex>",
            "ignore_rejects",
            "sendrawtransaction <child-hex>",
        ):
            self.assertIn(required, conf)
        self.assertIn("does not write", notice["summary"])
        self.assertIn("strict", notice["summary"])

    def test_normalize_rejects_a_bad_whitelist_and_keeps_extra_keys(self):
        previous = {"custom": 1}
        incoming = {field["key"]: False if field["type"] == "bool" else 1 for field in settings.RULE_FIELDS}
        incoming["dust_sat_per_kvb"] = None
        incoming["minfeerate_sat_vb"] = None
        incoming["whitelist_ark_zero_anchor"] = True
        rules = settings.normalize_rules(incoming, previous)
        self.assertTrue(rules["whitelist_ark_zero_anchor"])
        self.assertEqual(rules["custom"], 1)
        incoming["dust_sat_per_kvb"] = -1
        with self.assertRaises(ValueError):
            settings.normalize_rules(incoming, previous)

    def test_old_file_gains_missing_keys_and_keeps_its_switches(self):
        previous = {
            "rejectunverifiedkeys": True,
            "custom": 1,
            "rejectdustspray": False,
            "rejectfanout": False,
        }
        rules = settings.normalize_rules({"rejectdustspray": True}, previous)
        self.assertTrue(rules["rejectdustspray"])
        self.assertFalse(rules["rejectfanout"])
        self.assertTrue(rules["sift_unverified_key"])
        self.assertNotIn("rejectunverifiedkeys", rules)
        self.assertFalse(rules["whitelist_powpeg"])
        self.assertFalse(rules["whitelist_liquid_federation"])
        self.assertEqual(rules["fakemultisig_keys"], 10)
        self.assertEqual(rules["custom"], 1)
        kept = {"sift_unverified_key": False, "rejectunverifiedkeys": True}
        self.assertFalse(settings.normalize_rules({}, kept)["sift_unverified_key"])

    def test_migrate_writes_an_old_file_once(self):
        with TemporaryDirectory() as tmp:
            path = Path(tmp) / "rules.json"
            path.write_text('{"rejectunverifiedkeys": false, "rejectdustspray": false}\n')
            settings.migrate_rules_file(path)
            saved = json.loads(path.read_text())
            self.assertFalse(saved["sift_unverified_key"])
            self.assertFalse(saved["whitelist_powpeg"])
            self.assertNotIn("rejectunverifiedkeys", saved)
            self.assertEqual(saved["fakemultisig_keys"], 10)
            stamp = path.read_text()
            settings.migrate_rules_file(path)
            self.assertEqual(path.read_text(), stamp)


class ShapeCardTest(unittest.TestCase):
    def test_knots_defaults_stay_on_and_fees_only_rise(self):
        rules = json.loads(Path("rules.json.example").read_text())
        shapes = board.load_shapes(Path("shapes.json"))
        node = {
            "rejectparasites": True,
            "rejectdeadbranches": True,
            "dust_sat_vb": 3.0,
            "dust_line": "dustrelayfee=0.00003000",
            "relay_sat_vb": 0.1,
            "relay_line": "minrelaytxfee=0.00000100",
            "mintx_sat_vb": 0.1,
            "mintx_line": "blockmintxfee=0.00000100",
            "lines": {"rejectparasites": "1", "rejectdeadbranches": "1"},
        }
        rows = {row.get("slug") or row["id"]: row for row in board.spam_cards(shapes, rules, node)}
        self.assertEqual(rows["cat21"]["id"], "SFS-1")
        self.assertEqual(rows["cat21"]["checker"], "cat21")
        self.assertNotIn("code", rows["cat21"])
        self.assertEqual(rows["fan-out"]["checker"], "fan-out")
        self.assertEqual(set(board.LIVE_RULE), __import__("spamcore").CHECKERS)
        self.assertEqual(rows["fan-out"]["id"], "SFS-30")
        self.assertEqual(rows["dust-spray"]["id"], "SFS-29")
        self.assertEqual(rows["min-fee"]["id"], "SFS-28")
        self.assertEqual(rows["many-sigs"]["id"], "SFS-31")
        watch = [shape["id"] for shape in shapes if shape.get("kind") == "watch"]
        self.assertEqual(watch, [])
        self.assertEqual(rows["cat21"]["sources"][0]["label"], "github")
        self.assertTrue(rows["cat21"]["sources"][0]["url"].endswith("/shapes/SFS-1.json"))
        self.assertFalse((Path(__file__).resolve().parent / "shapes" / "opreturn-marker.json").exists())
        self.assertEqual(rows["cat21"]["control"], "locked")
        self.assertEqual(rows["cat21"]["conf"][0]["line"], "rejectparasites=1")
        self.assertTrue(rows["cat21"]["source_url"].startswith("https://"))
        self.assertEqual(rows["fake-multisig"]["control"], "bool")
        cess = [item for item in rows["fake-multisig"]["sources"] if item["label"] == "cesspool"]
        self.assertEqual(cess[0]["url"], "https://cesspool.lol/guide/#fake-multisig")
        runes = [item for item in rows["runestone"]["sources"] if item["label"] == "cesspool"]
        self.assertEqual(runes[0]["url"], "https://cesspool.lol/guide/#runes")
        self.assertEqual(rows["dust-output"]["floor_sat_vb"], 3)
        self.assertTrue(rows["min-fee"]["below_default"])
        self.assertFalse(rows["min-fee"]["catalog"])
        self.assertEqual(rows["bare-inscription"]["control"], "bool")
        self.assertTrue(rows["bare-inscription"]["test"])
        self.assertEqual(rows["witness-unnamed"]["control"], "none")
        with self.assertRaises(ValueError):
            board.change_shape(rules, "cat21", {"active": False}, node)
        self.assertFalse(board.change_shape(rules, "json-token", {"active": False}, node)["rejecttokenmessages"])
        with self.assertRaises(ValueError):
            board.change_shape(rules, "dust-output", {"sat_vb": 3}, node)
        self.assertEqual(board.change_shape(rules, "dust-output", {"sat_vb": 4}, node)["dust_sat_per_kvb"], 4000)
        with self.assertRaises(ValueError):
            board.change_shape(rules, "min-fee", {"sat_vb": 0.1}, node)
        self.assertEqual(board.change_shape(rules, "min-fee", {"sat_vb": 1}, node)["minfeerate_sat_vb"], 1)
        loose = dict(node, rejectparasites=False)
        opened = {row.get("slug") or row["id"]: row for row in board.spam_cards(shapes, rules, loose)}
        self.assertEqual(opened["cat21"]["control"], "bool")
        missing = {key: value for key, value in node.items() if key != "rejectparasites"}
        absent = {row.get("slug") or row["id"]: row for row in board.spam_cards(shapes, rules, missing)}
        self.assertEqual(absent["cat21"]["control"], "bool")
        self.assertTrue(absent["cat21"]["test"])
        self.assertFalse(rows["cat21"]["test"])
        self.assertEqual(rows["cat21"]["control"], "locked")
        self.assertTrue(rows["dust-output"]["test"])
        self.assertTrue(rows["dust-output"]["test"])
        self.assertEqual(rows["dust-output"]["options"][0]["key"], "permitephemeral")
        flags, reason = board.preview_flags(rules, "dust-output", 4)
        self.assertEqual(reason, "dust")
        self.assertEqual(flags["dust_sat_per_kvb"], 4000)
        self.assertFalse(flags["rejectparasites"])
        self.assertFalse(board.change_shape(rules, "dust-output", {"options": {"permitephemeral": False}}, node)["permitephemeral"])
        tightened = board.change_shape(rules, "fake-multisig", {"sliders": {"fakemultisig_keys": 5}}, node)
        self.assertEqual(tightened["fakemultisig_keys"], 5)
        capped = board.change_shape(rules, "fake-multisig", {"sliders": {"fakemultisig_keys": 15}}, node)
        self.assertEqual(capped["fakemultisig_keys"], 10)
        fan = rows["fan-out"]
        self.assertEqual(fan["control"], "bool")
        self.assertTrue(fan["active"])
        self.assertTrue(fan["test"])
        self.assertEqual([slider["key"] for slider in fan["sliders"]], ["fanout_outputs_min", "fanout_inputs_max", "fanout_output_sat_max"])
        turned = board.change_shape(rules, "fan-out", {"active": True, "sliders": {"fanout_outputs_min": 30, "fanout_inputs_max": 1}}, node)
        self.assertTrue(turned["rejectfanout"])
        self.assertEqual(turned["fanout_outputs_min"], 30)
        self.assertEqual(turned["fanout_inputs_max"], 1)
        carrier = rows["opreturn-data"]
        self.assertEqual(carrier["id"], "SFS-23")
        self.assertEqual([slider["key"] for slider in carrier["sliders"]], ["datacarriersize"])
        self.assertEqual(carrier["sliders"][0]["value"], 0)
        self.assertEqual(carrier["sliders"][0]["max"], 83)
        self.assertEqual(carrier["sliders"][0]["warn_above"], 42)
        self.assertNotIn("datacarriersize", [field["key"] for field in carrier["options"]])
        capped = board.change_shape(rules, "SFS-23", {"sliders": {"datacarriersize": 200}}, node)
        self.assertEqual(capped["datacarriersize"], 83)
        kept = board.change_shape(rules, "SFS-22", {"sliders": {"datacarriersize": 0}}, node)
        self.assertEqual(kept["datacarriersize"], 0)
        turned_on = board.change_shape(rules, "SFS-23", {"active": True, "sliders": {"datacarriersize": 0}}, node)
        self.assertEqual(turned_on["datacarriersize"], 42)
        self.assertTrue(turned_on["rejectopreturndata"])
        chosen = board.change_shape(rules, "SFS-22", {"active": True, "sliders": {"datacarriersize": 20}}, node)
        self.assertEqual(chosen["datacarriersize"], 20)
        self.assertIn("permitephemeral is a node setting", rows["dust-output"]["description"])
        self.assertEqual(
            [slider["key"] for slider in rows["data-heavy"]["sliders"]],
            ["tapscript_bytes_min", "datacarriersize", "datacarriercost"],
        )
        self.assertEqual(rows["data-heavy"]["sliders"][2]["value"], 4)
        self.assertEqual(rows["data-heavy"]["options"], [])
        self.assertEqual(
            [slider["key"] for slider in rows["many-sigs"]["sliders"]],
            ["manysigs_min", "bytespersigop", "maxtxlegacysigops"],
        )
        self.assertEqual(rows["many-sigs"]["options"], [])
        preview, reason = board.preview_flags(rules, "fan-out", None, {"fanout_outputs_min": 10, "fanout_inputs_max": 2})
        self.assertEqual(reason, "fanout")
        self.assertTrue(preview["rejectfanout"])
        self.assertEqual(preview["fanout_outputs_min"], 10)
        self.assertFalse(preview["rejectparasites"])
        spray = rows["dust-spray"]
        self.assertEqual(spray["control"], "bool")
        self.assertTrue(spray["active"])
        self.assertTrue(spray["test"])
        self.assertEqual([slider["value"] for slider in spray["sliders"]], [10, 1000])
        self.assertEqual(spray["sliders"][0]["max"], 200)
        self.assertFalse(rows["opreturn-stack"]["active"])
        self.assertEqual(rows["data-heavy"]["sliders"][0]["value"], 521)
        self.assertEqual([slider["value"] for slider in rows["dust-p2wsh-run"]["sliders"]], [3, 546])
        self.assertEqual([item["id"] for item in rows["dust-output"]["exempt"]], ["ark-exit", "consolidation"])
        self.assertEqual([item["id"] for item in rows["min-fee"]["exempt"]], ["ark-exit", "package-paid"])
        listed = board.whitelist_cards(shapes, rules)
        shape_ids = listed[2]
        faced = {row.get("slug") or row["id"]: row for row in board.spam_cards(shapes, rules, node, listed[1], shape_ids)}
        self.assertEqual([(item["shape"], item["title"]) for item in faced["min-fee"]["exempt"]], [("WLS-1", "Ark exit"), ("WLS-2", "Package-paid")])
        self.assertEqual([item["id"] for item in rows["runestone"]["exempt"]], ["empty-runestone"])
        listed = board.whitelist_cards(shapes, rules)[0]
        ark = next(row for row in listed if row.get("slug") == "ark-exit")
        self.assertEqual(ark["id"], "WLS-1")
        self.assertEqual([(item["shape"], item["title"]) for item in ark["exempt"]], [("SFS-27", "Dust output"), ("SFS-29", "Dust spray"), ("SFS-28", "Minimum fee")])
        paid = next(row for row in listed if row.get("slug") == "package-paid")
        self.assertEqual([(item["shape"], item["title"]) for item in paid["exempt"]], [("SFS-28", "Minimum fee")])
        self.assertTrue(ark["active"])
        self.assertTrue(ark["test"])
        stone = next(row for row in listed if row.get("slug") == "empty-runestone")
        self.assertFalse(stone["active"])
        self.assertEqual(next(row for row in listed if row.get("slug") == "consolidation")["sliders"][0]["value"], 25)
        peg = next(row for row in listed if row.get("slug") == "powpeg-flyover")
        self.assertEqual(peg["id"], "WLS-9")
        self.assertTrue(peg["test"])
        self.assertFalse(peg["active"])
        self.assertEqual(board.source_of("cesspool; Knots #481")[1], "https://github.com/bitcoinknots/bitcoin/pull/481")
        self.assertEqual(board.source_of("Knots #470")[1], "https://github.com/bitcoinknots/bitcoin/pull/470")
        self.assertTrue(board.source_of("cesspool")[1].startswith("https://"))
        numbered = json.loads(Path("shapes/index.json").read_text())["ids"]
        self.assertEqual([item for item in numbered if item.startswith("WLS-")], [f"WLS-{n}" for n in range(1, 26)])
        self.assertEqual([item for item in numbered if item.startswith("SFS-")], [f"SFS-{n}" for n in range(1, 33)])
        lion = json.loads(Path("shapes/SFS-32.json").read_text())
        self.assertEqual(lion["title"], "Unverified key")
        self.assertEqual(lion["checker"], "unverified-key")
        live = next(row for row in rows.values() if row["id"] == "SFS-32")
        self.assertFalse(live["active"])
        self.assertEqual(live["owner"], "sidecar")
        self.assertIsNone(json.loads(Path("shapes/WLS-11.json").read_text())["checker"])
        paid = next(row for row in listed if row.get("slug") == "package-paid")
        self.assertEqual(paid["id"], "WLS-2")
        self.assertTrue(paid["active"])
        self.assertTrue(paid["test"])
        self.assertEqual(paid["sliders"][0]["value"], 1)
        self.assertFalse(board._silence({"rejectfanout": True}, "fanout")["rejectfanout"])
        self.assertEqual(board.clean_address("203.0.113.5:8335"), "203.0.113.5:8335")
        lines = __import__("settings").bitcoin_conf_lines({"rejectparasites": True, "rejectfanout": True, "dust_sift": True, "dust_sat_per_kvb": 3000, "minfee_sift": False})
        self.assertIn("rejectparasites=1", lines)
        self.assertIn("dustrelayfee=0.00003000", lines)
        self.assertFalse(any("fanout" in line for line in lines))
        self.assertFalse(any("unverified" in line for line in __import__("settings").bitcoin_conf_lines({"sift_unverified_key": True})))
        self.assertEqual(board._silence({"dust_sift": True}, "dust")["dust_sift"], False)
        self.assertIsNone(board._silence({}, "not-a-reason"))


class PeerPathTest(unittest.TestCase):
    def test_plain_peers_json_does_not_reuse_one_file(self):
        import sidecar
        peers, status, inbox, manual = sidecar.peer_paths(
            {"peers_file": "peers.json"}, Path("/data/config.json"),
        )
        self.assertEqual(peers.name, "sidecar.peers.json")
        self.assertEqual(status.name, "sidecar.status.json")
        self.assertEqual(inbox.name, "sidecar.inbox.json")
        self.assertEqual(manual.name, "sidecar.manual.json")
        self.assertEqual(len({peers, status, inbox, manual}), 4)

    def test_sidecar_peers_name_stays(self):
        import sidecar
        peers, status, _, manual = sidecar.peer_paths(
            {"peers_file": "sidecar.peers.json"}, Path("/data/config.json"),
        )
        self.assertEqual(peers.name, "sidecar.peers.json")
        self.assertEqual(status.name, "sidecar.status.json")
        self.assertEqual(manual.name, "sidecar.manual.json")


class DryRunDefaultTest(unittest.TestCase):
    def test_missing_dry_run_starts_live(self):
        import sidecar
        self.assertFalse(sidecar.dry_run_enabled({}))
        self.assertFalse(sidecar.dry_run_enabled({"dry_run": False}))
        self.assertTrue(sidecar.dry_run_enabled({"dry_run": True}))


class MarkLogTest(unittest.TestCase):
    def test_mark_lines_keep_the_reason_and_skip_dry_run(self):
        text = "\n".join([
            "marked " + "ab" * 32 + " datacarrier delta=-1",
            "marked " + "cd" * 32 + " child of runestone delta=-1",
            "would mark " + "ef" * 32 + " dust delta=-1",
            "2026-12-22 02:14:55 marked " + "12" * 32 + " bytespersigop delta=-1",
            "skip not-a-mark",
        ])
        rows = board.parse_marks(text)
        self.assertEqual([row["reason"] for row in rows], ["datacarrier", "child of runestone", "dust", "bytespersigop"])
        self.assertTrue(rows[2]["dry_run"])
        with TemporaryDirectory() as tmp:
            path = Path(tmp) / "sidecar.log"
            path.write_text(text)
            stopped = board.stopped_from_log(path)
        self.assertEqual(stopped["total"], 3)
        self.assertEqual({row["reason"]: row["count"] for row in stopped["by_reason"]}, {"datacarrier": 1, "child of runestone": 1, "bytespersigop": 1})


class PageTest(unittest.TestCase):
    def test_page_serves_rules_and_saves_them(self):
        with TemporaryDirectory() as tmp:
            path = Path(tmp) / "rules.json"
            path.write_text(Path("rules.json.example").read_text())
            ui.Handler.rules_path = path
            ui.Handler.log_path = Path(tmp) / "sidecar.log"
            server = ui.ThreadingHTTPServer(("127.0.0.1", 0), ui.Handler)
            port = server.server_address[1]
            thread = threading.Thread(target=server.serve_forever, daemon=True)
            thread.start()
            try:
                page = urllib.request.urlopen(f"http://127.0.0.1:{port}/settings").read().decode()
                self.assertIn("Sift settings", page)
                self.assertIn("Save rules", page)
                self.assertIn("/api/explain", page)
                self.assertIn("location.origin", page)
                self.assertIn("TXID", page)
                board_page = urllib.request.urlopen(f"http://127.0.0.1:{port}/").read().decode()
                self.assertIn("a spam filter and whitelist sidecar for Bitcoin nodes", board_page)
                self.assertIn("sticky-counts", board_page)
                self.assertIn('id="gear"', board_page)
                self.assertIn('id="conf-btn"', board_page)
                self.assertIn("Show current bitcoin.conf", board_page)
                self.assertIn('class="test" disabled', board_page)
                self.assertIn('id="ver"', board_page)
                self.assertIn('id="explain-curl"', board_page)
                self.assertIn('id="explain-curl-settings"', board_page)
                self.assertIn("/api/explain", board_page)
                self.assertIn("location.origin", board_page)
                self.assertIn('"total | blocked", "home"', board_page)
                view = json.load(urllib.request.urlopen(f"http://127.0.0.1:{port}/api/board"))
                self.assertTrue(any(row.get("slug") == "ark-exit" and row["id"] == "WLS-1" and row["carry"] == "package" for row in view["whitelist"]))
                self.assertEqual(view["peers"], [])
                meta = json.load(urllib.request.urlopen(f"http://127.0.0.1:{port}/api/meta"))
                self.assertTrue(meta["rules"]["whitelist_ark_zero_anchor"])
                self.assertIn("sendrawtransaction <parent-hex>", meta["knots"]["lines"][0]["conf"])
                body = json.dumps(meta["rules"]).encode()
                request = urllib.request.Request(
                    f"http://127.0.0.1:{port}/api/rules",
                    data=body,
                    headers={"content-type": "application/json"},
                )
                saved = json.load(urllib.request.urlopen(request))
                self.assertIsNotNone(saved["notice"])
                self.assertIn("whitelist_ark_zero_anchor", path.read_text())
            finally:
                server.shutdown()
                server.server_close()


class PossibleSpamTest(unittest.TestCase):
    def test_fee_floors_are_not_shapes(self):
        self.assertNotIn("dust-output", board._spam_shape_ids())
        self.assertNotIn("min-fee", board._spam_shape_ids())
        self.assertIn("inscription", board._spam_shape_ids())

    def test_empty_transaction_matches_nothing(self):
        self.assertEqual(board.possible_spam_ids(b"", 0, 0, None, {}), [])


class NextBlockTest(unittest.TestCase):
    def test_template_rows_keep_weight_and_fee(self):
        rows, total = board._block_rows([
            {"txid": "aa" * 32, "weight": 400, "fee": 1000},
            {"txid": "bb" * 32, "weight": 800, "fee": 100},
            {"weight": 100, "fee": 1},
        ])
        self.assertEqual(total, 1200)
        self.assertEqual(rows[0]["r"], 10.0)
        self.assertEqual(rows[1]["r"], 0.5)
        self.assertEqual(len(rows), 2)


class NodeFilterDefaultTest(unittest.TestCase):
    def test_node_filter_starts_on(self):
        import os
        with TemporaryDirectory() as tmp:
            previous = os.environ.get("SIFT_DIR")
            os.environ["SIFT_DIR"] = tmp
            try:
                self.assertTrue(board.read_local()["node_filter"])
                (Path(tmp) / "sift-local.json").write_text('{"node_filter": false}\n')
                self.assertFalse(board.read_local()["node_filter"])
            finally:
                if previous is None:
                    os.environ.pop("SIFT_DIR", None)
                else:
                    os.environ["SIFT_DIR"] = previous


class NodeConfTest(unittest.TestCase):
    def test_reads_the_conf_beside_the_cookie(self):
        with TemporaryDirectory() as tmp:
            root = Path(tmp)
            datadir = root / "knots"
            datadir.mkdir()
            (datadir / ".cookie").write_text("secret")
            (datadir / "bitcoin.conf").write_text(
                "rpcpassword=hidden\nrejecttokens=1\ndustrelayfee=0.00003000\n"
            )
            (root / "config.json").write_text(json.dumps({"cookie_file": str(datadir / ".cookie")}))
            (root / "page.log").write_text("")
            view = board.node_conf_view(root / "page.log")
            self.assertTrue(view["found"])
            self.assertEqual(view["text"], "dustrelayfee=0.00003000\nrejecttokens=1")
            self.assertNotIn("hidden", view["text"])

    def test_named_conf_is_the_node_file(self):
        with TemporaryDirectory() as tmp:
            root = Path(tmp)
            conf = root / "bitcoin.conf"
            conf.write_text("rejecttokens=1\n")
            (root / "config.json").write_text(json.dumps({"cookie_file": "", "bitcoin_conf": str(conf)}))
            view = board.node_conf_view(root / "sidecar.log")
            self.assertEqual(view["text"], "rejecttokens=1")

    def test_map_is_only_a_fallback(self):
        with TemporaryDirectory() as tmp:
            root = Path(tmp)
            conf = root / "bitcoin.conf"
            conf.write_text("datacarrier=0\n")
            (root / "map.json").write_text(json.dumps({"other.log": str(conf)}))
            (root / "other.log").write_text("")
            self.assertEqual(board.current_node_conf(root / "other.log"), "")
            found = board.node_conf_path(root / "other.log", root / "map.json")
            self.assertEqual(found, conf)

    def test_a_missing_knots_switch_is_not_on(self):
        with TemporaryDirectory() as tmp:
            root = Path(tmp)
            conf = root / "bitcoin.conf"
            conf.write_text("datacarrier=1\n")
            (root / "config.json").write_text(json.dumps({"bitcoin_conf": str(conf)}))
            (root / "page.log").write_text("")
            policy = board.load_node_policy(root / "page.log")
            self.assertFalse(policy["rejectparasites"])
            self.assertFalse(policy["rejectdeadbranches"])
            self.assertFalse(policy["rejecttokens"])

    def test_missing_file_is_not_an_empty_policy(self):
        with TemporaryDirectory() as tmp:
            root = Path(tmp)
            (root / "config.json").write_text("{}")
            (root / "alone.log").write_text("")
            view = board.node_conf_view(root / "alone.log")
            self.assertFalse(view["found"])
            self.assertEqual(view["text"], "")


if __name__ == "__main__":
    unittest.main()
