"""The sidecar decides from the rules file. It does not need a node for that."""
import json
import tempfile
import unittest
from pathlib import Path

import sidecar
import spamcore
from spamcore import tx_reject_reason, whitelist_items


def _tapscript_tx(script_len: int) -> bytes:
    script = b"\x51" * script_len
    control = b"\xc0" + b"\x11" * 32
    out = b"\x00\x14" + b"\x22" * 20
    raw = b"\x01\x00\x00\x00\x00\x01\x01"
    raw += b"\x00" * 32 + b"\x00\x00\x00\x00" + b"\x00" + b"\xff\xff\xff\xff"
    raw += b"\x01" + (1000).to_bytes(8, "little") + bytes([len(out)]) + out
    raw += b"\x02"
    raw += b"\xfd" + script_len.to_bytes(2, "little") + script
    raw += bytes([len(control)]) + control
    return raw + b"\x00\x00\x00\x00"


def _p2wsh_run(count: int, value: int) -> bytes:
    script = b"\x00\x20" + bytes(range(32))
    raw = b"\x01\x00\x00\x00" + bytes([1])
    raw += b"\x00" * 32 + b"\x00\x00\x00\x00" + b"\x00" + b"\xff\xff\xff\xff"
    raw += bytes([count])
    raw += (value.to_bytes(8, "little") + bytes([len(script)]) + script) * count
    return raw + b"\x00\x00\x00\x00"


def _item(data: bytes) -> bytes:
    size = len(data)
    if size < 0xFD:
        return bytes([size]) + data
    return b"\xfd" + size.to_bytes(2, "little") + data


def _witness_script_tx(script: bytes, output: bytes, satisfaction: list[bytes] | None = None, control: bytes | None = None) -> bytes:
    raw = b"\x02\x00\x00\x00\x00\x01\x01"
    raw += b"\x11" * 32 + b"\x00\x00\x00\x00" + b"\x00" + b"\xff\xff\xff\xff"
    raw += b"\x01" + (1000).to_bytes(8, "little") + _item(output)
    items = list(satisfaction or []) + [script]
    if control is not None:
        items.append(control)
    raw += bytes([len(items)])
    for item in items:
        raw += _item(item)
    return raw + b"\x00\x00\x00\x00"


def _sweep(payload: bytes, witnesses: list[list[bytes]], prev: tuple[bytes, int] | None = None, scriptsig: bytes = b"") -> bytes:
    prev_hash, vout = prev or (b"\x11" * 32, 0)
    raw = b"\x02\x00\x00\x00\x00\x01\x01"
    raw += prev_hash + vout.to_bytes(4, "little") + _item(scriptsig) + b"\xff\xff\xff\xff"
    script = b"\x6a" + bytes([len(payload)]) + payload
    raw += b"\x01" + (0).to_bytes(8, "little") + bytes([len(script)]) + script
    for items in witnesses:
        raw += bytes([len(items)])
        for item in items:
            raw += bytes([len(item)]) + item
    return raw + b"\x00\x00\x00\x00"


def _one_parent(scripts: list[bytes]) -> bytes:
    raw = b"\x01\x00\x00\x00\x01"
    raw += b"\x00" * 32 + b"\x00\x00\x00\x00" + b"\x00" + b"\xff\xff\xff\xff"
    raw += bytes([len(scripts)])
    for script in scripts:
        raw += (0).to_bytes(8, "little") + bytes([len(script)]) + script
    return raw + b"\x00\x00\x00\x00"


def _one_output(script: bytes) -> bytes:
    raw = b"\x01\x00\x00\x00" + bytes([1])
    raw += b"\x00" * 32 + b"\x00\x00\x00\x00" + b"\x00" + b"\xff\xff\xff\xff"
    raw += bytes([1]) + (1000).to_bytes(8, "little") + bytes([len(script)]) + script
    return raw + b"\x00\x00\x00\x00"


def _pay_many(outputs: int, inputs: int = 1, opreturns: int = 0, value: int = 1000) -> bytes:
    raw = b"\x01\x00\x00\x00" + bytes([inputs])
    raw += (b"\x00" * 32 + b"\x00\x00\x00\x00" + b"\x00" + b"\xff\xff\xff\xff") * inputs
    raw += bytes([outputs + opreturns])
    for i in range(outputs):
        script = b"\x00\x14" + bytes([i]) + b"\x11" * 19
        raw += value.to_bytes(8, "little") + bytes([len(script)]) + script
    for _ in range(opreturns):
        script = b"\x6a\x01\x01"
        raw += (0).to_bytes(8, "little") + bytes([len(script)]) + script
    return raw + b"\x00\x00\x00\x00"


class RulesTest(unittest.TestCase):
    def test_rules_file_is_what_the_checker_sees(self):
        op_return = bytes.fromhex(
            "02000000000100e1f505000000001976a914000000000000000000000000000000000000000088ac00000000"
        )
        # A one-input one-output payment is not spam under an empty ruleset.
        self.assertIsNone(tx_reject_reason(op_return, {}))

    def test_explain_shows_the_fanout_shape_and_a_whitelist_that_clears_data(self):
        import board
        fan = _pay_many(25)
        traced = board.explain_tx(fan, {"rejectfanout": True, "fanout_outputs_min": 25, "fanout_inputs_max": 2})
        self.assertIn("fan-out", [row["id"] for row in traced["shapes"]])
        self.assertEqual(traced["decision"], "mark")
        self.assertEqual(traced["decided_by"], "fanout")
        self.assertEqual(traced["whitelists"], [])
        commit = _one_output(b"\x6a\x20" + b"\xab" * 32)
        cleared = board.explain_tx(commit, {"datacarrier": False, "whitelist_commitment_32": True})
        self.assertEqual(cleared["spam_reason"], "datacarrier")
        self.assertEqual(cleared["decision"], "allow")
        self.assertEqual(cleared["decided_by"], "whitelist_commitment_32")
        self.assertEqual(cleared["whitelists"][0]["id"], "whitelist_commitment_32")

    def test_each_shape_sample_explains(self):
        import board
        folder = Path(__file__).resolve().parent / "shapes"
        samples = sorted(folder.glob("*.sample.json"))
        self.assertGreaterEqual(len(samples), 28)
        index = json.loads((folder / "index.json").read_text())["ids"]
        for path in samples:
            sample = json.loads(path.read_text())
            self.assertEqual(path.name, f"{sample['id']}.sample.json")
            self.assertNotIn(sample["id"] + ".sample", index)
            extra = {key: sample[key] for key in ("fee", "weight", "sigops", "sat_vb") if key in sample}
            traced = board.explain_tx(bytes.fromhex(sample["raw"]), sample["rules"], **extra)
            expect = sample["expect"]
            found = [row for row in traced["shapes"] if row["id"] == expect["shape"]]
            self.assertTrue(found, path.name)
            self.assertTrue(found[0].get("why"), path.name)
            self.assertEqual(traced["decision"], expect["decision"], path.name)
            self.assertEqual(traced["decided_by"], expect["reason"], path.name)
            self.assertTrue(traced["decision_why"], path.name)

    def test_explain_says_why_and_keeps_datacarrier_beside_the_shape(self):
        import board
        spray = _pay_many(10, value=999)
        flags = {"rejectdustspray": True, "dustspray_count_min": 10, "dustspray_sat_max": 1000}
        traced = board.explain_tx(spray, flags)
        shape = next(row for row in traced["shapes"] if row["id"] == "dust-spray")
        self.assertEqual(shape["why"], "10 outputs under 1000 sats")
        self.assertEqual(traced["decision_why"], "10 outputs under 1000 sats")
        commit = _one_output(b"\x6a\x20" + b"\xab" * 32)
        both = board.explain_tx(commit, {"datacarrier": False})
        self.assertEqual(both["decided_by"], "datacarrier")
        self.assertIn("opreturn-data", [row["id"] for row in both["shapes"]])
        self.assertIn("OP_RETURN", both["decision_why"])
        self.assertTrue(both["shapes"][0]["why"])

    def test_a_clean_child_is_marked_with_its_parent(self):
        import board
        parent_txid = "ab" * 32
        child_txid = "cd" * 32
        parent = _pay_many(1, value=1)
        child = _one_output(b"\x00\x14" + b"\x22" * 20)
        # The one-output helper spends a zero txid. Point it at the parent.
        child = child[:5] + bytes.fromhex(parent_txid)[::-1] + child[37:]
        rules = {"dust_sat_per_kvb": 3000}

        class Node:
            def call(self, method, params):
                if method == "getrawtransaction" and params[0] == child_txid:
                    return {"hex": child.hex(), "weight": 400} if len(params) == 2 else child.hex()
                if method == "getrawtransaction" and params[0] == parent_txid:
                    return parent.hex()
                if method == "getmempoolentry" and params[0] == child_txid:
                    return {"fees": {"base": 0.00000100}, "weight": 400, "descendantcount": 1}
                if method == "getmempoolentry" and params[0] == parent_txid:
                    return {"fees": {"base": 0.00000100}, "weight": 400, "descendantcount": 1}
                if method == "getmempoolancestors":
                    return [parent_txid]
                if method == "getmempooldescendants":
                    return {}
                raise RuntimeError(method)

        traced = board.explain_from_node(Node(), child_txid, rules)
        self.assertEqual(traced["decision"], "mark")
        self.assertEqual(traced["decided_by"], "child of dust")
        self.assertEqual(traced["child_of"]["txid"], parent_txid)
        self.assertEqual(traced["child_of"]["reason"], "dust")
        self.assertIn(parent_txid, traced["decision_why"])

    def test_a_trial_can_name_a_node_line_the_page_will_not_save(self):
        import board
        raw = _pay_many(1, value=1)
        saved = {}
        named = board.explain_tx(raw, saved, sat_vb=3)
        self.assertIn("dust-output", [row["id"] for row in named["shapes"]])
        self.assertEqual(named["decision"], "allow")
        trial = {"rules": {"dust_sat_per_kvb": 3000}, "sat_vb": 3}
        applied, dial = board.apply_trial(saved, trial)
        self.assertEqual(saved, {})
        traced = board.explain_tx(raw, applied, sat_vb=dial)
        self.assertEqual(traced["decision"], "mark")
        self.assertEqual(traced["decided_by"], "dust")
        cat = _one_output(b"\x00\x14" + b"\x11" * 20)
        cat = cat[:-4] + (21).to_bytes(4, "little")
        locked = {"rejectparasites": True}
        off, _dial = board.apply_trial(locked, {"rules": {"rejectparasites": False}})
        self.assertTrue(locked["rejectparasites"])
        self.assertEqual(board.explain_tx(cat, off)["decision"], "allow")
        self.assertEqual(board.explain_tx(cat, locked)["decision"], "mark")

    def test_two_whitelists_disagree_on_one_transaction(self):
        import board
        commit = _one_output(b"\x6a\x20" + b"\xab" * 32)
        rules = {
            "datacarrier": False,
            "whitelist_commitment_32": True,
            "whitelist_empty_opreturn": True,
        }
        traced = board.explain_tx(commit, rules)
        self.assertEqual([row["id"] for row in traced["whitelists"]], ["whitelist_commitment_32"])
        self.assertEqual(traced["decision"], "allow")
        self.assertEqual(traced["decided_by"], "whitelist_commitment_32")

    def test_a_txid_uses_the_mempool_fee_and_package(self):
        import board
        raw = _pay_many(1, value=10000)
        txid = "ab" * 32
        entry = {
            "fees": {"base": 0.00000100, "descendant": -9999999.999},
            "weight": 400,
            "descendantcount": 2,
            "descendantsize": 100,
        }

        class Node:
            def __init__(self, mempool):
                self.mempool = mempool

            def call(self, method, params):
                if method == "getrawtransaction" and params == [txid, True]:
                    return {"hex": raw.hex(), "weight": 400}
                if method == "getrawtransaction" and params == [txid]:
                    return raw.hex()
                if method == "getmempoolentry":
                    if self.mempool is None:
                        raise RuntimeError("getmempoolentry: missing")
                    return self.mempool
                if method == "getmempooldescendants":
                    return {"cd" * 32: {"fees": {"base": 0.00000200}}}
                raise RuntimeError(method)

        rules = {"minfee_sift": True, "minfeerate_sat_vb": 2}
        marked = board.explain_from_node(Node(entry), txid, rules)
        self.assertTrue(marked["in_mempool"])
        self.assertEqual(marked["fee_sat"], 100)
        self.assertEqual(marked["weight"], 400)
        self.assertEqual(marked["package_fee_sat"], 300)
        self.assertEqual(marked["package_vsize"], 100)
        self.assertEqual(marked["decision"], "mark")
        self.assertEqual(marked["decided_by"], "minfeerate")
        paid = dict(rules, whitelist_package_paid=True, package_paid_sat_vb=1)
        cleared = board.explain_from_node(Node(entry), txid, paid)
        self.assertEqual(cleared["decision"], "allow")
        self.assertEqual(cleared["decided_by"], "whitelist_package_paid")
        gone = board.explain_from_node(Node(None), txid, rules)
        self.assertFalse(gone["in_mempool"])
        self.assertIsNone(gone["fee_sat"])
        self.assertEqual(gone["decision"], "allow")

    def test_fanout_marks_many_kept_outputs_from_few_inputs(self):
        flags = {"rejectfanout": True, "fanout_outputs_min": 25, "fanout_inputs_max": 2}
        self.assertEqual(tx_reject_reason(_pay_many(25), flags), "fanout")
        self.assertIsNone(tx_reject_reason(_pay_many(24), flags))
        self.assertIsNone(tx_reject_reason(_pay_many(25, inputs=3), flags))
        self.assertIsNone(tx_reject_reason(_pay_many(24, opreturns=10), flags))
        self.assertIsNone(tx_reject_reason(_pay_many(25), {"rejectfanout": False, "fanout_outputs_min": 25, "fanout_inputs_max": 2}))
        wide = {"rejectfanout": True, "fanout_outputs_min": 25, "fanout_inputs_max": 2, "fanout_output_sat_max": 1_000_000}
        self.assertEqual(tx_reject_reason(_pay_many(25, value=1_000_000), wide), None)
        self.assertEqual(tx_reject_reason(_pay_many(25, value=999), wide), "fanout")

    def test_dust_spray_counts_outputs_under_the_line(self):
        flags = {"rejectdustspray": True, "dustspray_count_min": 10, "dustspray_sat_max": 1000}
        self.assertEqual(tx_reject_reason(_pay_many(10, value=999), flags), "dustspray")
        self.assertIsNone(tx_reject_reason(_pay_many(9, value=999), flags))
        self.assertIsNone(tx_reject_reason(_pay_many(10, value=1000), flags))
        self.assertIsNone(tx_reject_reason(_pay_many(10, value=0), flags))
        self.assertIsNone(tx_reject_reason(_pay_many(10, value=999), {"rejectdustspray": False}))

    def test_two_opreturns_are_a_stack(self):
        flags = {"rejectopreturnstack": True, "opreturn_count_min": 2}
        self.assertEqual(tx_reject_reason(_pay_many(0, opreturns=2), flags), "opreturnstack")
        self.assertIsNone(tx_reject_reason(_pay_many(0, opreturns=1), flags))

    def test_a_long_tapscript_is_heavy(self):
        flags = {"rejectheavytapscript": True, "tapscript_bytes_min": 521}
        self.assertEqual(tx_reject_reason(_tapscript_tx(521), flags), "heavytapscript")
        self.assertIsNone(tx_reject_reason(_tapscript_tx(520), flags))

    def test_p2wsh_run_uses_the_saved_count_and_sat_cap(self):
        flags = {"rejectfakeoutputs": True, "fakeoutput_count_min": 3, "fakeoutput_sat_max": 546}
        self.assertEqual(tx_reject_reason(_p2wsh_run(3, 546), flags), "fakeoutput")
        self.assertIsNone(tx_reject_reason(_p2wsh_run(2, 546), flags))
        self.assertIsNone(tx_reject_reason(_p2wsh_run(3, 547), flags))

    def test_empty_runestone_stays_when_the_whitelist_is_on(self):
        off = {"rejectrunestones": True, "whitelist_empty_runestone": False}
        on = {"rejectrunestones": True, "whitelist_empty_runestone": True}
        empty = _one_output(b"\x6a\x5d")
        real = _one_output(b"\x6a\x5d\x01\x00")
        self.assertEqual(tx_reject_reason(empty, off), "runestone")
        self.assertIsNone(tx_reject_reason(empty, on))
        self.assertEqual(tx_reject_reason(real, on), "runestone")

    def test_an_empty_op_return_is_kept_when_that_whitelist_is_on(self):
        empty = _one_output(b"\x6a\x4c\x00")
        off = {"datacarrier": False, "whitelist_empty_opreturn": False}
        on = {"datacarrier": False, "whitelist_empty_opreturn": True}
        self.assertEqual(tx_reject_reason(empty, off), "datacarrier")
        self.assertIsNone(tx_reject_reason(empty, on))
        self.assertEqual(
            tx_reject_reason(_one_output(b"\x6a\x5d"), {**on, "rejectrunestones": True}),
            "runestone",
        )

    def test_a_short_only_op_return_is_a_dust_sweep(self):
        short = _one_output(b"\x6a\x04" + b"dust")
        longer = _one_output(b"\x6a\x05" + b"dusty")
        on = {"datacarrier": False, "whitelist_dust_sweep": True}
        self.assertIsNone(tx_reject_reason(short, on))
        self.assertEqual(tx_reject_reason(longer, on), "datacarrier")
        self.assertEqual(tx_reject_reason(short, {"datacarrier": False}), "datacarrier")

    def test_plain_op_return_text_and_bytes_are_marked_and_named_prefixes_are_not(self):
        text = _one_output(b"\x6a\x05hello")
        data = _one_output(b"\x6a\x02\x00\xff")
        self.assertEqual(tx_reject_reason(text, {"rejectopreturntext": True}), "opreturntext")
        self.assertIsNone(tx_reject_reason(text, {"rejectopreturntext": False}))
        self.assertEqual(tx_reject_reason(data, {"rejectopreturndata": True}), "opreturndata")
        self.assertIsNone(tx_reject_reason(data, {"rejectopreturntext": True}))
        babylon = _one_output(b"\x6a\x05bbn1x")
        self.assertEqual(tx_reject_reason(babylon, {"rejectbabylon": True}), "babylon")
        self.assertIsNone(tx_reject_reason(babylon, {"rejectopreturntext": True}))
        core = _one_output(b"\x6a\x04SAT+")
        self.assertEqual(tx_reject_reason(core, {"rejectcoredao": True}), "coredao")
        self.assertIsNone(tx_reject_reason(core, {"rejectopreturndata": True}))

    def test_omni_counterparty_stamps_and_json_tokens_use_their_prefixes(self):
        def opreturn(payload: bytes) -> bytes:
            return _one_output(b"\x6a" + bytes([len(payload)]) + payload)

        omni = opreturn(b"omni")
        party = opreturn(b"CNTRPRTY")
        stamp = opreturn(b"stamp:")
        token = opreturn(b'{"p":1x}')
        other = opreturn(b'{"op":"ab"}')
        self.assertEqual(tx_reject_reason(omni, {"rejecttokenmessages": True}), "token")
        self.assertIsNone(tx_reject_reason(omni, {}))
        self.assertEqual(tx_reject_reason(party, {"rejectcounterparty": True}), "token")
        self.assertIsNone(tx_reject_reason(party, {"rejectstamps": True}))
        self.assertIsNone(tx_reject_reason(opreturn(b"CNTRPRT"), {"rejectcounterparty": True}))
        self.assertEqual(tx_reject_reason(stamp, {"rejectstamps": True}), "token")
        self.assertIsNone(tx_reject_reason(stamp, {"rejectcounterparty": True}))
        self.assertEqual(tx_reject_reason(token, {"rejecttokenmessages": True}), "token")
        self.assertIsNone(tx_reject_reason(other, {"rejecttokenmessages": True}))
        late = b"{" + (b"x" * 47) + b'"p":1'
        self.assertIsNone(tx_reject_reason(opreturn(late), {"rejecttokenmessages": True}))

    def test_cat21_dead_branch_bare_envelope_and_bare_inscription(self):
        plain = _one_output(b"\x00\x14" + b"\x11" * 20)
        cat = plain[:-4] + (21).to_bytes(4, "little")
        self.assertEqual(tx_reject_reason(cat, {"rejectparasites": True}), "parasite")
        self.assertIsNone(tx_reject_reason(cat, {"rejectparasites": False}))
        self.assertIsNone(tx_reject_reason(plain, {"rejectparasites": True}))

        false_if = _one_output(b"\x00\x63")
        true_notif = _one_output(b"\x51\x64")
        decided = _one_output(b"\x74\x92\x64")
        self.assertEqual(tx_reject_reason(false_if, {"rejectdeadbranches": True}), "deadbranch")
        self.assertEqual(tx_reject_reason(true_notif, {"rejectdeadbranches": True}), "deadbranch")
        self.assertIsNone(tx_reject_reason(false_if, {"rejectdeadbranches": False}))
        self.assertIsNone(tx_reject_reason(decided, {"rejectdeadbranches": True}))

        envelope = _one_output(b"\x03abc\x75")
        signed = _one_output(b"\x03abc\xac\x75")
        self.assertEqual(tx_reject_reason(envelope, {"rejectbareenvelopes": True}), "bareenvelope")
        self.assertIsNone(tx_reject_reason(envelope, {"rejectbareenvelopes": False}))
        self.assertIsNone(tx_reject_reason(signed, {"rejectbareenvelopes": True}))

        bare = _one_output(b"\x03ord\x6d")
        wrapped = _one_output(b"\x00\x63\x03ord\x68\x6d")
        self.assertEqual(tx_reject_reason(bare, {"rejectbareinscription": True}), "bareinscription")
        self.assertIsNone(tx_reject_reason(bare, {"rejectbareinscription": False}))
        self.assertIsNone(tx_reject_reason(wrapped, {"rejectbareinscription": True}))

    def test_bip47_notice_and_acme_tag(self):
        def opreturn(payload: bytes) -> bytes:
            script = b"\x6a\x4c" + bytes([len(payload)]) + payload if len(payload) > 75 else b"\x6a" + bytes([len(payload)]) + payload
            return _one_output(script)

        code = bytes([0x01, 0x00, 0x02]) + b"\x11" * 32 + b"\x22" * 32 + b"\x00" * 13
        self.assertEqual(len(code), 80)
        notice = opreturn(code)
        short = opreturn(code[:-1])
        bad_sign = opreturn(bytes([0x01, 0x00, 0x04]) + code[3:])
        self.assertEqual(tx_reject_reason(notice, {"rejectbip47": True}), "bip47")
        self.assertIsNone(tx_reject_reason(notice, {"rejectbip47": False}))
        self.assertIsNone(tx_reject_reason(short, {"rejectbip47": True}))
        self.assertIsNone(tx_reject_reason(bad_sign, {"rejectbip47": True}))

        acme = opreturn(b"ACME")
        stamp = opreturn(b"stamp:")
        self.assertEqual(tx_reject_reason(acme, {"rejectacme": True}), "acme")
        self.assertIsNone(tx_reject_reason(acme, {"rejectacme": False}))
        self.assertIsNone(tx_reject_reason(acme, {"rejectstamps": True}))
        self.assertIsNone(tx_reject_reason(stamp, {"rejectacme": True}))

    def test_stacks_commit_and_inscription_envelope(self):
        def opreturn(payload: bytes) -> bytes:
            return _one_output(b"\x6a" + bytes([len(payload)]) + payload)

        stacks = opreturn(b"X2" + b"\x11" * 8)
        other = opreturn(b"X1commit")
        self.assertEqual(tx_reject_reason(stacks, {"rejectstacks": True}), "stacks")
        self.assertIsNone(tx_reject_reason(stacks, {"rejectstacks": False}))
        self.assertIsNone(tx_reject_reason(other, {"rejectstacks": True}))

        envelope = _one_output(b"\x00\x63\x03ord\x68")
        self.assertEqual(tx_reject_reason(envelope, {"rejectinscription": True}), "inscription")
        self.assertIsNone(tx_reject_reason(envelope, {"rejectinscription": False}))
        self.assertEqual(tx_reject_reason(envelope, {"rejecttokens": True}), "token")
        self.assertEqual(tx_reject_reason(envelope, {"rejectinscription": True, "rejectdeadbranches": True}), "inscription")

    def test_many_signature_checks_use_the_nodes_count(self):
        raw = _one_output(b"\x00\x14" + b"\x11" * 20)
        flags = {"rejectmanysigs": True, "manysigs_min": 100}
        self.assertEqual(tx_reject_reason(raw, flags, sigops=100), "manysigs")
        self.assertIsNone(tx_reject_reason(raw, flags, sigops=99))
        self.assertIsNone(tx_reject_reason(raw, {"rejectmanysigs": False, "manysigs_min": 100}, sigops=100))

    def test_a_32_byte_commitment_is_not_data_carrier_spam(self):
        off = {"datacarrier": False, "whitelist_commitment_32": False}
        on = {"datacarrier": False, "whitelist_commitment_32": True}
        commit = _one_output(b"\x6a\x20" + b"\xab" * 32)
        self.assertEqual(tx_reject_reason(commit, off), "datacarrier")
        self.assertIsNone(tx_reject_reason(commit, on))

    def test_consolidation_is_not_dust(self):
        off = {"dust_sat_per_kvb": 3000, "whitelist_consolidation": False, "consolidation_inputs_min": 25, "consolidation_outputs_max": 3}
        on = dict(off, whitelist_consolidation=True)
        raw = _pay_many(1, inputs=25, value=1)
        self.assertEqual(tx_reject_reason(raw, off), "dust")
        self.assertIsNone(tx_reject_reason(raw, on))

    def test_sift_dust_line_can_be_turned_off(self):
        raw = _pay_many(1, value=1)
        on = {"dust_sat_per_kvb": 3000, "dust_sift": True}
        off = {"dust_sat_per_kvb": 3000, "dust_sift": False}
        self.assertEqual(tx_reject_reason(raw, on), "dust")
        self.assertIsNone(tx_reject_reason(raw, off))

    def test_swap_memo_prefix(self):
        raw = _one_output(b"\x6a\x04=:x\x00")
        self.assertEqual(tx_reject_reason(raw, {"rejectswapmemo": True}), "swapmemo")
        self.assertIsNone(tx_reject_reason(raw, {"rejectswapmemo": False}))

    def test_a_child_paying_the_package_clears_only_the_fee_mark(self):
        raw = _pay_many(1, value=10000)
        flags = {
            "minfee_sift": True,
            "minfeerate_sat_vb": 1,
            "whitelist_package_paid": True,
            "package_paid_sat_vb": 1,
        }
        self.assertEqual(tx_reject_reason(raw, flags, fee=10, weight=400), "minfeerate")
        self.assertIsNone(tx_reject_reason(
            raw, flags, fee=10, weight=400, package_fee_sat=300, package_vsize=100,
        ))
        dusty = dict(flags, dust_sift=True, dust_sat_per_kvb=3000)
        self.assertEqual(tx_reject_reason(
            _pay_many(1, value=1), dusty, fee=10, weight=400, package_fee_sat=300, package_vsize=100,
        ), "dust")
        self.assertEqual(whitelist_items(
            raw, flags, fee=10, weight=400, package_fee_sat=300, package_vsize=100,
        ), 1)

    def test_zero_fee_ark_parent_is_kept_and_a_high_fee_anchor_is_not(self):
        # version 3, one input, a 1-sat p2wpkh (dust) and one zero pay-to-anchor.
        raw = bytes.fromhex(
            "03000000"
            "01"
            + ("00" * 32)
            + "00000000"
            "00"
            "ffffffff"
            "02"
            "0100000000000000"
            "16"
            "0014"
            + ("00" * 20)
            + "0000000000000000"
            "04"
            "51024e73"
            "00000000"
        )
        flags = {"dust_sat_per_kvb": 30000, "datacarrier": False, "whitelist_ark_zero_anchor": True}
        self.assertIsNone(tx_reject_reason(raw, flags, fee=0))
        self.assertEqual(tx_reject_reason(raw, flags, fee=50_000), "dust")
        flags["whitelist_ark_zero_anchor"] = False
        self.assertEqual(tx_reject_reason(raw, flags, fee=0), "dust")

    def test_anchor_sweeps_use_the_parent_script(self):
        import hashlib
        from spamcore import ANCHOR_SCRIPT, prevout_scripts
        key = b"\x02" + b"\x11" * 32
        witness = b"\x21" + key + bytes.fromhex("ac736460b268")
        p2wsh = b"\x00\x20" + hashlib.sha256(witness).digest()
        signature = b"\x30" + b"\x22" * 70
        lightning = _sweep(b"abc", [[signature, witness]])
        on = {"datacarrier": False, "whitelist_lightning_anchor_sweep": True}
        self.assertIsNone(tx_reject_reason(lightning, on, prevouts=[p2wsh]))
        self.assertEqual(tx_reject_reason(lightning, {"datacarrier": False}, prevouts=[p2wsh]), "datacarrier")
        self.assertEqual(tx_reject_reason(lightning, on, prevouts=[ANCHOR_SCRIPT]), "datacarrier")
        self.assertEqual(tx_reject_reason(lightning, on), "datacarrier")
        self.assertEqual(tx_reject_reason(_sweep(b"abcd", [[signature, witness]]), on, prevouts=[p2wsh]), "datacarrier")
        p2a = _sweep(b"abcd", [[]])
        paid = {"datacarrier": False, "whitelist_p2a_sweep": True}
        self.assertIsNone(tx_reject_reason(p2a, paid, prevouts=[ANCHOR_SCRIPT]))
        self.assertEqual(tx_reject_reason(p2a, paid, prevouts=[p2wsh]), "datacarrier")
        self.assertEqual(tx_reject_reason(_sweep(b"abcde", [[]]), paid, prevouts=[ANCHOR_SCRIPT]), "datacarrier")
        self.assertEqual(whitelist_items(p2a, paid, prevouts=[ANCHOR_SCRIPT]), 1)
        bare = {"datacarrier": True, "permitbaredatacarrier": False, "whitelist_p2a_sweep": True}
        self.assertIsNone(tx_reject_reason(p2a, bare, prevouts=[ANCHOR_SCRIPT]))
        self.assertEqual(tx_reject_reason(p2a, {"datacarrier": True, "permitbaredatacarrier": False}, prevouts=[ANCHOR_SCRIPT]), "baredatacarrier")
        parent = _one_parent([b"\x00\x14" + b"\x22" * 20, ANCHOR_SCRIPT])
        spent = bytes.fromhex("33" * 32)
        looking = _sweep(b"ab", [[]], prev=(spent, 1))
        found = prevout_scripts(looking, lambda txid: parent.hex() if txid == spent[::-1].hex() else None)
        self.assertEqual(found, [ANCHOR_SCRIPT])
        redeem = p2wsh
        script_sig = bytes([len(redeem)]) + redeem
        nested = hashlib.new("ripemd160", hashlib.sha256(redeem).digest()).digest()
        p2sh = b"\xa9\x14" + nested + b"\x87"
        wrapped = _sweep(b"abc", [[signature, witness]], scriptsig=script_sig)
        self.assertIsNone(tx_reject_reason(wrapped, on, prevouts=[p2sh]))
        self.assertEqual(tx_reject_reason(wrapped, on, prevouts=[b"\x00"]), "datacarrier")
        control = b"\xc0" + b"\x22" * 32
        p2tr = b"\x51\x20" + b"\x33" * 32
        leaf = _sweep(b"ab", [[b"\x51", control]])
        self.assertIsNone(tx_reject_reason(leaf, paid, prevouts=[p2tr]))
        self.assertEqual(tx_reject_reason(leaf, paid, prevouts=[ANCHOR_SCRIPT]), "datacarrier")
        delay = _sweep(b"ab", [[b"\x60\xb2", control]])
        self.assertIsNone(tx_reject_reason(delay, paid, prevouts=[p2tr]))
        cltv = _sweep(b"ab", [[b"\x60\xb1", control]])
        self.assertIsNone(tx_reject_reason(cltv, paid, prevouts=[p2tr]))
        signed = _sweep(b"ab", [[b"\x11" * 64, b"\x60\xb2", control]])
        self.assertEqual(tx_reject_reason(signed, paid, prevouts=[p2tr]), "datacarrier")

    def test_powpeg_clears_only_the_fake_multisig_mark(self):
        def multisig(count: int) -> bytes:
            body = bytes([0x51])
            for n in range(count):
                body += b"\x21" + bytes([2]) + bytes([n + 1]) * 32
            return body + bytes([0x50 + count, 0xAE])

        peg = b"\x64" + multisig(11) + b"\x67\x60\xb2\x75" + multisig(2) + b"\x68"
        prefixed = b"\x20" + b"\xab" * 32 + b"\x75" + peg
        pay = b"\x00\x14" + b"\x22" * 20
        bare = multisig(11)
        on = {"rejectfakemultisig": True, "whitelist_powpeg": True, "datacarrier": True}
        self.assertIsNone(tx_reject_reason(_witness_script_tx(peg, pay), on))
        self.assertIsNone(tx_reject_reason(_witness_script_tx(prefixed, pay), on))
        self.assertEqual(tx_reject_reason(_witness_script_tx(peg, pay), {"rejectfakemultisig": True}), "fakemultisig")
        self.assertEqual(tx_reject_reason(_witness_script_tx(bare, pay), on), "fakemultisig")
        ten = multisig(10)
        self.assertIsNone(tx_reject_reason(_witness_script_tx(ten, pay), {"rejectfakemultisig": True}))
        self.assertEqual(
            tx_reject_reason(_witness_script_tx(ten, pay), {"rejectfakemultisig": True, "fakemultisig_keys": 5}),
            "fakemultisig",
        )
        self.assertIsNone(
            tx_reject_reason(_witness_script_tx(ten, pay), {"rejectfakemultisig": True, "fakemultisig_keys": 40}),
        )

    def test_an_unverified_key_is_marked_with_the_fake_multisig_check(self):
        key = b"\x21" + bytes([2]) + b"\x11" * 32
        guard = bytes.fromhex("749264") + key + bytes.fromhex("ac68") + key + bytes.fromhex("51ae")
        flags = {"sift_unverified_key": True}
        self.assertEqual(tx_reject_reason(_witness_script_tx(guard, b"\x00\x14" + b"\x22" * 20), flags), "unverifiedkey")
        dropped = key + bytes.fromhex("ac75")
        self.assertEqual(
            tx_reject_reason(_witness_script_tx(dropped, b"\x00\x14" + b"\x22" * 20, satisfaction=[b""]), flags),
            "unverifiedkey",
        )
        self.assertIsNone(tx_reject_reason(
            _witness_script_tx(dropped, b"\x00\x14" + b"\x22" * 20, satisfaction=[b"\x30" + b"\x11" * 70]),
            flags,
        ))
        leaf = b""
        for n in range(15):
            leaf += b"\x20" + bytes([n + 1]) * 32 + (b"\xac" if n == 0 else b"\xba")
        control = b"\xc0" + b"\x22" * 32
        pay = b"\x00\x14" + b"\x22" * 20
        attacked = _witness_script_tx(leaf, pay, satisfaction=[b"\x11" * 64], control=control)
        self.assertEqual(tx_reject_reason(attacked, flags), "unverifiedkey")
        honest = b"\x20" + b"\x01" * 32 + b"\xad" + b"\x20" + b"\x02" * 32 + b"\xac" + b"\x20" + b"\x03" * 32 + b"\xba"
        kept = _witness_script_tx(honest, pay, satisfaction=[b"\x11" * 64, b"\x22" * 64], control=control)
        self.assertIsNone(tx_reject_reason(kept, flags))
        self.assertIsNone(tx_reject_reason(attacked, {"rejectfakemultisig": True}))

    def test_a_low_fee_parent_with_a_paying_child_is_package_paid(self):
        self.assertTrue(spamcore.paid_by_descendant({}, 17, 155, 500, 200))
        self.assertFalse(spamcore.paid_by_descendant({}, 200, 100, 500, 200))
        on = {"whitelist_package_paid": True}
        self.assertTrue(spamcore.package_paid_clean(on, 17, 155, 500, 200, None))
        self.assertFalse(spamcore.package_paid_clean(on, 17, 155, 500, 200, "fakemultisig"))
        self.assertFalse(spamcore.package_paid_clean({}, 17, 155, 500, 200, None))

    def test_package_paid_lifts_a_clean_parent_and_not_a_spam_parent(self):
        clean = _pay_many(1, value=10000)
        spam = _pay_many(25, value=10000)
        clean_id = "aa" * 32
        spam_id = "bb" * 32
        mixed_id = "cc" * 32
        raws = {clean_id: clean.hex(), spam_id: spam.hex(), mixed_id: clean.hex()}
        kids = {clean_id: [], spam_id: [], mixed_id: [spam_id]}
        entry = {
            "fees": {"base": 0.00000017, "modified": 0.00000017, "descendant": 0.00000500},
            "vsize": 155,
            "weight": 620,
            "sigops": 1,
            "descendantcount": 2,
            "descendantsize": 200,
        }
        calls = []

        class Node:
            def call(self, method, params):
                calls.append((method, params))
                if method == "getrawmempool":
                    return [clean_id, spam_id, mixed_id]
                if method == "getmempoolentry":
                    return dict(entry)
                if method == "getrawtransaction":
                    return raws[params[0]]
                if method == "getmempooldescendants":
                    return list(kids.get(params[0], []))
                if method == "getprioritisedtransactions":
                    return {}
                return None

        flags = {
            "whitelist_package_paid": True,
            "package_paid_sat_vb": 1,
            "minfee_sift": False,
            "rejectfanout": True,
            "fanout_outputs_min": 25,
            "fanout_inputs_max": 2,
        }
        paid = []
        sidecar.scan(
            Node(), flags, sidecar.DEFAULT_DELTA, False, {}, {}, set(), set(), set(), True,
            None, paid, None, 1000,
        )
        boosts = [params for method, params in calls if method == "prioritisetransaction"]
        self.assertEqual(paid, [(clean.hex(), clean_id)])
        self.assertNotIn([clean_id, 0, 1000], boosts)
        self.assertFalse(any(params[0] == clean_id for params in boosts))
        self.assertNotIn([spam_id, 0, 1000], boosts)
        self.assertNotIn([mixed_id, 0, 1000], boosts)
        self.assertIn([spam_id, 0, sidecar.DEFAULT_DELTA], boosts)

    def test_a_whitelist_reverses_an_existing_spam_mark(self):
        clean = _pay_many(1, value=10000)
        clean_id = "aa" * 32
        base = 0.00000017
        marked_fee = base + sidecar.DEFAULT_DELTA / 100_000_000
        entry = {
            "fees": {"base": base, "modified": marked_fee, "descendant": 0.00000500},
            "vsize": 155,
            "weight": 620,
            "sigops": 1,
            "descendantcount": 2,
            "descendantsize": 200,
        }
        calls = []

        class Node:
            def call(self, method, params):
                calls.append((method, params))
                if method == "getrawmempool":
                    return [clean_id]
                if method == "getmempoolentry":
                    return dict(entry)
                if method == "getrawtransaction":
                    return clean.hex()
                if method == "getmempooldescendants":
                    return []
                if method == "getprioritisedtransactions":
                    return {clean_id: {"fee_delta": sidecar.DEFAULT_DELTA}}
                return None

        flags = {
            "whitelist_package_paid": True,
            "package_paid_sat_vb": 1,
            "minfee_sift": False,
        }
        sidecar.scan(
            Node(), flags, sidecar.DEFAULT_DELTA, False, {}, {}, set(), set(), set(), True,
            None, [], None, 1000,
        )
        boosts = [params for method, params in calls if method == "prioritisetransaction" and params[0] == clean_id]
        self.assertEqual(boosts, [[clean_id, 0, -sidecar.DEFAULT_DELTA]])

    def test_a_received_ark_set_is_inserted_parent_then_child(self):
        class Fake:
            def __init__(self):
                self.calls = []

            def call(self, method, params):
                self.calls.append((method, params))
                if method == "decoderawtransaction":
                    raw = params[0]
                    if raw == "aa":
                        return {"txid": "parent", "vin": [{"txid": "coin"}]}
                    return {"txid": "child", "vin": [{"txid": "parent"}]}
                if method == "sendrawtransaction":
                    return params[0]
                raise RuntimeError(f"{method}: unknown")

        node = Fake()
        result = sidecar.submit_package(node, {"shape": "WLS-1", "parent": "aa", "child": "bb", "extra": []})
        self.assertEqual(result, "added added")
        self.assertEqual(node.calls[2][0], "sendrawtransaction")
        self.assertEqual(node.calls[2][1][0], "aa")
        self.assertEqual(node.calls[2][1][3], sidecar.ARK_IGNORE)
        self.assertEqual(node.calls[3][1][0], "bb")
        self.assertEqual(node.calls[3][1][3], [])

        class Conflict(Fake):
            def call(self, method, params):
                if method == "sendrawtransaction":
                    raise RuntimeError("sendrawtransaction: txn-mempool-conflict")
                return super().call(method, params)

        stopped = sidecar.submit_package(Conflict(), {"shape": "WLS-1", "parent": "aa", "child": "bb", "extra": []})
        self.assertIn("conflict", stopped)
        self.assertTrue(stopped.endswith("stopped"))

    def test_ark_package_uses_the_anchor_child(self):
        from spamcore import ANCHOR_SCRIPT
        parent = _one_output(b"\x51\x20" + b"\x11" * 32)  # not the anchor; build a two-output tx below
        # parent spends nothing we care about; child spends vout 1 of txid 22..22
        child = _sweep(b"", [[]], prev=(bytes.fromhex("22" * 32), 1))
        parent_hex = (b"\x02\x00\x00\x00" + b"\x01" + b"\x11" * 32 + b"\x00\x00\x00\x00" + b"\x00" + b"\xff\xff\xff\xff"
            + b"\x02"
            + (1000).to_bytes(8, "little") + b"\x22" + b"\x51\x20" + b"\x33" * 32
            + (0).to_bytes(8, "little") + bytes([len(ANCHOR_SCRIPT)]) + ANCHOR_SCRIPT
            + b"\x00\x00\x00\x00").hex()

        class Fake:
            def call(self, method, params):
                return child.hex() if params[0] == "child" else "00"

        found = sidecar.anchor_child_hex(Fake(), "22" * 32, parent_hex, ["other", "child"])
        self.assertEqual(found, child.hex())

    def test_each_paid_chain_is_its_own_package(self):
        sets = sidecar.paid_sets({
            "parent-a": {"mid", "child-a"},
            "mid": {"child-a"},
            "parent-b": {"child-b"},
        })
        self.assertEqual(sets, [["parent-a", "child-a", "mid"], ["parent-b", "child-b"]])
        one = sidecar.paid_sets({"only": set()})
        self.assertEqual(one, [["only"]])

    def test_delta_must_be_negative(self):
        self.assertLess(sidecar.DEFAULT_DELTA, -(50 * 100_000_000))

    def test_whitelist_priority_tops_up_to_1000_once(self):
        self.assertEqual(sidecar.WHITELIST_DELTA, 1000)
        self.assertEqual(sidecar.priority_top_up(0, 1000), 1000)
        self.assertEqual(sidecar.priority_top_up(240, 1000), 760)
        self.assertEqual(sidecar.priority_top_up(1000, 1000), 0)
        self.assertEqual(sidecar.priority_top_up(1500, 1000), 0)
        spam = sidecar.DEFAULT_DELTA
        self.assertEqual(sidecar.whitelist_priority_add(0, 1000, spam), 1000)
        self.assertEqual(sidecar.whitelist_priority_add(-240, 1000, spam), 1240)
        self.assertEqual(sidecar.whitelist_priority_add(spam, 1000, spam), -spam + 1000)
        self.assertEqual(sidecar.whitelist_priority_add(spam * 4, 1000, spam), -spam * 4 + 1000)
        self.assertEqual(sidecar.whitelist_priority_add(spam, 0, spam), -spam)
        self.assertEqual(sidecar.whitelist_priority_add(0, 0, spam), 0)

    def test_a_saved_bonus_is_removed_when_the_tx_leaves(self):
        from pathlib import Path
        txid = "cd" * 32
        calls = []

        class Node:
            def call(self, method, params):
                calls.append((method, params))
                if method == "getrawmempool":
                    return []
                return None

        bonuses = {txid: 1000}
        sidecar.scan(
            Node(), {}, sidecar.DEFAULT_DELTA, False, {}, {}, set(), set(), set(), True,
            None, [], set(bonuses), 1000, bonuses,
        )
        self.assertEqual(calls[-1], ("prioritisetransaction", [txid, 0, -1000]))
        self.assertEqual(bonuses, {})
        path = sidecar.bonus_path({"peers_file": "/data/sidecar.peers.json"}, Path("/data/config.json"))
        self.assertEqual(path, Path("/data/sidecar.boosted.json"))
        import tempfile
        with tempfile.TemporaryDirectory() as tmp:
            saved = Path(tmp) / "sidecar.boosted.json"
            sidecar.save_bonuses(saved, {"ab" * 32: 1000})
            self.assertEqual(sidecar.load_bonuses(saved), {"ab" * 32: 1000})

    def test_dry_run_prints_each_mark_once(self):
        import io
        from contextlib import redirect_stdout
        raw = _pay_many(1, value=1).hex()
        txid = "ab" * 32

        class Node:
            def call(self, method, params):
                if method == "getrawmempool":
                    return [txid]
                if method == "getmempoolentry":
                    return {"fees": {"base": 0.00001, "modified": 0.00001}, "weight": 400, "descendantcount": 1}
                if method == "getrawtransaction":
                    return raw
                if method == "getmempooldescendants":
                    return []
                if method == "prioritisetransaction":
                    raise AssertionError("dry run called the node")
                raise RuntimeError(method)

        marked = {}
        decided = {}
        flags = {"dust_sat_per_kvb": 3000}
        buf = io.StringIO()
        with redirect_stdout(buf):
            sidecar.scan(Node(), flags, sidecar.DEFAULT_DELTA, True, decided, marked, set(), set(), set(), True)
            sidecar.scan(Node(), flags, sidecar.DEFAULT_DELTA, True, decided, marked, set(), set(), set(), False)
            decided[txid] = "fanout"
            sidecar.scan(Node(), flags, sidecar.DEFAULT_DELTA, True, decided, marked, set(), set(), set(), False)
            decided[txid] = None
            sidecar.scan(Node(), flags, sidecar.DEFAULT_DELTA, True, decided, marked, set(), set(), set(), False)
            sidecar.scan(Node(), flags, sidecar.DEFAULT_DELTA, True, decided, marked, set(), set(), set(), False)
        text = buf.getvalue()
        self.assertEqual(text.count("would mark"), 2)
        self.assertEqual(text.count("would unmark"), 1)
        self.assertNotIn(txid, marked)

    def test_a_child_is_marked_with_its_parent_and_unmarked_with_it(self):
        want = sidecar.wanted_marks(
            {"aa": "dust", "bb": None},
            {"aa": ["bb", "cc"]},
        )
        self.assertEqual(want, {"aa": "dust", "bb": "child of dust", "cc": "child of dust"})

    def test_turning_a_rule_off_removes_the_mark(self):
        txid = "ab" * 32
        calls = []

        class Node:
            def call(self, method, params):
                calls.append((method, params))
                if method == "getrawmempool":
                    return [txid]
                if method == "getmempoolentry":
                    return {"fees": {"base": 0.0001, "modified": 0.0001 - 10_000_000}, "weight": 400, "sigops": 1}
                if method == "getrawtransaction":
                    return "00"
                if method == "getmempooldescendants":
                    return []
                return None

        marked = {}
        sidecar.scan(Node(), {}, sidecar.DEFAULT_DELTA, False, {}, marked, set(), set(), set(), True)
        self.assertEqual(calls[-1][0], "prioritisetransaction")
        self.assertEqual(calls[-1][2] if False else calls[-1][1][2], -sidecar.DEFAULT_DELTA)
        self.assertEqual(marked, {})

    def test_reload_notices_a_new_file(self):
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "rules.json"
            path.write_text(json.dumps({"rejecttokens": False}))
            first = sidecar.rules_stamp(path)
            path.write_text(json.dumps({"rejecttokens": True}))
            second = sidecar.rules_stamp(path)
            self.assertNotEqual(first, second)
            self.assertTrue(sidecar.load_json(path)["rejecttokens"])


    def test_witness_multisig_sigops_are_counted_without_the_node(self):
        # 1-of-11 P2WSH: ten 5-byte pushes, then the real key. Knots accepts it.
        # getmempoolentry has no sigop field, so the count has to come from the witness.
        # Eleven witness sigops at 20 bytes each need vsize * 4 below 220.
        script = b"\x51"
        for n in range(10):
            script += b"\x05" + bytes([n + 1]) * 5
        script += b"\x21" + b"\x02" + b"\x11" * 32 + b"\x5b\xae"
        pay = b"\x00\x14" + b"\x22" * 20
        raw = _witness_script_tx(script, pay, satisfaction=[b"", b"\x30" + b"\x11" * 70])
        self.assertEqual(spamcore._accurate_sigops(script), 11)
        flags = {"bytespersigop": 20}
        self.assertEqual(tx_reject_reason(raw, flags, weight=200), "bytespersigop")
        self.assertIsNone(tx_reject_reason(raw, flags, weight=220))
        self.assertIsNone(tx_reject_reason(raw, flags, weight=400))
        self.assertIsNone(tx_reject_reason(raw, {"bytespersigop": 0}, weight=200))

    def test_p2pkh_pubkey_is_not_counted_as_a_redeem_script(self):
        # The reported payments are ordinary P2PKH. A 0xAE byte inside the
        # pubkey is not OP_CHECKMULTISIG, and there is no P2SH prevout.
        pubkey = b"\x02" + b"\xae" + b"\x11" * 31
        sig = b"\x30" + b"\x11" * 70
        script_sig = bytes([len(sig)]) + sig + bytes([len(pubkey)]) + pubkey
        out = b"\x76\xa9\x14" + b"\x22" * 20 + b"\x88\xac"
        raw = b"\x01\x00\x00\x00" + bytes([1])
        raw += b"\x11" * 32 + b"\x00\x00\x00\x00" + _item(script_sig) + b"\xff\xff\xff\xff"
        raw += bytes([1]) + (1000).to_bytes(8, "little") + bytes([len(out)]) + out + b"\x00\x00\x00\x00"
        flags = {"bytespersigop": 20}
        self.assertIsNone(tx_reject_reason(raw, flags, weight=888))
        self.assertIsNone(tx_reject_reason(raw, flags, weight=888, prevouts=[out]))

    def test_nested_sigops_count_only_for_the_matching_p2sh(self):
        redeem = b"\xae"
        script_sig = bytes([len(redeem)]) + redeem
        out = b"\x00\x14" + b"\x22" * 20
        raw = b"\x01\x00\x00\x00" + bytes([1])
        raw += b"\x11" * 32 + b"\x00\x00\x00\x00" + _item(script_sig) + b"\xff\xff\xff\xff"
        raw += bytes([1]) + (1000).to_bytes(8, "little") + bytes([len(out)]) + out + b"\x00\x00\x00\x00"
        flags = {"bytespersigop": 20}
        prev = spamcore._p2sh(redeem)
        self.assertEqual(tx_reject_reason(raw, flags, weight=200, prevouts=[prev]), "bytespersigop")
        self.assertIsNone(tx_reject_reason(raw, flags, weight=200))
        self.assertIsNone(tx_reject_reason(raw, flags, weight=200, prevouts=[out]))
        self.assertIsNone(tx_reject_reason(raw, flags, weight=8000, prevouts=[prev]))

    def test_known_script_whitelists(self):
        from spamcore import _known_script, _p2sh

        def key(n: int) -> bytes:
            return b"\x21" + bytes([2]) + bytes([n]) * 32

        def xonly(n: int) -> bytes:
            return b"\x20" + bytes([n]) * 32

        pay = b"\x00\x14" + b"\x22" * 20
        control = b"\xc0" + b"\x33" * 32
        house = {"rejectfakemultisig": True, "rejectdeadbranches": True, "sift_unverified_key": True}
        example = json.loads(Path("rules.json.example").read_text())

        def kept(script: bytes, slug: str, flag: str, **kwargs) -> None:
            self.assertEqual(_known_script(script), slug)
            self.assertIs(example[flag], False)
            on = {**house, flag: True}
            self.assertIsNone(tx_reject_reason(_witness_script_tx(script, pay, **kwargs), on))
            broken = b"\x00\x63" + script
            self.assertEqual(_known_script(broken), None)
            self.assertEqual(tx_reject_reason(_witness_script_tx(broken, pay, **kwargs), on), "deadbranch")

        leading = b"\x51\xb2\x75\x51"
        trailing = b"\x51\x02\x80\x00\xb1\x75"
        def compressed(n: int) -> bytes:
            return b"\x21" + bytes([2]) + bytes([n]) * 32

        def fed_multi(threshold: int, count: int) -> bytes:
            body = bytes([0x50 + threshold])
            for n in range(count):
                body += compressed(n + 1)
            return body + bytes([0x50 + count, 0xAE])

        federation = fed_multi(11, 11) + b"\x73\x64\x51\xb2\x69" + fed_multi(2, 3) + b"\x68"
        self.assertEqual(_known_script(federation), "liquid-federation")
        self.assertIs(example["whitelist_liquid_federation"], False)
        self.assertEqual(tx_reject_reason(_witness_script_tx(federation, pay), {"rejectfakemultisig": True}), "fakemultisig")
        self.assertIsNone(tx_reject_reason(_witness_script_tx(federation, pay), {"rejectfakemultisig": True, "whitelist_liquid_federation": True}))
        broken = fed_multi(11, 11) + b"\x73\x64\x51\xb2" + fed_multi(2, 3) + b"\x68"
        self.assertIsNone(_known_script(broken))
        self.assertEqual(tx_reject_reason(_witness_script_tx(broken, pay), {"rejectfakemultisig": True, "whitelist_liquid_federation": True}), "fakemultisig")

        bare_key = b"\x51\xb2\x75\x41" + b"\x04" + b"\x22" * 64 + b"\xac"
        bare_flag = {"whitelist_miniscript_behind_check": True}
        self.assertEqual(_known_script(bare_key), "miniscript-behind-check")
        self.assertFalse(spamcore._excused(bare_key, bare_flag, p2sh=False))
        self.assertTrue(spamcore._excused(bare_key, bare_flag, p2sh=True))
        self.assertEqual(tx_reject_reason(_witness_script_tx(b"\x00\x63" + bare_key, pay), {**bare_flag, "rejectdeadbranches": True}), "deadbranch")

        kept(leading, "miniscript-behind-check", "whitelist_miniscript_behind_check")
        kept(trailing, "miniscript-behind-check", "whitelist_miniscript_behind_check")
        self.assertIsNone(_known_script(b"\x51\xb2\x75\x52"))

        local = b"\x63" + key(1) + b"\x67\x51\xb2\x75" + key(2) + b"\x68\xac"
        kept(local, "bolt3-to-local", "whitelist_bolt3_to_local")
        self.assertIsNone(_known_script(b"\x63" + b"\x21" + b"\x04" + b"\x11" * 32 + local[35:]))

        def h20(n: int) -> bytes:
            return bytes([20]) + bytes([n]) * 20

        def htlc(received: bool, anchor: bool) -> bytes:
            body = b"\x76\xa9" + h20(1) + b"\x87\x63\xac\x67" + key(2) + b"\x7c\x82\x01\x20\x87"
            if received:
                body += b"\x63\xa9" + h20(4) + b"\x88\x52\x7c" + key(3) + b"\x52\xae\x67\x75\x03\xa0\xbb\x0d\xb1\x75\xac\x68"
            else:
                body += b"\x64\x75\x52\x7c" + key(3) + b"\x52\xae\x67\xa9" + h20(4) + b"\x88\xac\x68"
            if anchor:
                body += b"\x51\xb2\x75"
            return body + b"\x68"

        for received in (False, True):
            for anchor in (False, True):
                kept(htlc(received, anchor), "bolt3-htlc", "whitelist_bolt3_htlc")
        self.assertIsNone(_known_script(htlc(False, False)[:-1] + b"\x01\x01\xb2\x75\x68"))
        self.assertIsNone(_known_script(htlc(False, False).replace(b"\x82\x01\x20\x87", b"\x82\x01\x21\x87", 1)))
        self.assertIsNone(_known_script(htlc(True, True).replace(b"\x51\xb2\x75\x68", b"\x51\xb1\x75\x68", 1)))

        revoke = xonly(1) + b"\x75" + xonly(2) + b"\xac"
        kept(revoke, "lnd-revocation", "whitelist_lnd_revocation", control=control)
        self.assertIsNone(_known_script(xonly(1) + b"\x75" + key(2) + b"\xac"))

        csv_form = b"\x63\x51\xb2\x75\x67" + key(3) + b"\xad\x68" + key(4) + b"\xac"
        cltv_form = b"\x63\x51\xb1\x75\x67" + key(3) + b"\xad\x68" + key(4) + b"\xac"
        kept(csv_form, "phoenix-swap-in", "whitelist_phoenix_swap_in")
        kept(cltv_form, "phoenix-swap-in", "whitelist_phoenix_swap_in")
        self.assertIsNone(_known_script(b"\x63\x51\xb2\x75\x67" + key(3) + b"\xac\x68" + key(4) + b"\xac"))

        boltz = b"\x82\x01\x20\x87\x63\xa9\x14" + b"\xab" * 20 + b"\x88" + key(5) + b"\x67\x75\x51\xb1\x75" + key(6) + b"\x68\xac"
        kept(boltz, "boltz-swap", "whitelist_boltz_swap")
        self.assertIsNone(_known_script(b"\x82\x01\x20\x87\x63\xa8\x20" + b"\xab" * 32 + boltz[28:]))

        chosen = b"\x01\x07\x88\x63" + key(7) + b"\xac\x67\x53" + b"".join(key(10 + n) for n in range(5)) + b"\x55\xae\x68"
        kept(chosen, "selector-federation", "whitelist_selector_federation")
        wide = b"\x01\x07\x88\x63" + key(7) + b"\xac\x67\x53" + b"".join(key(10 + n) for n in range(11)) + b"\x5b\xae\x68"
        self.assertEqual(tx_reject_reason(_witness_script_tx(wide, pay), {**house, "whitelist_selector_federation": True}), "fakemultisig")

        def push(data: bytes) -> bytes:
            size = len(data)
            if size <= 75:
                return bytes([size]) + data
            if size <= 255:
                return bytes([76, size]) + data
            return b"\x4d" + size.to_bytes(2, "little") + data

        def multisig(count: int, uncompressed: bool = False) -> bytes:
            body = bytes([0x50 + count])
            for n in range(count):
                if uncompressed:
                    body += b"\x41" + b"\x04" + bytes([n + 1]) * 64
                else:
                    body += key(n + 1)
            return body + bytes([0x50 + count, 0xAE])

        eleven = multisig(11)
        self.assertEqual(_known_script(eleven), "legacy-p2sh-multisig")
        script_sig = b"\x00" + push(b"\x30" + b"\x11" * 70) + push(eleven)
        raw = b"\x01\x00\x00\x00\x01"
        raw += b"\x11" * 32 + b"\x00\x00\x00\x00" + _item(script_sig) + b"\xff\xff\xff\xff"
        raw += b"\x01" + (1000).to_bytes(8, "little") + _item(pay) + b"\x00\x00\x00\x00"
        parent = _p2sh(eleven)
        flagged = {**house, "whitelist_legacy_p2sh_multisig": True}
        self.assertEqual(tx_reject_reason(raw, house, prevouts=[parent]), "fakemultisig")
        self.assertIsNone(tx_reject_reason(raw, flagged, prevouts=[parent]))
        self.assertEqual(tx_reject_reason(raw, flagged, prevouts=[b"\x00"]), "fakemultisig")
        self.assertEqual(tx_reject_reason(raw, flagged), "fakemultisig")
        self.assertEqual(tx_reject_reason(_witness_script_tx(eleven, pay), flagged), "fakemultisig")
        small = multisig(2)
        self.assertEqual(_known_script(small), "legacy-p2sh-multisig")
        self.assertIsNone(_known_script(multisig(2) + b"\x75"))
        bare = multisig(11, uncompressed=True)
        self.assertEqual(_known_script(bare), "legacy-p2sh-multisig")
        bare_sig = b"\x00" + push(bare)
        bare_tx = b"\x01\x00\x00\x00\x01" + b"\x11" * 32 + b"\x00\x00\x00\x00" + _item(bare_sig) + b"\xff\xff\xff\xff"
        bare_tx += b"\x01" + (1000).to_bytes(8, "little") + _item(pay) + b"\x00\x00\x00\x00"
        self.assertIsNone(tx_reject_reason(bare_tx, house, prevouts=[_p2sh(bare)]))

        def threshold(adds: int, compare: bytes = b"") -> bytes:
            body = xonly(1) + b"\xad" + xonly(2) + b"\xac"
            for n in range(adds):
                body += xonly(3 + n) + b"\xba"
            return body + compare

        leaf = threshold(12, bytes([0x51]) + b"\x9c")
        greater = threshold(1, bytes([0x52]) + b"\xa2")
        plain = threshold(1)
        equal = threshold(1, bytes([0x51]) + b"\x87")
        for script in (leaf, greater, plain, equal):
            self.assertEqual(_known_script(script), "tapscript-threshold")
        flagged = {**house, "whitelist_tapscript_threshold": True}
        spent = _witness_script_tx(leaf, pay, satisfaction=[b"\x11" * 64], control=control)
        self.assertEqual(tx_reject_reason(spent, house), "unverifiedkey")
        self.assertIsNone(tx_reject_reason(spent, flagged))
        self.assertEqual(tx_reject_reason(_witness_script_tx(leaf + b"\x75", pay, satisfaction=[b"\x11" * 64], control=control), flagged), "unverifiedkey")
        honest = _witness_script_tx(plain, pay, satisfaction=[b"\x11" * 64, b"\x22" * 64], control=control)
        self.assertIsNone(tx_reject_reason(honest, house))

        one = xonly(9) + b"\xad\x04tag!"
        two = xonly(9) + b"\xad" + xonly(8) + b"\xad" + b"\x20" + b"\x44" * 32
        branch = xonly(9) + b"\xac\x63\x04tag!\x68"
        kept(one, "tagged-key", "whitelist_tagged_key", control=control)
        kept(two, "tagged-key", "whitelist_tagged_key", control=control)
        kept(branch, "tagged-key", "whitelist_tagged_key", control=control)
        self.assertIsNone(_known_script(xonly(9) + b"\xad" + b"\x21" + b"\x11" * 33))


class CookieTest(unittest.TestCase):
    def test_a_new_cookie_after_a_node_restart_is_read_again(self):
        import base64
        import threading
        from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

        good = {"auth": ""}

        class Rpc(BaseHTTPRequestHandler):
            def log_message(self, *args):
                pass

            def do_POST(self):
                body = self.rfile.read(int(self.headers["Content-Length"]))
                if self.headers.get("Authorization") != good["auth"]:
                    self.send_response(401)
                    self.end_headers()
                    return
                req = json.loads(body)
                out = [{"id": r["id"], "result": [], "error": None} for r in req] if isinstance(req, list) else {"id": req["id"], "result": [], "error": None}
                data = json.dumps(out).encode()
                self.send_response(200)
                self.send_header("Content-Length", str(len(data)))
                self.end_headers()
                self.wfile.write(data)

        def cookie(path, pair):
            path.write_text(pair)
            good["auth"] = "Basic " + base64.b64encode(pair.encode()).decode()

        server = ThreadingHTTPServer(("127.0.0.1", 0), Rpc)
        threading.Thread(target=server.serve_forever, daemon=True).start()
        try:
            with tempfile.TemporaryDirectory() as tmp:
                path = Path(tmp) / ".cookie"
                cookie(path, "__cookie__:one")
                node = sidecar.Node({"rpc_url": f"http://127.0.0.1:{server.server_address[1]}", "cookie_file": str(path)})
                self.assertEqual(node.call("getrawmempool", []), [])
                cookie(path, "__cookie__:two")
                self.assertEqual(node.call("getrawmempool", []), [])
                cookie(path, "__cookie__:three")
                self.assertEqual(node.batch([("getrawmempool", [])]), [[]])
                good["auth"] = "wrong"
                with self.assertRaises(RuntimeError) as err:
                    node.call("getrawmempool", [])
                self.assertIn("HTTP 401", str(err.exception))
        finally:
            server.shutdown()
            server.server_close()


class NodeFilterTest(unittest.TestCase):
    def test_blake_stays_and_two_core_inbound_are_spared(self):
        peers = [
            {"id": 1, "inbound": False, "conntime": 1, "subver": "/Satoshi:29.5.1/Knots:20260508/", "servicesnames": ["BLAKE2B?"]},
            {"id": 2, "inbound": True, "conntime": 10, "subver": "/Satoshi:32.1.0/", "servicesnames": ["WITNESS"]},
            {"id": 3, "inbound": True, "conntime": 20, "subver": "/Satoshi:32.2.0/", "servicesnames": []},
            {"id": 4, "inbound": True, "conntime": 30, "subver": "/Satoshi:33.0.0/", "servicesnames": ["P2P_V2"]},
            {"id": 5, "inbound": True, "conntime": 5, "subver": "/Satoshi:31.1.0/", "servicesnames": ["WITNESS"]},
            {"id": 6, "inbound": True, "conntime": 6, "subver": "/bitcoinj:0.17/", "servicesnames": []},
            {"id": 7, "inbound": False, "conntime": 7, "subver": "/Satoshi:32.1.0/", "servicesnames": []},
            {"id": 8, "inbound": False, "connection_type": "manual", "conntime": 8, "subver": "/Satoshi:32.1.0/KnotsSHA256:20261130/", "servicesnames": []},
        ]
        dropped = {peer["id"] for peer in sidecar.node_filter_drops(peers)}
        self.assertNotIn(1, dropped)
        self.assertNotIn(2, dropped)
        self.assertNotIn(3, dropped)
        self.assertNotIn(8, dropped)
        self.assertEqual(dropped, {4, 5, 6, 7})

    def test_sha256_keeps_its_peers_and_two_blake(self):
        peers = [
            {"id": 1, "inbound": False, "conntime": 1, "subver": "/Satoshi:29.5.1/Knots:20260508/", "servicesnames": ["BLAKE2B"]},
            {"id": 2, "inbound": True, "conntime": 2, "subver": "/Satoshi:29.5.1/Knots:20260508/", "servicesnames": ["BLAKE2B"]},
            {"id": 3, "inbound": True, "conntime": 9, "subver": "/Satoshi:29.5.1/Knots:20260508/", "servicesnames": ["BLAKE2B"]},
            {"id": 4, "inbound": True, "conntime": 4, "subver": "/Satoshi:32.1.0/KnotsSHA256:20261130/", "servicesnames": ["WITNESS"]},
            {"id": 5, "inbound": False, "conntime": 5, "subver": "/Satoshi:32.1.0/", "servicesnames": []},
            {"id": 6, "inbound": False, "connection_type": "manual", "conntime": 1, "subver": "/Satoshi:29.5.1/Knots:20260508/", "servicesnames": ["BLAKE2B"]},
        ]
        dropped = {peer["id"] for peer in sidecar.node_filter_drops(peers, blake=False)}
        self.assertEqual(dropped, {3})
        self.assertTrue(sidecar.chain_uses_blake2b({"difficulty_blake2b": 1}))
        self.assertFalse(sidecar.chain_uses_blake2b({"chain": "main", "blocks": 930000}))

    def test_unknown_chain_skips_the_filter(self):
        class Dead:
            def call(self, name, args):
                raise RuntimeError("rpc down")

        self.assertEqual(sidecar.apply_node_filter(Dead(), [{"id": 1}]), 0)

    def test_filter_pass_runs_without_a_listen_port(self):
        calls = []

        class Node:
            def call(self, name, args):
                calls.append(name)
                if name == "getpeerinfo":
                    return [
                        {"id": 1, "inbound": True, "conntime": 1, "servicesnames": ["BLAKE2B"], "subver": "/Satoshi:29.0.0/"},
                        {"id": 2, "inbound": True, "conntime": 2, "servicesnames": ["BLAKE2B"], "subver": "/Satoshi:29.0.0/"},
                        {"id": 3, "inbound": True, "conntime": 9, "servicesnames": ["BLAKE2B"], "subver": "/Satoshi:29.0.0/"},
                        {"id": 4, "inbound": False, "conntime": 4, "servicesnames": [], "subver": "/Satoshi:28.0.0/"},
                    ]
                if name == "getblockchaininfo":
                    return {"chain": "main", "blocks": 100}
                if name == "disconnectnode":
                    return None
                raise AssertionError(name)

        dropped = sidecar.node_filter_pass(Node(), {})
        self.assertEqual(dropped, 1)
        self.assertEqual(calls, ["getpeerinfo", "getblockchaininfo", "disconnectnode"])
        calls.clear()
        self.assertEqual(sidecar.node_filter_pass(Node(), {"node_filter": False}), 0)
        self.assertEqual(calls, [])
        self.assertEqual(sidecar._NODE_FILTER_SECONDS, 15)


if __name__ == "__main__":
    unittest.main()
