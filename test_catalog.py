"""Catalog persistence between dashboard and marker containers."""
import io
import json
import os
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

import board
import hello
import shape_catalog
import ui


class CatalogTest(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        root = Path(tmp.name)
        self.state = root / "data"
        self.packaged = root / "page" / "shapes.json"
        self.marker = root / "marker" / "shapes.json"
        for path in (self.packaged, self.marker):
            shape_catalog.write_json(path, {"version": 2, "shapes": []})
        env = patch.dict(os.environ, SIFT_DIR=str(self.state))
        env.start()
        self.addCleanup(env.stop)

    def sync(self, *ids, failed=None):
        def fetch(url, timeout):
            name = url.rsplit("/", 1)[1][:-5]
            if name == failed:
                raise OSError("interrupted")
            data = {"ids": ids} if name == "index" else {"id": name, "kind": "spam", "title": name}
            return io.BytesIO(json.dumps(data).encode())

        with patch.object(ui.urllib.request, "urlopen", fetch):
            return ui.sync_shapes(self.packaged)

    def test_shared_readers_and_peer_privacy(self):
        ui.import_private_shape({"id": "private-one", "kind": "spam", "title": "My private definition"}, self.packaged)
        self.assertEqual(self.sync("public-one", "public-one")["added"], ["public-one"])
        rows = board.load_shapes(self.packaged)
        marker = shape_catalog.load(self.marker, self.state)
        self.assertEqual(marker["shapes"], rows)
        self.assertEqual({r["id"] for r in rows}, {"private-one", "public-one"})
        peers = hello.Directory("test", "", marker["version"], self.state / "peers.json", chain_id="test")
        peers.catalog_shapes = rows
        self.assertEqual(peers.inv(), ["public-one"])
        self.assertEqual(peers.data_for(["private-one"]), [])
        self.assertEqual([row["id"] for row in peers.offer_for(["spam"])["shapes"]], ["public-one"])
        self.assertEqual(self.packaged.read_bytes(), self.marker.read_bytes())
        seed = self.marker.with_name("shapes.seed.json")
        self.assertEqual([r["id"] for r in board.load_shapes(seed)], ["private-one"])

    def test_retry_and_upgrade(self):
        self.assertEqual(self.sync("one")["added"], ["one"])
        self.assertIn("error", self.sync("one", "two", "three", failed="three"))
        self.assertEqual([r["id"] for r in board.load_shapes(self.packaged)], ["one"])
        self.assertEqual(self.sync("one", "two", "three")["added"], ["two", "three"])
        shape_catalog.write_json(self.packaged, {"shapes": [{"id": "two", "title": "Shipped update"}]})
        rows = board.load_shapes(self.packaged)
        self.assertEqual(len(rows), 3)
        self.assertEqual(next(r["title"] for r in rows if r["id"] == "two"), "Shipped update")
        with self.assertRaises(ValueError):
            ui.import_private_shape({"id": "two", "kind": "spam", "title": "Duplicate"}, self.packaged)

    def test_existing_private_file_is_private_even_without_transfer_field(self):
        shape_catalog.write_json(self.state / "shapes.local.json", {"shapes": [{"id": "existing", "title": "local"}]})
        self.assertIs(board.load_shapes(self.packaged)[0]["transfer"], False)
        self.sync("existing")
        public, = shape_catalog.load(self.marker)["shapes"]
        self.assertEqual(public["title"], "existing")
        self.assertEqual(shape_catalog.read_catalog(self.state / "shapes.local.json")["shapes"][0]["title"], "local")
