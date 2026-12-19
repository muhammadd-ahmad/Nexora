"""Offline contract checks for the Nexora drag-to-explore showcase."""
import unittest
from pathlib import Path

ROOT=Path(__file__).resolve().parents[1]

class DragGalleryContractTests(unittest.TestCase):
    def test_same_slider_in_local_and_hosted_landing(self):
        for prefix in (Path("."),Path("site")):
            html=(ROOT/prefix/"index.html").read_text(encoding="utf-8")
            js=(ROOT/prefix/"landing.js").read_text(encoding="utf-8")
            css=(ROOT/prefix/"landing.css").read_text(encoding="utf-8")
            self.assertIn('id="drag-gallery"',html)
            self.assertEqual(html.count('class="drag-gallery-panel '),6)
            self.assertIn('data-drag-viewport',html)
            self.assertIn('data-drag-cursor',html)
            self.assertIn('tabindex="0"',html)
            self.assertIn("pointerdown",js)
            self.assertIn("pointercancel",js)
            self.assertIn("ArrowRight",js)
            self.assertIn("prefers-reduced-motion",js)
            self.assertIn(".drag-gallery-cursor",css)
            self.assertIn("@media(prefers-reduced-motion:reduce)",css)

if __name__=="__main__":
    unittest.main()
