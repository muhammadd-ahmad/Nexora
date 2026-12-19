"""Offline regression checks for the cinematic cyber awareness section."""
import unittest
from pathlib import Path

ROOT=Path(__file__).resolve().parents[1]

class AwarenessContractTests(unittest.TestCase):
    def test_hoodie_hero_in_public_and_private_landing(self):
        for prefix in (Path("."),Path("site")):
            html=(ROOT/prefix/"index.html").read_text(encoding="utf-8")
            css=(ROOT/prefix/"landing.css").read_text(encoding="utf-8")
            js=(ROOT/prefix/"landing.js").read_text(encoding="utf-8")
            art=ROOT/prefix/"assets/hacker-hoodie.svg"
            self.assertTrue(art.is_file())
            self.assertIn('id="security-tips"',html)
            self.assertIn("5 THINGS",html)
            self.assertIn("PROTECT",html)
            self.assertIn("FROM HACKERS",html)
            self.assertEqual(html.count('data-cyber-tip aria-hidden='),5)
            self.assertIn('data-cyber-prev',html)
            self.assertIn('data-cyber-next',html)
            self.assertIn('data-cyber-deck tabindex="0"',html)
            self.assertIn("pointerup",js)
            self.assertIn("ArrowRight",js)
            self.assertIn("IntersectionObserver",js)
            self.assertIn("prefers-reduced-motion",js)
            self.assertIn("hacker-hoodie.svg",css)
            self.assertIn("@media(prefers-reduced-motion:reduce)",css)
            self.assertIn('role="img"',art.read_text(encoding="utf-8"))

if __name__=="__main__":
    unittest.main()
