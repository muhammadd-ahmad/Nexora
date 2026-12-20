"""Visual/public-release guardrails: palette, copy and private runtime isolation."""
from pathlib import Path
import unittest

ROOT=Path(__file__).resolve().parents[1]

class BeigeReleaseTests(unittest.TestCase):
    def test_palettes_are_consistent(self):
        for name in ("landing.css", "styles.css"):
            for prefix in (ROOT, ROOT / "site"):
                css=(prefix/name).read_text(encoding="utf-8")
                self.assertIn("#7243ca", css)
                self.assertIn("#e9ddcd" if name=="styles.css" else "#e8ddcd", css)
        landing=(ROOT/"site"/"landing.css").read_text(encoding="utf-8")
        self.assertIn(".nexora-cyber-lesson{background:#0c0a0d",landing)
        self.assertIn(".public-status-strip",landing)

    def test_hosted_copy_is_clear_but_not_repetitive(self):
        dashboard=(ROOT/"site"/"dashboard.html").read_text(encoding="utf-8")
        app=(ROOT/"site"/"app.js").read_text(encoding="utf-8")
        self.assertNotIn("DEMO MODE:",dashboard)
        self.assertNotIn("Demo sample",app)
        self.assertIn("ILLUSTRATIVE ANALYTICS",app)
        self.assertIn("not actual scans",app)
        self.assertIn("No SHA-256 verification",app)
        self.assertIn("Public DNS",app)
        self.assertIn("HOSTED_PUBLIC",app)
        self.assertIn("if(HOSTED_PUBLIC){const report=DEMO_REPORTS.find",app)
        self.assertIn("if(!LOCAL_DEMO&&HOSTED_PUBLIC)",app)
        self.assertIn("if(HOSTED_PUBLIC){for(const module of Object.values(MODULES))module.state='Local backend';}",app)
        self.assertIn("if(HOSTED_PUBLIC){msg.textContent=",app)

if __name__=="__main__":
    unittest.main()
