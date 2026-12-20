"""Offline checks to keep public demo honest and visual blending intact."""
from pathlib import Path
import unittest

ROOT=Path(__file__).resolve().parents[1]

class PublicDemoContractTests(unittest.TestCase):
    def test_hosted_only_demo_data_and_findings_navigation(self):
        js=(ROOT/"site"/"app.js").read_text(encoding="utf-8")
        html=(ROOT/"site"/"dashboard.html").read_text(encoding="utf-8")
        css=(ROOT/"site"/"styles.css").read_text(encoding="utf-8")
        for marker in ("DEMO_SAMPLE_ITEMS", "DEMO_REPORTS", "DEMO_ACTIVITY", "demoChart()",
                       "demoFindingCards()", "demoReportDetails(r)", "if(HOSTED_PUBLIC)",
                       "SIMULATED", "not real", "demo-web.example", "sample-portal.example"):
            self.assertIn(marker.lower(),js.lower(),marker)
        self.assertIn('data-view="findings"',html)
        self.assertNotIn("DEMO MODE",html)
        self.assertNotIn("Demo sample",js)
        self.assertIn("ILLUSTRATIVE ANALYTICS",js)
        self.assertIn("Illustrative",js)
        self.assertIn("N/A · Illustrative",js)
        self.assertIn("No SHA-256 verification",js)
        self.assertIn(".demo-banner",css)
        self.assertIn(".demo-chart",css)
        self.assertIn(".demo-finding",css)
        self.assertIn("state.reports=DEMO_REPORTS.map",js)
        self.assertIn("if(r?.demo)return demoReportDetails(r)",js)
        self.assertIn("if(HOSTED_PUBLIC){const report=DEMO_REPORTS.find",js)
        self.assertIn("if(!LOCAL_DEMO&&HOSTED_PUBLIC)",js)

    def test_blended_mask_art_in_local_and_hosted(self):
        for prefix in (ROOT,ROOT/"site"):
            svg=(prefix/"assets"/"hacker-hoodie.svg").read_text(encoding="utf-8")
            css=(prefix/"landing.css").read_text(encoding="utf-8")
            self.assertIn('id="edgeFeather"',svg)
            self.assertIn('mask="url(#softMask)"',svg)
            self.assertIn('hacker-hoodie.svg',css)
            self.assertIn(".nexora-cyber-lesson{background:#08080d",css)

if __name__=="__main__":
    unittest.main()
