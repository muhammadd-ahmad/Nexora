"""Monochrome/radar V1 static contract; does not perform scans."""
from pathlib import Path
import unittest

ROOT=Path(__file__).resolve().parents[1]

class CommandCenterV1Tests(unittest.TestCase):
    def test_dashboard_source_and_local_assets_match(self):
        for name in ("app.js","dashboard.html","command-center.css"):
            site=(ROOT/"site"/name).read_text(encoding="utf-8")
            local=(ROOT/name).read_text(encoding="utf-8")
            self.assertEqual(site, local, name)
        for folder in (ROOT,ROOT/"site"):
            html=(folder/"dashboard.html").read_text(encoding="utf-8")
            css=(folder/"command-center.css").read_text(encoding="utf-8")
            js=(folder/"app.js").read_text(encoding="utf-8")
            self.assertIn('href="command-center.css"',html)
            for marker in ("function ccOverview()", "function ccRadarMarkup(", "function ccScanMonitor(",
                           "function ccFindingCardsMarkup()", "function ccAssessmentTable()",
                           "function ccTrendMarkup()", "function ccSeverityMarkup()", "function ccModuleMarkup()",
                           "data-cc-preview", "ccIsIllustrative()"):
                self.assertIn(marker,js)
            for selector in (".cc-hero", ".cc-radar-sweep", ".cc-radar-blip", ".cc-sticky-card",
                             ".cc-assess-table", ".cc-donut", ".cc-severity-row",
                             "@media(prefers-reduced-motion:reduce)"):
                self.assertIn(selector,css)
            self.assertIn("animation:ccCardArrival",css)
            self.assertIn("repeating-radial-gradient",css)
            self.assertIn("#c4fb12",css)

    def test_scan_visualizer_is_derived_from_real_scan_results(self):
        js=(ROOT/"site"/"app.js").read_text(encoding="utf-8")
        self.assertIn("if(illustrative&&ccPreviewStep===1)",js)
        self.assertIn("const findings=running?[]:report&&Array.isArray(report.findings)?report.findings:[]",js)
        self.assertIn("const visual=document.getElementById('cc-scan-visual')",js)
        self.assertIn("visual.innerHTML=ccScanMonitor()",js)
        self.assertIn("state.current=await api('/scans'",js)
        self.assertIn("state.busy=false;await fetchReports();render()",js)
        self.assertIn("Fictional",js)
        self.assertIn("NOT LIVE FINDINGS",js)
        self.assertIn("No live vulnerability scan has run on Vercel",js)

    def test_local_gateway_exposes_stylesheet_only(self):
        proxy=(ROOT/"local_dashboard.py").read_text(encoding="utf-8")
        self.assertIn('"/command-center.css": "command-center.css"',proxy)
        self.assertIn("PUBLIC_FILES",proxy)


if __name__=="__main__":
    unittest.main()
