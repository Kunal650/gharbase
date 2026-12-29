import pathlib, unittest
ROOT = pathlib.Path(__file__).resolve().parent.parent
CSS = (ROOT / "gharbase/dashboard/app.css").read_text()
JS = (ROOT / "gharbase/dashboard/app.js").read_text()

class MobileTask516(unittest.TestCase):
    def test_phone_nav_and_targets(self):
        self.assertIn("@media (max-width: 640px)", CSS)
        self.assertIn("position: fixed", CSS)
        self.assertIn("safe-area-inset-bottom", CSS)
        self.assertIn("font-size: 16px", CSS)
        self.assertIn("min-height: 3rem", CSS)
    def test_rows_card_mode(self):
        self.assertIn("#rows-table td::before", CSS)
        self.assertIn("attr(data-label)", CSS)
        self.assertIn('cell.setAttribute("data-label", col.name)', JS)
    def test_desktop_unchanged_guard(self):
        self.assertIn("table { border-collapse: collapse; width: 100%; min-width: 480px; }", CSS)

if __name__ == "__main__":
    unittest.main()
