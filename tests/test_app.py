from pathlib import Path

from streamlit.testing.v1 import AppTest


def test_application_shell():
    app = AppTest.from_file(str(Path(__file__).resolve().parents[1] / "app.py")).run()
    assert not app.exception
    assert app.title[0].value == "VulnSight AI"
