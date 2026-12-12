import importlib.util
from pathlib import Path
import sys

import pytest


pytestmark = pytest.mark.skipif(sys.platform != "win32", reason="Windows Shell links")


def test_shortcut_ownership_and_removal(tmp_path):
    path = Path(__file__).resolve().parents[1] / "packaging/windows/DesktopShortcut.py"
    spec = importlib.util.spec_from_file_location("desktop_shortcut", path)
    helper = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(helper)

    install = tmp_path / "ExSoftware – test install"
    install.mkdir()
    launcher = install / "ExSoftware.cmd"
    launcher.touch()
    (install / "ExSoftware.ico").touch()
    desktop = tmp_path / "Desktop"
    desktop.mkdir()
    shortcut = desktop / "ExSoftware.lnk"

    helper.manage(install, desktop, remove=True)
    helper.manage(install, desktop)
    with helper.shell_link() as (link, file):
        assert Path(helper.get_target(link, file, shortcut)) == launcher
    saved_bytes = shortcut.read_bytes()
    helper.manage(install, desktop)
    with pytest.raises(OSError, match="another installation"):
        helper.manage(tmp_path, desktop, remove=True)
    assert shortcut.read_bytes() == saved_bytes
    helper.manage(install, desktop, remove=True)
    assert not shortcut.exists()

    shortcut.write_bytes(b"not a Shell link")
    with pytest.raises(OSError):
        helper.manage(install, desktop)
    assert shortcut.read_bytes() == b"not a Shell link"
