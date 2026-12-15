"""The Proxmox ISO's files (scripts/iso): installer configuration and scripts stay consistent."""

import subprocess
from pathlib import Path

import yaml

ISO = Path(__file__).resolve().parent.parent / "scripts" / "iso"


def test_autoinstall_files_install_their_role():
    for role in ("server", "collector"):
        text = (ISO / f"user-data-{role}.yaml").read_text()
        assert text.startswith("#cloud-config\n")
        ai = yaml.safe_load(text)["autoinstall"]
        assert ai["version"] == 1 and ai["interactive-sections"] == ["network", "identity"]
        assert "identity" not in ai  # asked for, never a default password
        commands = " ".join(ai["late-commands"])
        assert f"install-snmpathy.sh --role {role} --from /opt/snmpathy-setup --no-start" in commands
        assert "cp -r /cdrom/snmpathy/." in commands and ai["ssh"]["install-server"] is True


def test_scripts_parse_and_agree_on_names():
    import shutil
    import sys

    for script in ("build-iso.sh", "install-snmpathy.sh"):
        text = (ISO / script).read_bytes()
        assert b"\r\n" not in text, f"{script} must keep Unix line endings (.gitattributes)"
        if shutil.which("bash") and not sys.platform.startswith("win"):  # they run on Linux
            result = subprocess.run(["bash", "-n"], input=text, capture_output=True)
            assert result.returncode == 0, (script, result.stderr)
    build = (ISO / "build-iso.sh").read_text()
    install = (ISO / "install-snmpathy.sh").read_text()
    for name in ("SNMPathy-linux", "SNMPathy-Collector-linux"):  # the release files
        assert name in build and name in install
    assert "ds=nocloud\\\;s=/cdrom/snmpathy/$role/" in build and "set timeout=-1" in build
    assert "-boot_image any replay" in build
    # Server and collector keep apart (both can be installed on one machine).
    assert "/etc/snmpathy-collector/collector.yaml" in install and "/etc/snmpathy/collector.yaml" not in install
    assert "Restart=always" in install and "snmpathy-update.timer" in install
