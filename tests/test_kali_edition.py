"""Pruebas especificas de la edicion defensiva para Kali Linux."""

from pathlib import Path

from kn3_security import cli
from kn3_security.core.base_module import ModuleContext
from kn3_security.modules.hardening import (
    KaliHardeningModule,
    evaluate_sysctl_values,
)

REPO_ROOT = Path(__file__).resolve().parents[1]


def test_evaluate_sysctl_values_detects_weak_and_accepts_hardened() -> None:
    weak = {
        "net.ipv4.tcp_syncookies": "0",
        "net.ipv4.conf.all.rp_filter": "0",
        "kernel.randomize_va_space": "0",
    }
    findings = evaluate_sysctl_values(weak)
    refs = {f.reference_id for f in findings}
    assert "CIS-Net-Syncookies" in refs
    assert "CIS-Net-RPFilter" in refs
    assert "CIS-Kernel-ASLR" in refs

    hardened = {
        "net.ipv4.tcp_syncookies": "1",
        "net.ipv4.conf.all.rp_filter": "1",
        "net.ipv4.icmp_echo_ignore_broadcasts": "1",
        "net.ipv4.conf.all.accept_redirects": "0",
        "net.ipv4.conf.all.send_redirects": "0",
        "kernel.randomize_va_space": "2",
    }
    assert evaluate_sysctl_values(hardened) == []


def test_kali_hardening_module_read_only(tmp_path: Path) -> None:
    fake_sshd = tmp_path / "sshd_config"
    fake_sshd.write_text("PermitRootLogin yes\n", encoding="utf-8")

    mod = KaliHardeningModule()
    findings = mod.run(
        ModuleContext(
            operator_name="analyst",
            authorization_ref="AUTH-KALI-1",
            options={
                "sshd_config_path": str(fake_sshd),
                "sysctl_values": {"net.ipv4.tcp_syncookies": "0"},
                "is_elevated": True,
                "nftables_conf_path": str(tmp_path / "missing_nft.conf"),
                "unattended_conf_path": str(tmp_path / "missing_apt.conf"),
            },
        )
    )
    refs = {f.reference_id for f in findings}
    assert "CIS-SSH-RootLogin" in refs
    assert "CIS-Net-Syncookies" in refs
    assert "CIS-Least-Privilege" in refs
    assert "CIS-Firewall-Baseline" in refs
    assert "CIS-Patch-Management" in refs


def test_kali_cli_hardening_smoke(tmp_path: Path) -> None:
    data_dir = tmp_path / "data"
    assert cli.main(["--data-dir", str(data_dir), "disclaimer", "--accept", "--operator", "kali_user"]) == 0
    assert cli.main(["--data-dir", str(data_dir), "status"]) == 0
    assert (
        cli.main(
            [
                "--data-dir",
                str(data_dir),
                "hardening",
                "--auth-ref",
                "LOCAL-KALI-1",
                "--target-os",
                "kali",
            ]
        )
        == 0
    )


def test_kali_packaging_assets_match_mitigator_contract() -> None:
    kali_dir = REPO_ROOT / "packaging" / "kali"
    assert (kali_dir / "build_deb.sh").is_file()
    assert (kali_dir / "install_kali.sh").is_file()
    assert (kali_dir / "uninstall_kali.sh").is_file()
    assert (kali_dir / "kn3-security.desktop").is_file()
    assert (kali_dir / "kn3-security.svg").is_file()
    assert (kali_dir / "kn3-security-cli.1").is_file()

    nft_text = (kali_dir / "kn3-filter.nft").read_text(encoding="utf-8")
    assert "table inet kn3_filter" in nft_text
    assert "set blocklist_v4" in nft_text
    assert "set blocklist_v6" in nft_text
    assert "flags timeout" in nft_text
