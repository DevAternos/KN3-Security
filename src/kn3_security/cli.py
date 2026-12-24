"""Interfaz de linea de comandos defensiva de KN3-Security (funciona sin PySide6)."""

from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path

from kn3_security.core.audit_chain import AuditChainLogger
from kn3_security.core.base_module import ModuleContext
from kn3_security.core.config import AppConfig
from kn3_security.core.database import Database
from kn3_security.core.legal import DISCLAIMER_TEXT, DISCLAIMER_VERSION, disclaimer_sha256
from kn3_security.core.platform_utils import (
    default_firewall_platform,
    get_os_family,
    is_elevated,
    is_kali_linux,
)
from kn3_security.modules.config_audit import ConfigBaselineAuditModule
from kn3_security.modules.ddos_monitor import (
    export_mitigation_script,
    sample_interface_traffic,
    suggest_block_rule,
    suggest_rate_limit_rule,
)
from kn3_security.modules.hardening import (
    KaliHardeningModule,
    LinuxHardeningModule,
    WindowsHardeningAdvisor,
)
from kn3_security.modules.headers_audit import HttpHeadersAuditModule
from kn3_security.modules.reporting import export_markdown_report
from kn3_security.modules.static_analysis import analyze_file_readonly


def _ensure_disclaimer(db: Database) -> str:
    if not db.has_accepted_disclaimer(DISCLAIMER_VERSION):
        print(
            "Debe aceptar el aviso legal antes de usar los modulos defensivos.\n"
            'Ejecute: kn3-security-cli disclaimer --accept --operator "Su Nombre"',
            file=sys.stderr,
        )
        raise SystemExit(2)
    return db.get_latest_operator()


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="kn3-security-cli",
        description="KN3-Security: Suite defensiva (Blue Team) en linea de comandos.",
    )
    parser.add_argument(
        "--data-dir",
        type=Path,
        default=None,
        help="Directorio personalizado para la BD SQLite, reportes y scripts.",
    )
    sub = parser.add_subparsers(dest="command", required=True)

    p_disc = sub.add_parser("disclaimer", help="Muestra o registra aceptacion del aviso legal.")
    p_disc.add_argument("--accept", action="store_true", help="Aceptar explicitamente el aviso.")
    p_disc.add_argument("--operator", default="", help="Nombre del operador responsable.")

    sub.add_parser("status", help="Muestra resumen defensivo e integridad de la cadena SHA-256.")

    p_hdr = sub.add_parser("audit-headers", help="Auditoria pasiva de cabeceras HTTP/cookies.")
    p_hdr.add_argument("--url", required=True, help="URL propia o autorizada (http/https).")
    p_hdr.add_argument("--auth-ref", required=True, help="Referencia de autorizacion escrita.")

    p_cfg = sub.add_parser("audit-inventory", help="Audita un inventario JSON de servicios.")
    p_cfg.add_argument("--file", type=Path, required=True, help="Ruta al archivo JSON.")
    p_cfg.add_argument("--auth-ref", required=True, help="Referencia de autorizacion escrita.")

    p_hard = sub.add_parser("hardening", help="Ejecuta chequeos/recomendaciones de solo lectura.")
    p_hard.add_argument("--auth-ref", required=True, help="Referencia de autorizacion escrita.")
    p_hard.add_argument("--target-os", choices=("auto", "kali", "linux", "windows"), default="auto")

    p_traf = sub.add_parser("traffic-sample", help="Toma una muestra pasiva de trafico local.")
    p_traf.add_argument("--interface", default=None, help="Nombre de interfaz de red (opcional).")
    p_traf.add_argument("--interval", type=float, default=1.0, help="Segundos entre lecturas.")

    p_mit = sub.add_parser("suggest-block", help="Genera regla sugerida de bloqueo temporal.")
    p_mit.add_argument("--ip", required=True, help="Direccion IPv4/IPv6 a bloquear.")
    p_mit.add_argument(
        "--platform",
        choices=("linux_nftables", "linux_iptables", "windows_netsh"),
        default=default_firewall_platform(),
    )
    p_mit.add_argument("--ttl", type=int, default=3600, help="Duracion sugerida en segundos.")
    p_mit.add_argument("--export", type=Path, default=None, help="Ruta opcional de script salida.")

    p_rl = sub.add_parser("suggest-ratelimit", help="Genera regla sugerida de rate limiting.")
    p_rl.add_argument("--port", type=int, required=True, help="Puerto destino (1-65535).")
    p_rl.add_argument("--protocol", choices=("tcp", "udp"), default="tcp")
    p_rl.add_argument("--rate", type=int, default=25, help="Nuevas conexiones por segundo.")
    p_rl.add_argument("--burst", type=int, default=50, help="Rafaga permitida.")
    p_rl.add_argument(
        "--platform",
        choices=("linux_nftables", "linux_iptables", "windows_netsh"),
        default=default_firewall_platform(),
    )

    p_stat = sub.add_parser("analyze-file", help="Analisis estatico de solo lectura de un archivo.")
    p_stat.add_argument("--file", type=Path, required=True, help="Archivo a inspeccionar.")

    p_rep = sub.add_parser("export-report", help="Exporta reporte Markdown y checksum SHA-256.")
    p_rep.add_argument("--out", type=Path, required=True, help="Archivo Markdown de destino.")
    p_rep.add_argument("--title", default="Reporte Defensivo KN3-Security")
    p_rep.add_argument("--run-id", type=int, default=None)

    return parser


def main(argv: list[str] | None = None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)

    config = AppConfig.default(args.data_dir)
    config.ensure_directories()
    db = Database(config.db_path)
    db.initialize()
    audit_log = AuditChainLogger(db)

    if args.command == "disclaimer":
        print(DISCLAIMER_TEXT)
        if args.accept:
            operator = args.operator.strip()
            if not operator:
                print('Debe indicar --operator "Su Nombre" al aceptar.', file=sys.stderr)
                return 2
            db.record_disclaimer_acceptance(DISCLAIMER_VERSION, disclaimer_sha256(), operator)
            audit_log.append("disclaimer_accepted", operator, {"version": DISCLAIMER_VERSION})
            print(f"\nAviso legal v{DISCLAIMER_VERSION} aceptado por: {operator}")
        return 0

    operator = _ensure_disclaimer(db)

    if args.command == "status":
        ok, broken_id = audit_log.verify_integrity()
        summary = db.dashboard_summary()
        info = {
            "os": get_os_family(),
            "is_kali": is_kali_linux(),
            "elevated": is_elevated(),
            "db_path": str(config.db_path),
            "chain_valid": ok,
            "chain_broken_id": broken_id,
            "summary": summary,
        }
        print(json.dumps(info, indent=2, ensure_ascii=False))
        return 0 if ok else 1

    if args.command == "audit-headers":
        mod = HttpHeadersAuditModule()
        run_id = db.create_audit_run(mod.name, operator)
        try:
            findings = mod.run(
                ModuleContext(
                    operator_name=operator,
                    authorization_ref=args.auth_ref,
                    target_uri=args.url,
                )
            )
            db.add_findings(run_id, [f.to_dict() for f in findings])
            db.finish_audit_run(run_id, "completed", f"{len(findings)} hallazgos registrados.")
            audit_log.append(
                "headers_audit_completed",
                operator,
                {"run_id": run_id, "url": args.url, "findings": len(findings)},
            )
            print(
                json.dumps(
                    {"run_id": run_id, "findings": [f.to_dict() for f in findings]},
                    indent=2,
                    ensure_ascii=False,
                )
            )
            return 0
        except Exception as exc:
            db.finish_audit_run(run_id, "failed", str(exc))
            print(f"Error en auditoria HTTP: {exc}", file=sys.stderr)
            return 1

    if args.command == "audit-inventory":
        mod = ConfigBaselineAuditModule()
        run_id = db.create_audit_run(mod.name, operator)
        findings = mod.run(
            ModuleContext(
                operator_name=operator,
                authorization_ref=args.auth_ref,
                options={"inventory_path": str(args.file)},
            )
        )
        db.add_findings(run_id, [f.to_dict() for f in findings])
        db.finish_audit_run(run_id, "completed", f"{len(findings)} hallazgos registrados.")
        audit_log.append(
            "config_audit_completed",
            operator,
            {"run_id": run_id, "file": str(args.file), "findings": len(findings)},
        )
        print(
            json.dumps(
                {"run_id": run_id, "findings": [f.to_dict() for f in findings]},
                indent=2,
                ensure_ascii=False,
            )
        )
        return 0

    if args.command == "hardening":
        target = args.target_os
        if target == "auto":
            target = "windows" if get_os_family() == "windows" else ("kali" if is_kali_linux() else "linux")
        if target == "windows":
            mod = WindowsHardeningAdvisor()
        elif target == "kali":
            mod = KaliHardeningModule()
        else:
            mod = LinuxHardeningModule()
        run_id = db.create_audit_run(mod.name, operator)
        findings = mod.run(ModuleContext(operator_name=operator, authorization_ref=args.auth_ref))
        db.add_findings(run_id, [f.to_dict() for f in findings])
        db.finish_audit_run(run_id, "completed", f"{len(findings)} recomendaciones registradas.")
        audit_log.append(
            "hardening_audit_completed",
            operator,
            {"run_id": run_id, "module": mod.name, "findings": len(findings)},
        )
        print(
            json.dumps(
                {"run_id": run_id, "findings": [f.to_dict() for f in findings]},
                indent=2,
                ensure_ascii=False,
            )
        )
        return 0

    if args.command == "traffic-sample":
        sample = sample_interface_traffic(args.interface, args.interval)
        db.record_traffic_metric(
            sample.interface_name,
            sample.bytes_in_per_sec,
            sample.bytes_out_per_sec,
            sample.packets_in_per_sec,
            sample.packets_out_per_sec,
            sample.active_tcp_connections,
            sample.syn_recv_count,
        )
        print(json.dumps(sample.__dict__, indent=2, ensure_ascii=False))
        return 0

    if args.command == "suggest-block":
        cmd = suggest_block_rule(args.platform, args.ip, args.ttl)
        db.add_mitigation_action(args.platform, "block_ip_temp", args.ip, cmd, ttl_seconds=args.ttl)
        audit_log.append(
            "mitigation_suggested",
            operator,
            {"platform": args.platform, "ip": args.ip, "ttl": args.ttl},
        )
        if args.export is not None:
            export_mitigation_script(args.platform, [cmd], args.export)
            print(f"Script exportado para revision manual: {args.export}")
        print(cmd)
        return 0

    if args.command == "suggest-ratelimit":
        cmd = suggest_rate_limit_rule(args.platform, args.port, args.protocol, args.rate, args.burst)
        db.add_mitigation_action(
            args.platform,
            "rate_limit",
            f"{args.protocol}/{args.port}",
            cmd,
        )
        print(cmd)
        return 0

    if args.command == "analyze-file":
        report = analyze_file_readonly(args.file)
        summary_dict = report.to_summary_dict()
        db.record_static_analysis(
            report.file_name,
            report.file_size_bytes,
            report.sha256,
            report.shannon_entropy,
            report.detected_type,
            json.dumps(summary_dict, ensure_ascii=False),
        )
        audit_log.append(
            "static_analysis_completed",
            operator,
            {"file": report.file_name, "sha256": report.sha256},
        )
        print(json.dumps(summary_dict, indent=2, ensure_ascii=False))
        return 0

    if args.command == "export-report":
        out_path, digest = export_markdown_report(
            db, audit_log, args.out, title=args.title, run_id=args.run_id, actor=operator
        )
        print(json.dumps({"report_path": str(out_path), "sha256": digest}, indent=2))
        return 0

    parser.print_help()
    return 1


if __name__ == "__main__":
    raise SystemExit(main())
