"""Generador de reportes defensivos verificables con hash SHA-256."""

from __future__ import annotations

import hashlib
from datetime import datetime, timezone
from pathlib import Path

from kn3_security.core.audit_chain import AuditChainLogger
from kn3_security.core.database import Database


def _sha256_file(path: Path) -> str:
    h = hashlib.sha256()
    with path.open("rb") as fh:
        for chunk in iter(lambda: fh.read(65536), b""):
            h.update(chunk)
    return h.hexdigest()


def _build_markdown_content(
    db: Database, audit_log: AuditChainLogger, title: str, run_id: int | None
) -> str:
    now = datetime.now(timezone.utc).strftime("%Y-%m-%d %H:%M:%S UTC")
    chain_ok, broken_id = audit_log.verify_integrity()
    chain_status = "VALIDA" if chain_ok else f"ALERTA - CORRUPCION EN ID {broken_id}"
    summary = db.dashboard_summary()

    lines = [
        f"# {title}",
        "",
        f"- **Fecha de generacion:** {now}",
        f"- **Estado de bitacora SHA-256:** {chain_status}",
        f"- **Activos autorizados:** {summary['assets']}",
        f"- **Alertas abiertas:** {summary['open_alerts']}",
        f"- **Hallazgos totales:** {summary['findings']}",
        "",
    ]

    if run_id is not None:
        run = db.get_run(run_id)
        if run is not None:
            lines.extend(
                [
                    "## Detalle de ejecucion",
                    "",
                    f"- **ID:** `{run['id']}`",
                    f"- **Modulo:** `{run['module_name']}`",
                    f"- **Operador:** {run['operator_name']}",
                    f"- **Estado:** `{run['status']}`",
                    f"- **Resumen:** {run['summary']}",
                    "",
                ]
            )
        findings = db.get_findings_for_run(run_id)
        lines.extend(["## Hallazgos defensivos", ""])
        if not findings:
            lines.append("_Sin hallazgos registrados para esta ejecucion._")
        else:
            lines.append("| Severidad | Categoria | Titulo | Referencia |")
            lines.append("|---|---|---|---|")
            for f in findings:
                safe_title = str(f["title"]).replace("|", "/")
                lines.append(
                    f"| `{f['severity']}` | `{f['category']}` | {safe_title} | `{f['reference_id']}` |"
                )
            lines.append("")
            for f in findings:
                lines.extend(
                    [
                        f"### [{str(f['severity']).upper()}] {f['title']}",
                        f"- **Descripcion:** {f['description']}",
                        f"- **Evidencia:** `{f['evidence']}`",
                        f"- **Remediacion recomendada:** {f['remediation']}",
                        "",
                    ]
                )

    alerts = db.list_alerts(status="open")
    lines.extend(["## Alertas abiertas (IDS / Anti-DDoS)", ""])
    if not alerts:
        lines.append("_No hay alertas abiertas._")
    else:
        for a in alerts[:50]:
            lines.append(
                f"- **[{str(a['severity']).upper()}]** {a['title']} — Origen: `{a['source_ip'] or 'N/A'}` "
                f"({a['event_count']} eventos): {a['details']}"
            )
    lines.append("")
    lines.extend(
        [
            "---",
            "**Aviso:** Reporte generado por KN3-Security (herramienta exclusivamente defensiva). "
            "Verifique el archivo `.sha256` adjunto antes de compartir evidencias.",
        ]
    )
    return "\n".join(lines) + "\n"


def export_markdown_report(
    db: Database,
    audit_log: AuditChainLogger,
    output_path: Path,
    title: str = "Reporte Defensivo KN3-Security",
    run_id: int | None = None,
    actor: str = "local_operator",
) -> tuple[Path, str]:
    """Genera un reporte Markdown, su archivo .sha256 y lo registra en la cadena."""
    output_path.parent.mkdir(parents=True, exist_ok=True)
    content = _build_markdown_content(db, audit_log, title, run_id)
    output_path.write_text(content, encoding="utf-8")
    digest = _sha256_file(output_path)

    checksum_path = output_path.with_suffix(output_path.suffix + ".sha256")
    checksum_path.write_text(f"{digest}  {output_path.name}\n", encoding="utf-8")

    db.record_report(
        title=title,
        fmt="markdown",
        output_path=str(output_path),
        sha256=digest,
        run_id=run_id,
    )
    audit_log.append(
        event_type="report_exported",
        actor=actor,
        payload={
            "format": "markdown",
            "path": str(output_path),
            "sha256": digest,
            "run_id": run_id,
        },
    )
    return output_path, digest


def export_pdf_report(
    db: Database,
    audit_log: AuditChainLogger,
    output_path: Path,
    title: str = "Reporte Defensivo KN3-Security",
    run_id: int | None = None,
    actor: str = "local_operator",
) -> tuple[Path, str]:
    """Exporta a PDF usando ReportLab si esta instalado."""
    try:
        from reportlab.lib.pagesizes import letter  # type: ignore[import-not-found]
        from reportlab.pdfgen import canvas  # type: ignore[import-not-found]
    except ImportError as exc:
        raise RuntimeError(
            "La exportacion PDF requiere el paquete opcional 'reportlab'. "
            "Use export_markdown_report() o instale: pip install 'kn3-security[reports]'."
        ) from exc

    output_path.parent.mkdir(parents=True, exist_ok=True)
    markdown_text = _build_markdown_content(db, audit_log, title, run_id)

    c = canvas.Canvas(str(output_path), pagesize=letter)
    width, height = letter
    y = height - 48
    c.setFont("Helvetica", 10)
    for line in markdown_text.splitlines():
        if y < 48:
            c.showPage()
            c.setFont("Helvetica", 10)
            y = height - 48
        c.drawString(40, y, line[:110])
        y -= 14
    c.save()

    digest = _sha256_file(output_path)
    checksum_path = output_path.with_suffix(output_path.suffix + ".sha256")
    checksum_path.write_text(f"{digest}  {output_path.name}\n", encoding="utf-8")

    db.record_report(
        title=title,
        fmt="pdf",
        output_path=str(output_path),
        sha256=digest,
        run_id=run_id,
    )
    audit_log.append(
        event_type="report_exported",
        actor=actor,
        payload={"format": "pdf", "path": str(output_path), "sha256": digest, "run_id": run_id},
    )
    return output_path, digest
