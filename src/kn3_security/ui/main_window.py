"""Ventana principal (dark mode, minimo 1200x800 px) conectada a modulos defensivos."""

from __future__ import annotations

from pathlib import Path

from PySide6.QtCore import Qt
from PySide6.QtWidgets import (
    QComboBox,
    QFileDialog,
    QFormLayout,
    QGroupBox,
    QHBoxLayout,
    QLabel,
    QLineEdit,
    QListWidget,
    QMainWindow,
    QMessageBox,
    QPlainTextEdit,
    QPushButton,
    QSpinBox,
    QStackedWidget,
    QTableWidget,
    QTableWidgetItem,
    QVBoxLayout,
    QWidget,
)

from kn3_security.core.audit_chain import AuditChainLogger
from kn3_security.core.base_module import ModuleContext
from kn3_security.core.config import AppConfig
from kn3_security.core.crypto_store import SecretStore
from kn3_security.core.database import Database
from kn3_security.core.i18n import tr
from kn3_security.core.platform_utils import default_firewall_platform, get_os_family, is_elevated
from kn3_security.modules.ddos_monitor import (
    export_mitigation_script,
    sample_interface_traffic,
    suggest_block_rule,
    suggest_rate_limit_rule,
)
from kn3_security.modules.hardening import LinuxHardeningModule, WindowsHardeningAdvisor
from kn3_security.modules.headers_audit import HttpHeadersAuditModule
from kn3_security.modules.reporting import export_markdown_report


def _load_qss() -> str:
    qss_path = Path(__file__).with_name("theme.qss")
    return qss_path.read_text(encoding="utf-8") if qss_path.is_file() else ""


class MainWindow(QMainWindow):
    """Interfaz principal defensiva de KN3-Security."""

    def __init__(
        self,
        config: AppConfig,
        db: Database,
        audit_log: AuditChainLogger,
        operator_name: str,
    ) -> None:
        super().__init__()
        self.config = config
        self.db = db
        self.audit_log = audit_log
        self.operator_name = operator_name
        self.lang = db.get_setting("language", "es")
        self.secrets = SecretStore()
        self._last_run_id: int | None = None

        self.setWindowTitle(tr("app_title", self.lang))
        self.setMinimumSize(1200, 800)
        self.setStyleSheet(_load_qss())

        central = QWidget()
        root = QHBoxLayout(central)

        self.sidebar = QListWidget()
        self.sidebar.setFixedWidth(220)
        nav_keys = [
            ("nav_dashboard", "tip_dashboard"),
            ("nav_audit", "tip_audit"),
            ("nav_ddos", "tip_ddos"),
            ("nav_ids", "tip_ids"),
            ("nav_reports", "tip_reports"),
            ("nav_settings", "tip_settings"),
        ]
        for label_key, tip_key in nav_keys:
            self.sidebar.addItem(tr(label_key, self.lang))
            self.sidebar.item(self.sidebar.count() - 1).setToolTip(tr(tip_key, self.lang))

        self.stack = QStackedWidget()
        self.stack.addWidget(self._build_dashboard_page())
        self.stack.addWidget(self._build_audit_page())
        self.stack.addWidget(self._build_ddos_page())
        self.stack.addWidget(self._build_ids_page())
        self.stack.addWidget(self._build_reports_page())
        self.stack.addWidget(self._build_settings_page())

        self.sidebar.currentRowChanged.connect(self.stack.setCurrentIndex)
        self.sidebar.setCurrentRow(0)

        root.addWidget(self.sidebar)
        root.addWidget(self.stack, stretch=1)
        self.setCentralWidget(central)
        self.refresh_dashboard()
        self.refresh_ids_tables()

    def _build_dashboard_page(self) -> QWidget:
        page = QWidget()
        layout = QVBoxLayout(page)
        layout.addWidget(QLabel(f"<h2>{tr('nav_dashboard', self.lang)}</h2>"))
        layout.addWidget(
            QLabel(
                f"Operador: {self.operator_name} | SO: {get_os_family()} | "
                f"Privilegios elevados: {'Si' if is_elevated() else 'No'}"
            )
        )

        self.dashboard_box = QPlainTextEdit()
        self.dashboard_box.setReadOnly(True)
        btn_refresh = QPushButton("Actualizar tablero")
        btn_refresh.clicked.connect(self.refresh_dashboard)
        layout.addWidget(btn_refresh, alignment=Qt.AlignmentFlag.AlignLeft)
        layout.addWidget(self.dashboard_box, stretch=1)
        return page

    def refresh_dashboard(self) -> None:
        summary = self.db.dashboard_summary()
        ok, broken_id = self.audit_log.verify_integrity()
        chain_txt = "VALIDA" if ok else f"COMPROMETIDA (ID {broken_id})"
        self.dashboard_box.setPlainText(
            f"Estado de bitacora SHA-256: {chain_txt}\n"
            f"Activos autorizados: {summary['assets']}\n"
            f"Auditorias ejecutadas: {summary['audit_runs']}\n"
            f"Hallazgos registrados: {summary['findings']}\n"
            f"Alertas abiertas (IDS/Anti-DDoS): {summary['open_alerts']}\n"
            f"Mitigaciones sugeridas: {summary['mitigations']}\n"
            f"Reportes generados: {summary['reports']}\n"
            f"Entradas en cadena SHA-256: {summary['chain_entries']}\n"
        )

    def _build_audit_page(self) -> QWidget:
        page = QWidget()
        layout = QVBoxLayout(page)
        layout.addWidget(QLabel(f"<h2>{tr('nav_audit', self.lang)}</h2>"))

        form_box = QGroupBox("Auditoria pasiva HTTP y Hardening de solo lectura")
        form = QFormLayout(form_box)
        self.audit_url = QLineEdit()
        self.audit_url.setPlaceholderText("https://mi-sitio-autorizado.local")
        self.audit_ref = QLineEdit()
        self.audit_ref.setPlaceholderText("Ej. AUTH-LAB-001 (obligatorio)")
        form.addRow("URL objetivo:", self.audit_url)
        form.addRow("Referencia de autorizacion:", self.audit_ref)

        btns = QHBoxLayout()
        btn_scan = QPushButton(tr("btn_scan", self.lang))
        btn_scan.setObjectName("btn_scan")
        btn_scan.setToolTip(
            "Realiza una unica peticion pasiva para revisar cabeceras HTTP y cookies."
        )
        btn_scan.clicked.connect(self._run_headers_audit)

        btn_hard = QPushButton("Revisar Hardening Local")
        btn_hard.clicked.connect(self._run_hardening_check)

        btn_stop = QPushButton(tr("btn_stop", self.lang))
        btn_stop.setObjectName("btn_stop")
        btn_stop.setEnabled(False)

        btns.addWidget(btn_scan)
        btns.addWidget(btn_hard)
        btns.addWidget(btn_stop)
        btns.addStretch()

        self.audit_output = QPlainTextEdit()
        self.audit_output.setReadOnly(True)

        layout.addWidget(form_box)
        layout.addLayout(btns)
        layout.addWidget(self.audit_output, stretch=1)
        return page

    def _run_headers_audit(self) -> None:
        url = self.audit_url.text().strip()
        auth_ref = self.audit_ref.text().strip()
        mod = HttpHeadersAuditModule()
        run_id = self.db.create_audit_run(mod.name, self.operator_name)
        try:
            findings = mod.run(ModuleContext(self.operator_name, auth_ref, target_uri=url))
            self.db.add_findings(run_id, [f.to_dict() for f in findings])
            self.db.finish_audit_run(run_id, "completed", f"{len(findings)} hallazgos.")
            self.audit_log.append(
                "headers_audit_completed", self.operator_name, {"run_id": run_id, "url": url}
            )
            self._last_run_id = run_id
            lines = [f"Run #{run_id} completado: {len(findings)} hallazgos."]
            for f in findings:
                lines.append(f"[{f.severity.upper()}] {f.title} — {f.remediation}")
            self.audit_output.setPlainText("\n".join(lines))
            self.refresh_dashboard()
        except Exception as exc:
            self.db.finish_audit_run(run_id, "failed", str(exc))
            QMessageBox.warning(self, "KN3-Security", str(exc))

    def _run_hardening_check(self) -> None:
        auth_ref = self.audit_ref.text().strip() or "LOCAL-SELF-AUDIT"
        mod = WindowsHardeningAdvisor() if get_os_family() == "windows" else LinuxHardeningModule()
        run_id = self.db.create_audit_run(mod.name, self.operator_name)
        findings = mod.run(ModuleContext(self.operator_name, auth_ref))
        self.db.add_findings(run_id, [f.to_dict() for f in findings])
        self.db.finish_audit_run(run_id, "completed", f"{len(findings)} recomendaciones.")
        self._last_run_id = run_id
        lines = [f"Hardening Run #{run_id}: {len(findings)} recomendaciones."]
        for f in findings:
            lines.append(f"[{f.severity.upper()}] {f.title}\n  -> {f.remediation}")
        self.audit_output.setPlainText("\n".join(lines))
        self.refresh_dashboard()

    def _build_ddos_page(self) -> QWidget:
        page = QWidget()
        layout = QVBoxLayout(page)
        layout.addWidget(QLabel(f"<h2>{tr('nav_ddos', self.lang)}</h2>"))

        box = QGroupBox("Generador seguro de reglas de mitigacion (solo revision manual)")
        form = QFormLayout(box)
        self.ddos_ip = QLineEdit()
        self.ddos_ip.setPlaceholderText("Ej. 192.0.2.10")
        self.ddos_platform = QComboBox()
        self.ddos_platform.addItems(["linux_nftables", "linux_iptables", "windows_netsh"])
        self.ddos_platform.setCurrentText(default_firewall_platform())
        self.ddos_port = QSpinBox()
        self.ddos_port.setRange(1, 65535)
        self.ddos_port.setValue(443)
        form.addRow("IP sospechosa:", self.ddos_ip)
        form.addRow("Plataforma firewall:", self.ddos_platform)
        form.addRow("Puerto (rate limit):", self.ddos_port)

        btns = QHBoxLayout()
        btn_sample = QPushButton("Muestrear trafico local (1s)")
        btn_sample.clicked.connect(self._sample_traffic)
        btn_mitigate = QPushButton(tr("btn_mitigate", self.lang))
        btn_mitigate.setObjectName("btn_mitigate")
        btn_mitigate.setToolTip(
            "Genera y exporta un script para revision manual (nunca se auto-ejecuta)."
        )
        btn_mitigate.clicked.connect(self._generate_mitigation)
        btns.addWidget(btn_sample)
        btns.addWidget(btn_mitigate)
        btns.addStretch()

        self.ddos_output = QPlainTextEdit()
        self.ddos_output.setReadOnly(True)

        layout.addWidget(box)
        layout.addLayout(btns)
        layout.addWidget(self.ddos_output, stretch=1)
        return page

    def _sample_traffic(self) -> None:
        s = sample_interface_traffic(interval_seconds=0.5)
        self.db.record_traffic_metric(
            s.interface_name,
            s.bytes_in_per_sec,
            s.bytes_out_per_sec,
            s.packets_in_per_sec,
            s.packets_out_per_sec,
            s.active_tcp_connections,
            s.syn_recv_count,
        )
        self.ddos_output.setPlainText(
            f"Interfaz: {s.interface_name}\n"
            f"Entrada: {s.bytes_in_per_sec:.1f} B/s | {s.packets_in_per_sec:.1f} pps\n"
            f"Salida: {s.bytes_out_per_sec:.1f} B/s | {s.packets_out_per_sec:.1f} pps\n"
            f"TCP activas: {s.active_tcp_connections} | SYN_RECV: {s.syn_recv_count}\n"
        )

    def _generate_mitigation(self) -> None:
        platform = self.ddos_platform.currentText()
        ip_raw = self.ddos_ip.text().strip()
        port = self.ddos_port.value()
        try:
            cmds = [suggest_rate_limit_rule(platform, port)]
            if ip_raw:
                block_cmd = suggest_block_rule(platform, ip_raw)
                cmds.insert(0, block_cmd)
                self.db.add_mitigation_action(
                    platform, "block_ip_temp", ip_raw, block_cmd, ttl_seconds=3600
                )
            ext = "ps1" if platform == "windows_netsh" else "sh"
            out_path = self.config.scripts_dir / f"kn3_mitigation_{platform}.{ext}"
            export_mitigation_script(platform, cmds, out_path)
            self.ddos_output.setPlainText(
                f"Script exportado para revision manual en:\n{out_path}\n\n" + "\n".join(cmds)
            )
            self.refresh_dashboard()
        except Exception as exc:
            QMessageBox.warning(self, "KN3-Security", str(exc))

    def _build_ids_page(self) -> QWidget:
        page = QWidget()
        layout = QVBoxLayout(page)
        layout.addWidget(QLabel(f"<h2>{tr('nav_ids', self.lang)}</h2>"))

        btn_reload = QPushButton("Recargar reglas y alertas")
        btn_reload.clicked.connect(self.refresh_ids_tables)
        layout.addWidget(btn_reload, alignment=Qt.AlignmentFlag.AlignLeft)

        layout.addWidget(QLabel("Reglas IDS activas:"))
        self.rules_table = QTableWidget(0, 5)
        self.rules_table.setHorizontalHeaderLabels(
            ["Codigo", "Nombre", "Protocolo", "Umbral/s", "Severidad"]
        )
        layout.addWidget(self.rules_table)

        layout.addWidget(QLabel("Alertas recientes:"))
        self.alerts_table = QTableWidget(0, 4)
        self.alerts_table.setHorizontalHeaderLabels(["Severidad", "Titulo", "IP Origen", "Estado"])
        layout.addWidget(self.alerts_table)
        return page

    def refresh_ids_tables(self) -> None:
        rules = self.db.list_ids_rules()
        self.rules_table.setRowCount(len(rules))
        for i, r in enumerate(rules):
            self.rules_table.setItem(i, 0, QTableWidgetItem(str(r["rule_code"])))
            self.rules_table.setItem(i, 1, QTableWidgetItem(str(r["name"])))
            self.rules_table.setItem(i, 2, QTableWidgetItem(str(r["protocol"])))
            self.rules_table.setItem(
                i, 3, QTableWidgetItem(f"{r['threshold_count']}/{r['window_seconds']}s")
            )
            self.rules_table.setItem(i, 4, QTableWidgetItem(str(r["severity"])))

        alerts = self.db.list_alerts()
        self.alerts_table.setRowCount(len(alerts))
        for i, a in enumerate(alerts):
            self.alerts_table.setItem(i, 0, QTableWidgetItem(str(a["severity"])))
            self.alerts_table.setItem(i, 1, QTableWidgetItem(str(a["title"])))
            self.alerts_table.setItem(i, 2, QTableWidgetItem(str(a["source_ip"] or "N/A")))
            self.alerts_table.setItem(i, 3, QTableWidgetItem(str(a["status"])))

    def _build_reports_page(self) -> QWidget:
        page = QWidget()
        layout = QVBoxLayout(page)
        layout.addWidget(QLabel(f"<h2>{tr('nav_reports', self.lang)}</h2>"))

        btn_export = QPushButton(tr("btn_export", self.lang))
        btn_export.setObjectName("btn_export")
        btn_export.clicked.connect(self._export_report_dialog)
        layout.addWidget(btn_export, alignment=Qt.AlignmentFlag.AlignLeft)

        self.reports_output = QPlainTextEdit()
        self.reports_output.setReadOnly(True)
        layout.addWidget(self.reports_output, stretch=1)
        return page

    def _export_report_dialog(self) -> None:
        default_file = str(self.config.reports_dir / "kn3_reporte_defensivo.md")
        selected, _ = QFileDialog.getSaveFileName(
            self, "Exportar reporte Markdown", default_file, "Markdown (*.md)"
        )
        if not selected:
            return
        out_path, digest = export_markdown_report(
            self.db,
            self.audit_log,
            Path(selected),
            run_id=self._last_run_id,
            actor=self.operator_name,
        )
        self.reports_output.setPlainText(
            f"Reporte generado:\n{out_path}\n\nSHA-256:\n{digest}\n\nArchivo .sha256 creado junto al reporte."
        )
        self.refresh_dashboard()

    def _build_settings_page(self) -> QWidget:
        page = QWidget()
        layout = QVBoxLayout(page)
        layout.addWidget(QLabel(f"<h2>{tr('nav_settings', self.lang)}</h2>"))

        box = QGroupBox("Preferencias y estado de seguridad")
        form = QFormLayout(box)
        self.lang_combo = QComboBox()
        self.lang_combo.addItems(["es", "en"])
        self.lang_combo.setCurrentText(self.lang)
        btn_save_lang = QPushButton("Guardar idioma")
        btn_save_lang.clicked.connect(self._save_language)
        form.addRow("Idioma (requiere reinicio):", self.lang_combo)
        form.addRow("", btn_save_lang)
        form.addRow(
            "Keyring del SO disponible:",
            QLabel(
                "Si" if self.secrets.is_keyring_available() else "No (use variables de entorno)"
            ),
        )
        form.addRow("Ruta de BD SQLite:", QLabel(str(self.config.db_path)))
        layout.addWidget(box)
        layout.addStretch()
        return page

    def _save_language(self) -> None:
        chosen = self.lang_combo.currentText()
        self.db.set_setting("language", chosen)
        QMessageBox.information(
            self,
            "KN3-Security",
            f"Idioma guardado: {chosen}. Reinicie la aplicacion para aplicarlo.",
        )
