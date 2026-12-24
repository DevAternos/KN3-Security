"""Punto de entrada de la aplicacion de escritorio KN3-Security (PySide6)."""

from __future__ import annotations

import sys

from kn3_security.core.audit_chain import AuditChainLogger
from kn3_security.core.config import AppConfig
from kn3_security.core.database import Database
from kn3_security.core.legal import DISCLAIMER_VERSION, disclaimer_sha256


def main() -> int:
    try:
        from PySide6.QtWidgets import QApplication, QDialog
    except ImportError:
        print(
            "PySide6 no esta instalado. Instale la interfaz grafica con:\n"
            "  pip install 'kn3-security[gui]'\n"
            "O utilice la version CLI defensiva:\n"
            "  python -m kn3_security.cli --help",
            file=sys.stderr,
        )
        return 1

    from kn3_security.ui.disclaimer_dialog import DisclaimerDialog
    from kn3_security.ui.main_window import MainWindow

    config = AppConfig.default()
    config.ensure_directories()
    db = Database(config.db_path)
    db.initialize()
    audit_log = AuditChainLogger(db)
    lang = db.get_setting("language", "es")

    app = QApplication(sys.argv)

    if not db.has_accepted_disclaimer(DISCLAIMER_VERSION):
        dialog = DisclaimerDialog(lang=lang)
        if dialog.exec() != QDialog.DialogCode.Accepted:
            return 0
        operator_name = dialog.operator_name
        db.record_disclaimer_acceptance(DISCLAIMER_VERSION, disclaimer_sha256(), operator_name)
        audit_log.append("disclaimer_accepted", operator_name, {"version": DISCLAIMER_VERSION})
    else:
        operator_name = db.get_latest_operator()

    window = MainWindow(config=config, db=db, audit_log=audit_log, operator_name=operator_name)
    window.show()
    return app.exec()


if __name__ == "__main__":
    raise SystemExit(main())
