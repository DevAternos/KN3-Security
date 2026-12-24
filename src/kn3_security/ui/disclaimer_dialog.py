"""Dialogo modal obligatorio de aviso legal antes de habilitar cualquier modulo."""

from __future__ import annotations

from PySide6.QtWidgets import (
    QCheckBox,
    QDialog,
    QDialogButtonBox,
    QLabel,
    QLineEdit,
    QTextEdit,
    QVBoxLayout,
)

from kn3_security.core.i18n import tr
from kn3_security.core.legal import DISCLAIMER_TEXT


class DisclaimerDialog(QDialog):
    """Bloquea el acceso a la aplicacion hasta aceptar explicitamente los terminos."""

    def __init__(self, lang: str = "es", parent=None) -> None:
        super().__init__(parent)
        self.setWindowTitle(tr("disclaimer_title", lang))
        self.setMinimumSize(640, 420)
        self.setModal(True)

        layout = QVBoxLayout(self)

        header = QLabel(f"<b>{tr('disclaimer_header', lang)}</b>")
        layout.addWidget(header)

        text_box = QTextEdit()
        text_box.setReadOnly(True)
        text_box.setPlainText(DISCLAIMER_TEXT)
        layout.addWidget(text_box)

        self.operator_input = QLineEdit()
        self.operator_input.setPlaceholderText("Nombre del operador / analista responsable")
        layout.addWidget(self.operator_input)

        self.accept_checkbox = QCheckBox(tr("disclaimer_accept", lang))
        layout.addWidget(self.accept_checkbox)

        buttons = QDialogButtonBox(
            QDialogButtonBox.StandardButton.Ok | QDialogButtonBox.StandardButton.Cancel
        )
        self._ok_button = buttons.button(QDialogButtonBox.StandardButton.Ok)
        self._ok_button.setText(tr("disclaimer_ok", lang))
        self._ok_button.setEnabled(False)
        buttons.button(QDialogButtonBox.StandardButton.Cancel).setText(
            tr("disclaimer_cancel", lang)
        )
        buttons.accepted.connect(self.accept)
        buttons.rejected.connect(self.reject)
        layout.addWidget(buttons)

        self.accept_checkbox.toggled.connect(self._update_ok_state)
        self.operator_input.textChanged.connect(self._update_ok_state)

    def _update_ok_state(self) -> None:
        ready = self.accept_checkbox.isChecked() and bool(self.operator_input.text().strip())
        self._ok_button.setEnabled(ready)

    @property
    def operator_name(self) -> str:
        return self.operator_input.text().strip()
