import json
import os
import secrets
import sys
import string
from pathlib import Path

from PySide6.QtCore import Qt, QThread, Signal, QTimer
from PySide6.QtGui import QFont
from PySide6.QtWidgets import (
    QApplication,
    QDialog,
    QFrame,
    QHBoxLayout,
    QLabel,
    QLineEdit,
    QMainWindow,
    QMessageBox,
    QProgressBar,
    QPushButton,
    QScrollArea,
    QSizePolicy,
    QStackedWidget,
    QVBoxLayout,
    QWidget,
)

from aes256_cbc import AES256CBC
from database_control import (
    deserialize_data,
    load_database,
    save_database,
    serialize_data,
    create_backup,
)
from encode_decode_base64 import decode_from_base64, encode_to_base64
from modol_krypto import Modol_Krypto

APP_PATH = Path(__file__).parent.resolve()
DB_FILE = "passwords.json"


def generate_strong_password() -> str:
    character_groups = (
        string.ascii_lowercase,
        string.ascii_uppercase,
        string.digits,
        string.punctuation,
    )
    password_characters = [secrets.choice(group) for group in character_groups]
    all_characters = "".join(character_groups)
    password_characters.extend(
        secrets.choice(all_characters) for _ in range(16)
    )
    secrets.SystemRandom().shuffle(password_characters)
    return "".join(password_characters)


# Style ciemny i jasny z zoltymi akcentami
THEMES = {
    "dark": {
        "bg": "#111113",
        "surface": "#1B1B1F",
        "surface_hover": "#232329",
        "input_bg": "#141417",
        "border": "#2C2C34",
        "text": "#F4F4F5",
        "text_muted": "#A1A1AA",
        "accent": "#FACC15",
        "accent_hover": "#EAB308",
        "accent_text": "#111113",
        "danger": "#EF4444",
    },
    "light": {
        "bg": "#F4F4F6",
        "surface": "#FFFFFF",
        "surface_hover": "#F9FAFB",
        "input_bg": "#F8F9FA",
        "border": "#E4E4E7",
        "text": "#18181B",
        "text_muted": "#71717A",
        "accent": "#EAB308",
        "accent_hover": "#CA8A04",
        "accent_text": "#18181B",
        "danger": "#DC2626",
    },
}


def build_stylesheet(mode: str) -> str:
    t = THEMES[mode]
    return f"""
    QMainWindow, QDialog, QWidget#CentralRoot {{
        background-color: {t['bg']};
        color: {t['text']};
        font-family: "Segoe UI", "Inter", "San Francisco", sans-serif;
    }}

    QLabel {{
        color: {t['text']};
        background: transparent;
    }}

    QLabel#MutedLabel {{
        color: {t['text_muted']};
    }}

    QLabel#ErrorLabel {{
        color: {t['danger']};
        font-weight: 600;
    }}

    QLabel#LogoBadge {{
        background-color: {t['accent']};
        color: {t['accent_text']};
        border-radius: 14px;
        font-size: 22px;
        font-weight: 800;
    }}

    QLabel#AvatarBadge {{
        background-color: {t['accent']};
        color: {t['accent_text']};
        border-radius: 20px;
        font-size: 16px;
        font-weight: 800;
    }}

    QFrame#Card {{
        background-color: {t['surface']};
        border: 1px solid {t['border']};
        border-radius: 16px;
    }}

    QFrame#PasswordCard {{
        background-color: {t['surface']};
        border: 1px solid {t['border']};
        border-radius: 14px;
    }}

    QFrame#PasswordCard:hover {{
        border: 1px solid {t['accent']};
    }}

    QLineEdit {{
        background-color: {t['input_bg']};
        color: {t['text']};
        border: 1px solid {t['border']};
        border-radius: 10px;
        padding: 10px 14px;
        font-size: 14px;
    }}

    QLineEdit:focus {{
        border: 1.5px solid {t['accent']};
    }}

    QPushButton#PrimaryButton {{
        background-color: {t['accent']};
        color: {t['accent_text']};
        border: none;
        border-radius: 10px;
        padding: 11px 18px;
        font-size: 14px;
        font-weight: 700;
    }}

    QPushButton#PrimaryButton:hover {{
        background-color: {t['accent_hover']};
    }}

    QPushButton#PrimaryButton:disabled {{
        opacity: 0.6;
    }}

    QPushButton#SecondaryButton {{
        background-color: {t['surface']};
        color: {t['text']};
        border: 1px solid {t['border']};
        border-radius: 10px;
        padding: 9px 14px;
        font-size: 13px;
        font-weight: 600;
    }}

    QPushButton#SecondaryButton:hover {{
        background-color: {t['surface_hover']};
        border: 1px solid {t['accent']};
    }}

    QPushButton#GhostButton {{
        background-color: transparent;
        color: {t['text_muted']};
        border: 1px solid {t['border']};
        border-radius: 8px;
        padding: 6px 10px;
        font-size: 12px;
        font-weight: 600;
    }}

    QPushButton#GhostButton:hover {{
        color: {t['text']};
        border: 1px solid {t['accent']};
    }}

    QProgressBar {{
        background-color: {t['input_bg']};
        border: none;
        border-radius: 4px;
        height: 6px;
    }}

    QProgressBar::chunk {{
        background-color: {t['accent']};
        border-radius: 4px;
    }}

    QScrollArea {{
        border: none;
        background: transparent;
    }}

    QWidget#ScrollContent {{
        background: transparent;
    }}

    QScrollBar:vertical {{
        background: transparent;
        width: 8px;
        margin: 0px;
    }}

    QScrollBar::handle:vertical {{
        background: {t['border']};
        border-radius: 4px;
        min-height: 24px;
    }}

    QScrollBar::handle:vertical:hover {{
        background: {t['accent']};
    }}

    QScrollBar::add-line:vertical, QScrollBar::sub-line:vertical {{
        height: 0px;
    }}
    """


# ladowanie modulo kryptografii i pliku z baza hasel

class VaultService:
    def __init__(self, db_file: str = DB_FILE):
        self.db_file = db_file
        self.crypto = Modol_Krypto()
        self.salt: bytes | None = None
        self.key: bytes | None = None
        self.vault: list[dict] = []
        self.is_unlocked = False
        self.was_modified = False

    def has_existing_vault(self) -> bool:
        if not os.path.exists(self.db_file):
            return False
        try:
            data = load_database(self.db_file)
            return bool(data and data.get("crypto"))
        except (OSError, ValueError, json.JSONDecodeError):
            return False

    def create_vault(self, master_password: str) -> None:
        self.salt = self.crypto.generate_salt(16)
        self.key = self.crypto.pbkdf2_hmac_sha_256(
            master_password.encode("utf-8"), self.salt
        )
        self.vault = []
        self.is_unlocked = True
        self.save_vault()

    def unlock_vault(self, master_password: str) -> None:
        db_data = load_database(self.db_file)
        if not db_data or not db_data.get("crypto"):
            raise ValueError("Brak poprawnych metadanych kryptograficznych w bazie.")

        salt = decode_from_base64(db_data["crypto"]["salt"])
        key = self.crypto.pbkdf2_hmac_sha_256(
            master_password.encode("utf-8"), salt
        )

        b64_ciphertext = db_data.get("ciphertext", "")
        if b64_ciphertext:
            iv = decode_from_base64(db_data["crypto"]["iv"])
            ciphertext = decode_from_base64(b64_ciphertext)
            saved_mac = decode_from_base64(db_data["crypto"]["mac"])
            expected_mac = self.crypto.hmac_sha_256(key, iv + ciphertext)

            if not self.crypto.const_time_compare_hmac(saved_mac, expected_mac):
                raise ValueError("Niepoprawne hasło główne lub plik bazy został zmodyfikowany.")

            cipher = AES256CBC(key, iv)
            decrypted_bytes = cipher.decrypt(ciphertext)
            vault = deserialize_data(decrypted_bytes)
        else:
            vault = []

        self.salt = salt
        self.key = key
        self.vault = vault
        self.is_unlocked = True

    def save_vault(self) -> bool:
        if not self.is_unlocked or self.key is None or self.salt is None:
            return False

        new_iv = self.crypto.generate_salt(16)
        cipher = AES256CBC(self.key, new_iv)
        serialized = serialize_data(self.vault)
        new_ciphertext = cipher.encrypt(serialized)
        mac_tag = self.crypto.hmac_sha_256(self.key, new_iv + new_ciphertext)

        output_data = {
            "crypto": {
                "salt": encode_to_base64(self.salt),
                "iv": encode_to_base64(new_iv),
                "mac": encode_to_base64(mac_tag),
            },
            "ciphertext": encode_to_base64(new_ciphertext),
        }
        return save_database(self.db_file, output_data)

    def create_backup(self) -> None:
        create_backup(self.db_file)

    def add_entry(self, service: str, login: str, password: str) -> None:
        self.vault.append({"service": service, "login": login, "password": password})
        if self.save_vault():
            self.was_modified = True

    def edit_entry(self, index: int, service: str, login: str, password: str) -> None:
        if not 0 <= index < len(self.vault):
            raise IndexError("Nieprawidłowy indeks wpisu w sejfie.")

        self.vault[index] = {
            "service": service,
            "login": login,
            "password": password,
        }
        if self.save_vault():
            self.was_modified = True

    def delete_entry(self, index: int) -> None:
        if not 0 <= index < len(self.vault):
            raise IndexError("Nieprawidłowy indeks wpisu w sejfie.")

        del self.vault[index]
        if self.save_vault():
            self.was_modified = True

    def lock(self) -> None:
        self.key = None
        self.salt = None
        self.vault = []
        self.is_unlocked = False


class CryptoWorker(QThread):
    success = Signal()
    error = Signal(str)

    def __init__(self, service: VaultService, mode: str, password: str):
        super().__init__()
        self.service = service
        self.mode = mode
        self.password = password

    def run(self) -> None:
        try:
            if self.mode == "create":
                self.service.create_vault(self.password)
            else:
                self.service.unlock_vault(self.password)
            self.success.emit()
        except Exception as exc:
            self.error.emit(str(exc))



# interfejs GUI

class PasswordCard(QFrame):
    edit_requested = Signal(int, dict)
    delete_requested = Signal(int)
    copy_requested = Signal(str)

    def __init__(self, index: int, entry: dict):
        super().__init__()
        self.setObjectName("PasswordCard")
        self.index = index
        self.entry = entry
        self.is_revealed = False

        layout = QHBoxLayout(self)
        layout.setContentsMargins(18, 14, 18, 14)
        layout.setSpacing(12)

        # Monogram serwisu
        initial = (entry.get("service") or "?")[0].upper()
        avatar = QLabel(initial)
        avatar.setObjectName("AvatarBadge")
        avatar.setFixedSize(40, 40)
        avatar.setAlignment(Qt.AlignmentFlag.AlignCenter)
        layout.addWidget(avatar)

        # Nazwa serwisu i login
        info_col = QVBoxLayout()
        info_col.setSpacing(2)

        service_label = QLabel(entry.get("service", ""))
        service_font = QFont()
        service_font.setPointSize(11)
        service_font.setBold(True)
        service_label.setFont(service_font)

        login_label = QLabel(entry.get("login", ""))
        login_label.setObjectName("MutedLabel")

        info_col.addWidget(service_label)
        info_col.addWidget(login_label)
        layout.addLayout(info_col, stretch=2)

        # Hasło (zamaskowane / jawne)
        self.pass_label = QLabel("••••••••••••")
        self.pass_label.setFont(QFont("Consolas", 10))
        self.pass_label.setMinimumWidth(130)
        layout.addWidget(self.pass_label, stretch=1)

        # Przyciski akcji
        self.toggle_btn = QPushButton("Pokaż")
        self.toggle_btn.setObjectName("GhostButton")
        self.toggle_btn.setCursor(Qt.CursorShape.PointingHandCursor)
        self.toggle_btn.clicked.connect(self._toggle_password)

        self.copy_login_btn = QPushButton("Kopiuj login")
        self.copy_login_btn.setObjectName("GhostButton")
        self.copy_login_btn.setCursor(Qt.CursorShape.PointingHandCursor)
        self.copy_login_btn.clicked.connect(
            lambda: self.copy_requested.emit(self.entry.get("login", ""))
        )

        self.copy_pass_btn = QPushButton("Kopiuj hasło")
        self.copy_pass_btn.setObjectName("GhostButton")
        self.copy_pass_btn.setCursor(Qt.CursorShape.PointingHandCursor)
        self.copy_pass_btn.clicked.connect(
            lambda: self.copy_requested.emit(self.entry.get("password", ""))
        )

        self.edit_btn = QPushButton("Edytuj")
        self.edit_btn.setObjectName("GhostButton")
        self.edit_btn.setCursor(Qt.CursorShape.PointingHandCursor)
        self.edit_btn.clicked.connect(
            lambda: self.edit_requested.emit(self.index, self.entry)
        )

        self.delete_btn = QPushButton("Usuń")
        self.delete_btn.setObjectName("GhostButton")
        self.delete_btn.setCursor(Qt.CursorShape.PointingHandCursor)
        self.delete_btn.clicked.connect(
            lambda: self.delete_requested.emit(self.index)
        )

        layout.addWidget(self.toggle_btn)
        layout.addWidget(self.copy_login_btn)
        layout.addWidget(self.copy_pass_btn)
        layout.addWidget(self.edit_btn)
        layout.addWidget(self.delete_btn)

    def _toggle_password(self) -> None:
        self.is_revealed = not self.is_revealed
        if self.is_revealed:
            self.pass_label.setText(self.entry.get("password", ""))
            self.toggle_btn.setText("Ukryj")
        else:
            self.pass_label.setText("••••••••••••")
            self.toggle_btn.setText("Pokaż")


class AddPasswordDialog(QDialog):
    def __init__(self, parent: QWidget | None = None, entry: dict | None = None):
        super().__init__(parent)
        self.setWindowTitle("Edytuj hasło" if entry is not None else "Dodaj nowe hasło")
        self.setFixedWidth(500)

        layout = QVBoxLayout(self)
        layout.setContentsMargins(24, 24, 24, 24)
        layout.setSpacing(12)

        title = QLabel(
            "Edytuj wpis w sejfie" if entry is not None else "Nowy wpis w sejfie"
        )
        title_font = QFont()
        title_font.setPointSize(14)
        title_font.setBold(True)
        title.setFont(title_font)
        layout.addWidget(title)

        self.service_input = QLineEdit()
        self.service_input.setPlaceholderText("Serwis (np. GitHub, Gmail)")

        self.login_input = QLineEdit()
        self.login_input.setPlaceholderText("Login / e-mail")

        # Pole hasła + przycisk generatora
        pass_row = QHBoxLayout()
        pass_row.setSpacing(12)

        self.password_input = QLineEdit()
        self.password_input.setPlaceholderText("Hasło")
        self.password_input.setEchoMode(QLineEdit.EchoMode.Password)

        self.generate_btn = QPushButton("Generuj")
        self.generate_btn.setObjectName("SecondaryButton")
        self.generate_btn.setMinimumWidth(88)
        self.generate_btn.setCursor(Qt.CursorShape.PointingHandCursor)
        self.generate_btn.clicked.connect(self.generate_strong_password)

        self.show_password_btn = QPushButton("Pokaż")
        self.show_password_btn.setObjectName("SecondaryButton")
        self.show_password_btn.setMinimumWidth(84)
        self.show_password_btn.setCursor(Qt.CursorShape.PointingHandCursor)
        self.show_password_btn.clicked.connect(self.toggle_password_visibility)

        pass_row.addWidget(self.password_input, stretch=1)
        pass_row.addWidget(self.generate_btn)
        pass_row.addWidget(self.show_password_btn)

        self.error_label = QLabel("")
        self.error_label.setObjectName("ErrorLabel")

        layout.addWidget(self.service_input)
        layout.addWidget(self.login_input)
        layout.addLayout(pass_row)
        layout.addWidget(self.error_label)

        if entry is not None:
            self.service_input.setText(entry.get("service", ""))
            self.login_input.setText(entry.get("login", ""))
            self.password_input.setText(entry.get("password", ""))

        btn_row = QHBoxLayout()
        cancel_btn = QPushButton("Anuluj")
        cancel_btn.setObjectName("SecondaryButton")
        cancel_btn.clicked.connect(self.reject)

        save_btn = QPushButton("Zapisz")
        save_btn.setObjectName("PrimaryButton")
        save_btn.clicked.connect(self._validate_and_accept)

        btn_row.addWidget(cancel_btn)
        btn_row.addWidget(save_btn)
        layout.addLayout(btn_row)

    def generate_strong_password(self) -> None:
        self.password_input.setText(generate_strong_password())

    def toggle_password_visibility(self) -> None:
        is_hidden = self.password_input.echoMode() == QLineEdit.EchoMode.Password
        self.password_input.setEchoMode(
            QLineEdit.EchoMode.Normal if is_hidden else QLineEdit.EchoMode.Password
        )
        self.show_password_btn.setText("Ukryj" if is_hidden else "Pokaż")

    def _validate_and_accept(self) -> None:
        if not self.service_input.text().strip() or not self.password_input.text():
            self.error_label.setText("Podaj nazwę serwisu oraz hasło.")
            return
        self.accept()

    def get_data(self) -> tuple[str, str, str]:
        return (
            self.service_input.text().strip(),
            self.login_input.text().strip(),
            self.password_input.text(),
        )


# Ekran logowania lub tworzenia nowej bazy

class LoginPage(QWidget):
    unlocked = Signal()
    theme_toggled = Signal()

    def __init__(self, vault_service: VaultService):
        super().__init__()
        self.vault_service = vault_service
        self.worker: CryptoWorker | None = None
        self.is_new_vault = False

        outer_layout = QVBoxLayout(self)
        outer_layout.setContentsMargins(24, 20, 24, 24)

        top_bar = QHBoxLayout()
        top_bar.addStretch()
        self.theme_btn = QPushButton("☀ Tryb jasny")
        self.theme_btn.setObjectName("SecondaryButton")
        self.theme_btn.setCursor(Qt.CursorShape.PointingHandCursor)
        self.theme_btn.clicked.connect(self.theme_toggled.emit)
        top_bar.addWidget(self.theme_btn)
        outer_layout.addLayout(top_bar)

        outer_layout.addStretch()

        card_container = QHBoxLayout()
        card_container.addStretch()

        card = QFrame()
        card.setObjectName("Card")
        card.setFixedWidth(420)

        card_layout = QVBoxLayout(card)
        card_layout.setContentsMargins(32, 36, 32, 32)
        card_layout.setSpacing(14)

        logo_row = QHBoxLayout()
        logo_badge = QLabel("AES")
        logo_badge.setObjectName("LogoBadge")
        logo_badge.setFixedSize(64, 48)
        logo_badge.setAlignment(Qt.AlignmentFlag.AlignCenter)
        logo_row.addWidget(logo_badge)
        logo_row.addStretch()
        card_layout.addLayout(logo_row)

        self.title_label = QLabel("Odblokuj sejf")
        title_font = QFont()
        title_font.setPointSize(20)
        title_font.setBold(True)
        self.title_label.setFont(title_font)

        self.subtitle_label = QLabel("Wprowadź hasło główne, aby odszyfrować bazę.")
        self.subtitle_label.setObjectName("MutedLabel")
        self.subtitle_label.setWordWrap(True)

        card_layout.addWidget(self.title_label)
        card_layout.addWidget(self.subtitle_label)
        card_layout.addSpacing(6)

        self.pass_input = QLineEdit()
        self.pass_input.setPlaceholderText("Hasło główne")
        self.pass_input.setEchoMode(QLineEdit.EchoMode.Password)
        self.pass_input.returnPressed.connect(self._handle_submit)
        card_layout.addWidget(self.pass_input)

        self.confirm_input = QLineEdit()
        self.confirm_input.setPlaceholderText("Potwierdź hasło główne")
        self.confirm_input.setEchoMode(QLineEdit.EchoMode.Password)
        self.confirm_input.returnPressed.connect(self._handle_submit)
        card_layout.addWidget(self.confirm_input)

        self.progress = QProgressBar()
        self.progress.setRange(0, 0)
        self.progress.setTextVisible(False)
        self.progress.hide()
        card_layout.addWidget(self.progress)

        self.error_label = QLabel("")
        self.error_label.setObjectName("ErrorLabel")
        self.error_label.setWordWrap(True)
        card_layout.addWidget(self.error_label)

        self.submit_btn = QPushButton("Odblokuj")
        self.submit_btn.setObjectName("PrimaryButton")
        self.submit_btn.setCursor(Qt.CursorShape.PointingHandCursor)
        self.submit_btn.clicked.connect(self._handle_submit)
        card_layout.addWidget(self.submit_btn)

        card_container.addWidget(card)
        card_container.addStretch()
        outer_layout.addLayout(card_container)
        outer_layout.addStretch()

        self.refresh_mode()

    def refresh_mode(self) -> None:
        self.pass_input.clear()
        self.confirm_input.clear()
        self.error_label.clear()
        self.progress.hide()
        self.submit_btn.setEnabled(True)

        self.is_new_vault = not self.vault_service.has_existing_vault()
        if self.is_new_vault:
            self.title_label.setText("Utwórz nowy sejf")
            self.subtitle_label.setText(
                "Nie wykryto bazy passwords.json. Ustaw hasło główne do szyfrowania AES-256-CBC."
            )
            self.confirm_input.show()
            self.submit_btn.setText("Utwórz sejf")
        else:
            self.title_label.setText("Odblokuj sejf")
            self.subtitle_label.setText(
                "Wprowadź hasło główne, aby zweryfikować HMAC i odszyfrować hasła."
            )
            self.confirm_input.hide()
            self.submit_btn.setText("Odblokuj")

    def update_theme_button(self, mode: str) -> None:
        self.theme_btn.setText("☀ Tryb jasny" if mode == "dark" else "🌙 Tryb ciemny")

    def _handle_submit(self) -> None:
        password = self.pass_input.text()
        if not password:
            self.error_label.setText("Hasło główne nie może być puste.")
            return

        if self.is_new_vault:
            if password != self.confirm_input.text():
                self.error_label.setText("Hasła muszą być identyczne.")
                return
            action = "create"
            self.submit_btn.setText("Tworzenie klucza (PBKDF2)...")
        else:
            action = "unlock"
            self.submit_btn.setText("Odszyfrowywanie (PBKDF2)...")

        self.error_label.clear()
        self.submit_btn.setEnabled(False)
        self.pass_input.setEnabled(False)
        self.confirm_input.setEnabled(False)
        self.progress.show()

        self.worker = CryptoWorker(self.vault_service, action, password)
        self.worker.success.connect(self._on_success)
        self.worker.error.connect(self._on_error)
        self.worker.start()

    def _on_success(self) -> None:
        self._reset_controls()
        self.unlocked.emit()

    def _on_error(self, message: str) -> None:
        self._reset_controls()
        self.error_label.setText(message)

    def _reset_controls(self) -> None:
        self.progress.hide()
        self.submit_btn.setEnabled(True)
        self.pass_input.setEnabled(True)
        self.confirm_input.setEnabled(True)
        self.submit_btn.setText("Utwórz sejf" if self.is_new_vault else "Odblokuj")


# lista zapisany hasel

class VaultPage(QWidget):
    locked = Signal()
    theme_toggled = Signal()
    clipboard_clear_time_ms=30000

    def __init__(self, vault_service: VaultService):
        super().__init__()
        self.vault_service = vault_service

        self._last_copied_text: str | None = None
        self._clipboard_timer = QTimer(self)
        self._clipboard_timer.setSingleShot(True)
        self._clipboard_timer.timeout.connect(self.clear_clipboard)

        main_layout = QVBoxLayout(self)
        main_layout.setContentsMargins(28, 22, 28, 24)
        main_layout.setSpacing(18)

        # Nagłówek
        header = QHBoxLayout()
        header.setSpacing(12)

        logo = QLabel("AES")
        logo.setObjectName("LogoBadge")
        logo.setFixedSize(48, 36)
        logo.setAlignment(Qt.AlignmentFlag.AlignCenter)
        header.addWidget(logo)

        title = QLabel("Twoje hasła")
        title_font = QFont()
        title_font.setPointSize(18)
        title_font.setBold(True)
        title.setFont(title_font)
        header.addWidget(title)

        self.count_label = QLabel("(0)")
        self.count_label.setObjectName("MutedLabel")
        header.addWidget(self.count_label)

        header.addStretch()

        self.theme_btn = QPushButton("☀ Tryb jasny")
        self.theme_btn.setObjectName("SecondaryButton")
        self.theme_btn.setCursor(Qt.CursorShape.PointingHandCursor)
        self.theme_btn.clicked.connect(self.theme_toggled.emit)

        lock_btn = QPushButton("Zablokuj")
        lock_btn.setObjectName("SecondaryButton")
        lock_btn.setCursor(Qt.CursorShape.PointingHandCursor)
        lock_btn.clicked.connect(self._handle_lock)

        header.addWidget(self.theme_btn)
        header.addWidget(lock_btn)
        main_layout.addLayout(header)

        # Pasek narzędzi: wyszukiwanie i dodawanie
        toolbar = QHBoxLayout()
        toolbar.setSpacing(10)

        self.search_input = QLineEdit()
        self.search_input.setPlaceholderText("Szukaj po nazwie serwisu lub loginie...")
        self.search_input.textChanged.connect(self.search_entries)

        search_btn = QPushButton("Szukaj")
        search_btn.setObjectName("SecondaryButton")
        search_btn.setCursor(Qt.CursorShape.PointingHandCursor)
        search_btn.clicked.connect(lambda: self.search_entries(self.search_input.text()))

        add_btn = QPushButton("+ Dodaj hasło")
        add_btn.setObjectName("PrimaryButton")
        add_btn.setCursor(Qt.CursorShape.PointingHandCursor)
        add_btn.clicked.connect(self._handle_add)

        toolbar.addWidget(self.search_input, stretch=1)
        toolbar.addWidget(search_btn)
        toolbar.addWidget(add_btn)
        main_layout.addLayout(toolbar)

        # Przewijana lista kart z hasłami
        self.scroll_area = QScrollArea()
        self.scroll_area.setWidgetResizable(True)

        self.scroll_content = QWidget()
        self.scroll_content.setObjectName("ScrollContent")
        self.cards_layout = QVBoxLayout(self.scroll_content)
        self.cards_layout.setContentsMargins(0, 4, 6, 4)
        self.cards_layout.setSpacing(10)
        self.cards_layout.setAlignment(Qt.AlignmentFlag.AlignTop)

        self.scroll_area.setWidget(self.scroll_content)
        main_layout.addWidget(self.scroll_area)

    def update_theme_button(self, mode: str) -> None:
        self.theme_btn.setText("☀ Tryb jasny" if mode == "dark" else "🌙 Tryb ciemny")

    def render_entries(self, entries: list[tuple[int,dict]] | None = None) -> None:
        while self.cards_layout.count():
            item = self.cards_layout.takeAt(0)
            widget = item.widget()
            if widget is not None:
                widget.deleteLater()

        is_filtered = entries is not None
        indexed_entries = (
            list(enumerate(self.vault_service.vault))
            if entries is None
            else entries
        )

        total_count = len(self.vault_service.vault)
        if is_filtered:
            self.count_label.setText(f"({len(indexed_entries)}/{total_count})")
        else:
            self.count_label.setText(f"({total_count})")

        if not indexed_entries:
            message = (
                "Brak wpisów pasujących do wyszukiwania."
                if is_filtered and total_count > 0
                else "Sejf jest pusty. Kliknij „+ Dodaj hasło”, aby zapisać pierwszy wpis."
            )
            empty_label = QLabel(message)
            empty_label.setObjectName("MutedLabel")
            empty_label.setAlignment(Qt.AlignmentFlag.AlignCenter)
            empty_label.setSizePolicy(
                QSizePolicy.Policy.Expanding, QSizePolicy.Policy.Expanding
            )
            empty_label.setContentsMargins(0, 60, 0, 0)
            self.cards_layout.addWidget(empty_label)
            return

        for orig_idx, entry in indexed_entries:
            card = PasswordCard(orig_idx, entry)
            card.copy_requested.connect(self.copy_to_clipboard)
            card.edit_requested.connect(self.edit_password_entry)
            card.delete_requested.connect(self.delete_password_entry)
            self.cards_layout.addWidget(card)


    # TODO placeholdery
    def search_entries(self, query: str) -> None:
        normalized_query = query.strip().lower()

        if not normalized_query:
            self.render_entries()
            return

        results = [
            (idx, entry)
            for idx, entry in enumerate(self.vault_service.vault)
            if normalized_query in (entry.get("service") or "").lower()
            or normalized_query in (entry.get("login") or "").lower()
        ]
        self.render_entries(results)

    def copy_to_clipboard(self, text: str) -> None:
        if not text:
            return

        clipboard = QApplication.clipboard()
        if clipboard is None:
            return

        clipboard.setText(text)
        self._last_copied_text = text
        self._clipboard_timer.start(self.clipboard_clear_time_ms)

    def clear_clipboard(self) -> None:
        self._clipboard_timer.stop()
        clipboard = QApplication.clipboard()
        if clipboard is not None and self._last_copied_text is not None:
            if clipboard.text() == self._last_copied_text:
                clipboard.clear()
        self._last_copied_text = None

    def edit_password_entry(self, index: int, entry: dict) -> None:
        dialog = AddPasswordDialog(self, entry)
        if dialog.exec() == QDialog.DialogCode.Accepted:
            service, login, password = dialog.get_data()
            self.vault_service.edit_entry(index, service, login, password)
            self.search_entries(self.search_input.text())

    def delete_password_entry(self, index: int) -> None:
        confirm_dialog = QMessageBox(self)
        confirm_dialog.setWindowTitle("Potwierdź usunięcie")
        confirm_dialog.setIcon(QMessageBox.Icon.Warning)
        confirm_dialog.setText("Czy na pewno chcesz usunąć to hasło?")
        delete_button = confirm_dialog.addButton(
            "Usuń", QMessageBox.ButtonRole.AcceptRole
        )
        cancel_button = confirm_dialog.addButton(
            "Anuluj", QMessageBox.ButtonRole.RejectRole
        )
        confirm_dialog.setDefaultButton(cancel_button)

        screen_geometry = self.screen().availableGeometry()
        confirm_dialog.adjustSize()
        confirm_dialog.move(
            screen_geometry.center() - confirm_dialog.rect().center()
        )
        confirm_dialog.exec()

        if confirm_dialog.clickedButton() is delete_button:
            self.vault_service.delete_entry(index)
            self.search_entries(self.search_input.text())

    def _handle_add(self) -> None:
        dialog = AddPasswordDialog(self)
        if dialog.exec() == QDialog.DialogCode.Accepted:
            service, login, password = dialog.get_data()
            self.vault_service.add_entry(service, login, password)
            self.render_entries()

    def _handle_lock(self) -> None:
        self.clear_clipboard()
        self.search_input.clear()
        self.vault_service.lock()
        self.locked.emit()


# Glowne okno GUI

class MainWindow(QMainWindow):
    def __init__(self):
        super().__init__()
        self.setWindowTitle("AES-256 Password Manager")
        self.resize(980, 620)
        self.setMinimumSize(760, 480)

        self.theme_mode = "dark"
        self.vault_service = VaultService(DB_FILE)

        self.stack = QStackedWidget()
        self.stack.setObjectName("CentralRoot")
        self.setCentralWidget(self.stack)

        self.login_page = LoginPage(self.vault_service)
        self.vault_page = VaultPage(self.vault_service)

        self.stack.addWidget(self.login_page)
        self.stack.addWidget(self.vault_page)

        self.login_page.unlocked.connect(self._show_vault)
        self.login_page.theme_toggled.connect(self._toggle_theme)
        self.vault_page.locked.connect(self._show_login)
        self.vault_page.theme_toggled.connect(self._toggle_theme)

        self._apply_theme()

    def _show_vault(self) -> None:
        self.vault_page.render_entries()
        self.stack.setCurrentWidget(self.vault_page)

    def _show_login(self) -> None:
        self.login_page.refresh_mode()
        self.stack.setCurrentWidget(self.login_page)

    def _toggle_theme(self) -> None:
        self.theme_mode = "light" if self.theme_mode == "dark" else "dark"
        self._apply_theme()

    def _apply_theme(self) -> None:
        QApplication.instance().setStyleSheet(build_stylesheet(self.theme_mode))
        self.login_page.update_theme_button(self.theme_mode)
        self.vault_page.update_theme_button(self.theme_mode)

    def closeEvent(self, event) -> None:
        self.vault_page.clear_clipboard()
        if self.vault_service.was_modified:
            try:
                self.vault_service.create_backup()
                self.vault_service.was_modified = False
            except OSError:
                pass
            
        if self.vault_service.is_unlocked:
            self.vault_service.lock()
        super().closeEvent(event)


if __name__ == "__main__":
    app = QApplication(sys.argv)
    window = MainWindow()
    window.show()
    sys.exit(app.exec())