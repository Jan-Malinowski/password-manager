import json
from pathlib import Path
import os
import sys
import time
import tempfile
import shutil
from datetime import datetime

def create_backup(path: str | Path, backup_dir: str="backups", max_backups: int=3) -> None:
    target_path = Path(path).resolve()
    if max_backups<=0 or not target_path.exists() or target_path.stat().st_size == 0:
        return
    backups_path=target_path.parent / backup_dir
    backups_path.mkdir(parents=True, exist_ok=True)
    if sys.platform != "win32":
        os.chmod(backups_path, 0o700)

    timestamp = datetime.now().strftime("%Y-%m-%d_%H-%M-%S_%f")
    backup_name = f"{target_path.stem}_{timestamp}{target_path.suffix}"
    backup_file = backups_path / backup_name

    shutil.copy2(target_path, backup_file)

    pattern = f"{target_path.stem}_*{target_path.suffix}"
    existing_backups = sorted(backups_path.glob(pattern))

    if len(existing_backups) > max_backups:
        for old_backup in existing_backups[:-max_backups]:
            try:
                old_backup.unlink(missing_ok=True)
            except OSError:
                pass

def save_database(path: str, data: dict) -> bool:
    serialized_data = json.dumps(data, ensure_ascii=False, indent=4)
    target_path=Path(path).resolve()
    tmp_path: Path | None = None

    try:
        target_path.parent.mkdir(parents=True, exist_ok=True)
        with tempfile.NamedTemporaryFile(
            mode="w",
            encoding="utf-8",
            dir=target_path.parent,
            prefix=f".{target_path.name}.",
            suffix=".tmp",
            delete=False
        ) as tmp_file:
            tmp_path=Path(tmp_file.name)
            tmp_file.write(serialized_data)
            tmp_file.flush()
            os.fsync(tmp_file.fileno())

        max_attempts = 5 if sys.platform == "win32" else 1
        for attempt in range(max_attempts):
            try:
                os.replace(tmp_path, target_path)
                break
            except PermissionError:
                if attempt == max_attempts - 1:
                    raise
                time.sleep(0.05 * (attempt + 1))

        return True
    except BaseException as exc:
        if tmp_path is not None and tmp_path.exists():
            try:
                tmp_path.unlink()
            except OSError:
                pass
        if isinstance(exc,OSError):
            return False
        raise

def load_database(path: str) -> dict:
    with Path(path).open("r", encoding="utf-8") as database_file:
        data = json.load(database_file)

    if not isinstance(data, dict):
        raise ValueError("Plik bazy danych musi zawierac obiekt JSON.")

    return data

def serialize_data(data: list) -> bytes:
    json_string = json.dumps(data)
    return json_string.encode('utf-8')

def deserialize_data(data: bytes) -> list:
    try:
        json_string=data.decode("utf-8")
        return json.loads(json_string)
    except (UnicodeDecodeError, json.JSONDecodeError) as e:
        raise ValueError("Odszyfrowane dane sa uszkodzone lub nie stanowia poprawnego formatu JSON.") from e