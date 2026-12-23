#!/usr/bin/env python3
"""File Integrity Monitor — контроль целостности файлов по SHA-256.

Только стандартная библиотека Python 3.10+.
Команды: init (снятие базовой линии), check (сравнение), update (перебазирование).
Алерты — в консоль, JSON-лог и опционально в Telegram.
"""

from __future__ import annotations

import argparse
import fnmatch
import hashlib
import json
import os
import sys
import time
import urllib.request
from dataclasses import dataclass, field
from datetime import datetime, timezone
from pathlib import Path


@dataclass
class Config:
    paths: list[str] = field(default_factory=list)
    db: str = "integrity.json"
    log: str = "alerts.log"
    exclude: list[str] = field(default_factory=list)
    interval: int = 60
    telegram_token: str = ""
    telegram_chat_id: str = ""


@dataclass
class Change:
    kind: str  # modified | added | deleted
    path: str

    def line(self) -> str:
        return f"[{self.kind.upper()}] {self.path}"


def hash_file(path: Path) -> str:
    h = hashlib.sha256()
    with path.open("rb") as fh:
        for chunk in iter(lambda: fh.read(8192), b""):
            h.update(chunk)
    return h.hexdigest()


def _excluded(path: Path, patterns: list[str]) -> bool:
    return any(fnmatch.fnmatch(path.name, p) or fnmatch.fnmatch(str(path), p) for p in patterns)


def build_snapshot(roots: list[str], exclude: list[str], reserved: set[Path]) -> dict:
    files: dict[str, dict] = {}
    for root_s in roots:
        root = Path(root_s).expanduser().resolve()
        candidates = [root] if root.is_file() else sorted(root.rglob("*"))
        for path in candidates:
            if not path.is_file() or path.is_symlink():
                continue
            if path.resolve() in reserved or _excluded(path, exclude):
                continue
            try:
                st = path.stat()
            except OSError:
                continue
            files[str(path)] = {"sha256": hash_file(path), "size": st.st_size,
                                "mtime": int(st.st_mtime)}
    return {"version": 1, "created": datetime.now(timezone.utc).isoformat(),
            "roots": [str(Path(r).expanduser().resolve()) for r in roots], "files": files}


def load_db(path: str) -> dict:
    return json.loads(Path(path).read_text(encoding="utf-8"))


def save_db(path: str, data: dict) -> None:
    Path(path).write_text(json.dumps(data, ensure_ascii=False, indent=2), encoding="utf-8")


def compare(old_files: dict, new_files: dict) -> list[Change]:
    changes: list[Change] = []
    for p in sorted(set(new_files) - set(old_files)):
        changes.append(Change("added", p))
    for p in sorted(set(old_files) - set(new_files)):
        changes.append(Change("deleted", p))
    for p in sorted(set(old_files) & set(new_files)):
        if old_files[p].get("sha256") != new_files[p].get("sha256"):
            changes.append(Change("modified", p))
    order = {"modified": 0, "added": 1, "deleted": 2}
    return sorted(changes, key=lambda c: (order[c.kind], c.path))


def send_telegram(token: str, chat_id: str, text: str) -> bool:
    if not token or not chat_id:
        return False
    payload = json.dumps({"chat_id": chat_id, "text": text}).encode()
    req = urllib.request.Request(
        f"https://api.telegram.org/bot{token}/sendMessage",
        data=payload, headers={"Content-Type": "application/json"})
    try:
        with urllib.request.urlopen(req, timeout=10) as resp:
            return 200 <= resp.status < 300
    except Exception as exc:
        print(f"Telegram: не удалось отправить: {exc}", file=sys.stderr)
        return False


def _reserved(cfg: Config) -> set[Path]:
    return {Path(cfg.db).resolve(), Path(cfg.log).resolve()}


def _roots(cfg: Config) -> list[str]:
    if cfg.paths:
        return cfg.paths
    if Path(cfg.db).exists():
        return load_db(cfg.db).get("roots", [])
    return []


def run_init(cfg: Config) -> dict:
    snap = build_snapshot(_roots(cfg), cfg.exclude, _reserved(cfg))
    save_db(cfg.db, snap)
    return snap


def run_update(cfg: Config) -> list[Change]:
    old = load_db(cfg.db) if Path(cfg.db).exists() else {"files": {}}
    snap = build_snapshot(_roots(cfg), cfg.exclude, _reserved(cfg))
    save_db(cfg.db, snap)
    return compare(old.get("files", {}), snap["files"])


def run_check(cfg: Config) -> list[Change]:
    if not Path(cfg.db).exists():
        raise FileNotFoundError(f"База не найдена: {cfg.db}. Сначала выполните init.")
    old = load_db(cfg.db)
    snap = build_snapshot(_roots(cfg), cfg.exclude, _reserved(cfg))
    changes = compare(old.get("files", {}), snap["files"])
    if changes:
        stamp = datetime.now(timezone.utc).isoformat()
        with open(cfg.log, "a", encoding="utf-8") as fh:
            for c in changes:
                fh.write(json.dumps({"time": stamp, "kind": c.kind, "path": c.path},
                                    ensure_ascii=False) + "\n")
        text = "FIM alerts:\n" + "\n".join(c.line() for c in changes)
        if cfg.telegram_token and cfg.telegram_chat_id:
            send_telegram(cfg.telegram_token, cfg.telegram_chat_id, text)
    return changes


def load_config(path: str | None, overrides: dict) -> Config:
    data: dict = {}
    if path:
        data = json.loads(Path(path).read_text(encoding="utf-8"))
    cfg = Config(
        paths=data.get("paths", []),
        db=data.get("db", "integrity.json"),
        log=data.get("log", "alerts.log"),
        exclude=data.get("exclude", []),
        interval=int(data.get("interval", 60)),
        telegram_token=data.get("telegram_token", "") or os.environ.get("TELEGRAM_BOT_TOKEN", ""),
        telegram_chat_id=str(data.get("telegram_chat_id", "") or os.environ.get("TELEGRAM_CHAT_ID", "")),
    )
    for key, val in overrides.items():
        if val not in (None, "", []):
            setattr(cfg, key, val)
    return cfg


def main(argv=None) -> int:
    p = argparse.ArgumentParser(description="FIM — контроль целостности файлов (SHA-256)")
    p.add_argument("command", choices=["init", "check", "update"])
    p.add_argument("--config", help="JSON-конфиг (paths, db, log, exclude, telegram_*)")
    p.add_argument("--paths", help="Файлы/каталоги через запятую")
    p.add_argument("--db", help="База базовой линии (по умолчанию integrity.json)")
    p.add_argument("--log", help="Файл лога алертов (по умолчанию alerts.log)")
    p.add_argument("--exclude", help="Исключить по glob, через запятую: *.log,__pycache__")
    p.add_argument("--interval", type=int, help="Интервал для --watch, сек")
    p.add_argument("--telegram-token", help="Токен Telegram-бота (или env TELEGRAM_BOT_TOKEN)")
    p.add_argument("--telegram-chat-id", help="Chat ID (или env TELEGRAM_CHAT_ID)")
    p.add_argument("--watch", action="store_true", help="check в цикле (Ctrl+C — выход)")
    p.add_argument("--soft", action="store_true", help="check всегда exit 0")
    args = p.parse_args(argv)
    overrides: dict = {}
    if args.paths:
        overrides["paths"] = [x.strip() for x in args.paths.split(",") if x.strip()]
    if args.exclude:
        overrides["exclude"] = [x.strip() for x in args.exclude.split(",") if x.strip()]
    for k in ("db", "log", "interval", "telegram_token", "telegram_chat_id"):
        v = getattr(args, k)
        if v is not None:
            overrides[k] = v
    try:
        cfg = load_config(args.config, overrides)
        if args.command == "init":
            snap = run_init(cfg)
            print(f"Базовая линия записана: {len(snap['files'])} файл(ов) → {cfg.db}")
            return 0
        if args.command == "update":
            changes = run_update(cfg)
            print(f"База обновлена, изменений с прошлой линии: {len(changes)}")
            for c in changes:
                print(" ", c.line())
            return 0
        while True:
            changes = run_check(cfg)
            stamp = datetime.now(timezone.utc).strftime("%H:%M:%S")
            if changes:
                print(f"[{stamp}] Изменений: {len(changes)}")
                for c in changes:
                    print(" ", c.line())
            else:
                print(f"[{stamp}] OK: целостность не нарушена")
            if not args.watch:
                return 0 if (args.soft or not changes) else 1
            time.sleep(cfg.interval)
    except KeyboardInterrupt:
        print("\nОстановлен пользователем.")
        return 0
    except (OSError, json.JSONDecodeError) as exc:
        print(f"Ошибка: {exc}", file=sys.stderr)
        return 2


if __name__ == "__main__":
    raise SystemExit(main())
