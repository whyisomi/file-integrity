# File Integrity Monitor (FIM)

[![Tests](https://github.com/whyisomi/file-integrity/actions/workflows/test.yml/badge.svg)](https://github.com/whyisomi/file-integrity/actions/workflows/test.yml)

![Пример работы FIM](docs/terminal.png)

Контроль целостности файлов по SHA-256: снимает базовую линию («снимок») файлов и каталогов,
а затем при каждой проверке находит изменения — модифицированные, добавленные и удалённые файлы.
Алерты идут в консоль, JSON-лог и (опционально) в Telegram. Только стандартная библиотека Python.

## Быстрый старт

```bash
# 1) снять базовую линию
python3 fim.py init --paths /etc/ssh,/opt/myapp --db integrity.json

# 2) проверить целостность (exit 1, если что-то изменилось)
python3 fim.py check --db integrity.json

# 3) легитимно обновить базовую линию после своих правок
python3 fim.py update --db integrity.json
```

## Режимы и опции

| Команда/флаг | Описание |
|---|---|
| `init` | записать базу хэшей (перезаписывает) |
| `check` | сравнить текущее состояние с базой; exit 1 при изменениях |
| `update` | перебазировать хэши, показав, что изменилось |
| `--watch --interval 60` | `check` в цикле |
| `--paths a,b` | файлы/каталоги под контролем (рекурсивно) |
| `--exclude "*.log,__pycache__"` | исключения по glob |
| `--config config.json` | JSON-конфиг (см. `config.example.json`) |
| `--telegram-token/--telegram-chat-id` | алерты в Telegram (или env `TELEGRAM_BOT_TOKEN`/`TELEGRAM_CHAT_ID`) |

Telegram-бота создаёт @BotFather, chat_id подскажет @userinfobot.

## Пример вывода

```
$ python3 fim.py init --paths ./demo --db integrity.json
Базовая линия записана: 4 файл(ов) → integrity.json
$ python3 fim.py check --db integrity.json
[13:40:12] Изменений: 2
  [MODIFIED] /home/user/app/main.py
  [ADDED] /home/user/app/backdoor.py
```

## Коды возврата `check`

- `0` — чисто (или задан `--soft`)
- `1` — есть изменения
- `2` — ошибка (нет базы, неверный конфиг)

Удобно ставить по cron/systemd timer:

```bash
python3 fim.py check --config config.json || python3 -c "print('FIM: целостность нарушена')" 
```

## Тесты

```bash
python3 -m unittest -v
```

## Ограничения

- Симлинки не отслеживаются (пропускаются); бинарные файлы хэшируются как есть.
- Триггер — только изменение содержимого (SHA-256): смена mtime без правок алерт не даёт.
- База и лог внутри контролируемого каталога автоматически исключаются из снимка.
- Кто может менять базу, тот может её перебазировать — храните `integrity.json` в недоступном месте (идеально — только для чтения/root).

## Структура

```
fim.py               — хэширование, снимок, diff, алерты, Telegram, CLI
test_fim.py          — тесты хэшей, снимков, exclude и полного цикла init→check→update
config.example.json  — пример конфига
docs/terminal.png    — скриншот демо-прогона
```
