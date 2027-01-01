# Geo Smart Routing

Собственные `geoip.dat` + `geosite.dat` с политикой «умной» маршрутизации для РФ:
**RU → direct, РКН/геоблокировки → proxy, игры → direct (переключаемо), реклама → block,
торренты → block на серверах / direct у клиентов, всё остальное → direct.**

Сборка и публикация — ежедневно в GitHub Actions (03:10 UTC). Один репозиторий, один набор
категорий, одна декларация политики (`config/policy.yaml`).

[![build](https://github.com/grandvan709/geo-smart-routing/actions/workflows/build.yml/badge.svg)](https://github.com/grandvan709/geo-smart-routing/actions/workflows/build.yml)

## Что публикуется

В [Releases](https://github.com/grandvan709/geo-smart-routing/releases) — всегда **один актуальный релиз**
(тег `vYYYY.MM.DD`; прежние релизы и их теги удаляются при каждой публикации):

| Ассет | Что это |
|---|---|
| `geoip.dat` | IP-категории (Xray/v2ray формат) |
| `geosite.dat` | домен-категории (Xray/v2ray формат) |
| `geoip.dat.sha256sum`, `geosite.dat.sha256sum` | `<sha256>  <имя файла>` |
| `MANIFEST.json` | версия, дата, sha256, размеры, количество записей по категориям |

Прямые ссылки (всегда на последний релиз):

```
https://github.com/grandvan709/geo-smart-routing/releases/latest/download/geoip.dat
https://github.com/grandvan709/geo-smart-routing/releases/latest/download/geosite.dat
https://github.com/grandvan709/geo-smart-routing/releases/latest/download/geosite.dat.sha256sum
```

Зеркало (jsDelivr): `https://cdn.jsdelivr.net/gh/grandvan709/geo-smart-routing@release/geoip.dat`
(позже — свой mirror `https://geo.grandvanet.com/...`).

Совместимость: `roscomvpn-geo-sync` умеет тянуть `releases/latest` + `*.sha256sum` — имена
ассетов под это и сделаны.

## Размеры

| Файл | У нас | Для сравнения: Loyalsoldier |
|---|---|---|
| `geoip.dat` | ≈ 0.55 МБ (10 категорий) | 16.8 МБ (261 категория) |
| `geosite.dat` | ≈ 7.5 МБ (25 категорий) | 12.8 МБ (1577 категорий) |

## Категории

Правило именования: **одна сущность = одно имя в обоих файлах** (`geosite:steam` и
`geoip:steam`). В самих `*.dat` имена хранятся в ВЕРХНЕМ регистре (как у Loyalsoldier),
в конфигах Xray пишем строчными — Xray сам приводит код к верхнему регистру.

### geoip.dat

| Категория | Политика | Источники |
|---|---|---|
| `private` | direct | RFC1918, loopback, link-local, CGNAT, ULA, служебные — **без 0.0.0.0/8** |
| `ru` | direct | Loyalsoldier geoip `RU` (GeoIP2-based) + ipdeny `ru-aggregated` + `data/geoip-custom/ru.txt` |
| `rkn-blocked` | proxy | antifilter `ipsum.lst` + Re:filter `ipsum.lst` + `data/geoip-custom/rkn-blocked.txt` |
| `cloudflare` | proxy | AS13335 (stat.ripe.net) + cloudflare.com/ips-v4, ips-v6 |
| `google` | proxy | AS15169, AS36040, AS396982 |
| `telegram` | proxy | AS62041, AS211157, AS59930 |
| `meta` | proxy | AS32934 |
| `twitter` | proxy | AS13414, AS35995 |
| `geoblock` | proxy | Apple AS714, AS6185 (Adobe/Spotify/OpenAI/Anthropic — за CDN, покрыты geosite) |
| `steam` | direct (games) | AS32590 + Steam SDR `GetSDRConfig?appid=730` (222 релея) + `data/geoip-custom/steam.txt` |

### geosite.dat

| Категория | Политика | Источники |
|---|---|---|
| `ru` | direct | Loyalsoldier `CATEGORY-RU` + `data/geosite-custom/ru.txt` |
| `whitelist` | direct | Loyalsoldier `YANDEX, VK, MAILRU, OZON, WILDBERRIES, SBER, MEGAFON, DZEN` + свои (банки, операторы, MAX) |
| `category-ads-all` | block | Loyalsoldier `CATEGORY-ADS-ALL` |
| `win-spy` | block | Loyalsoldier `WIN-SPY` |
| `torrent` | block (server) / direct (client) | свой список: `data/geosite-custom/torrent.txt` |
| `rkn-blocked` | proxy | Re:filter `domains_all.lst` + `community.lst` + antifilter community `domains.lst` + свои |
| `youtube` | proxy | Loyalsoldier `YOUTUBE` |
| `telegram` | proxy | Loyalsoldier `TELEGRAM` |
| `google` | proxy | Loyalsoldier `GOOGLE`, `GOOGLE-PLAY` |
| `cloudflare` | proxy | Loyalsoldier `CLOUDFLARE` |
| `meta` | proxy | Loyalsoldier `FACEBOOK`, `INSTAGRAM`, `WHATSAPP` |
| `twitter` | proxy | Loyalsoldier `TWITTER` |
| `github` | proxy | Loyalsoldier `GITHUB` |
| `twitch` | direct | Loyalsoldier `TWITCH` |
| `twitch-ads` | proxy | свой список: `data/geosite-custom/twitch-ads.txt` |
| `geoblock` | proxy | Loyalsoldier `APPLE`, `ADOBE`, `SPOTIFY`, `OPENAI`, `ANTHROPIC`, `OCULUS` + свои |
| `steam` | direct (games) | Loyalsoldier `STEAM` + свои |
| `epicgames` | direct (games) | Loyalsoldier `EPICGAMES` |
| `riot` | direct (games) | Loyalsoldier `RIOT` |
| `blizzard` | direct (games) | Loyalsoldier `BLIZZARD` (включает battle.net) |
| `escapefromtarkov` | direct (games) | Loyalsoldier `ESCAPEFROMTARKOV` |
| `faceit` | direct (games) | Loyalsoldier `FACEIT` |
| `ea` | direct (games) | Loyalsoldier `EA`, `ORIGIN` |
| `ubisoft` | direct (games) | Loyalsoldier `UBISOFT` |
| `gog` | direct (games) | Loyalsoldier `GOG` |

## Политика и порядок правил

Единый источник правды — [`config/policy.yaml`](config/policy.yaml). `default_policy = direct`.

**Категории не пересекаются** (с 2027-01-01): каждая запись (домен/IP) принадлежит ровно одной
категории. Если запись встречается в нескольких — её оставляет «владелец» по списку `ownership`
в `policy.yaml` (кто раньше в списке, тот владелец), у остальных она удаляется
(`scripts/conflicts.py`; для geoip — вычитание сетей, для geosite — точные дубли + поглощение
поддоменов внутри категории). `validate.py` падает, если хоть одно пересечение осталось.

Кто владелец (кратко): реклама/шпионы/торренты → всегда их; сервисные категории
(`youtube`/`google`/`cloudflare`/`meta`/`twitter`/`telegram`/`github`/`geoblock`) → их домены и
сети; `whitelist`/`ru` → российское (даже если РКН-список его тоже упоминает, и даже если домен
не `.ru`); игры/`twitch` → direct; `rkn-blocked` — в конце (уступает всем).
Для geoip `cloudflare`/`google`/`telegram`/`meta`/`twitter`/`geoblock`/`steam` стоят ВЫШЕ `ru`
(пересечения там — ошибки GeoIP-базы), а `rkn-blocked` — НИЖЕ `ru` (пересёкшиеся с RU сети
вроде `87.240.132.0/24` (VK) или `212.192.156.0/24` (eais.rkn.gov.ru) реально российские → direct).

Порядок правил (кто срабатывает раньше в Xray) остался прежним; после дедупликации он решает
только «покрытие» (например TLD-правило `domain:ru` из `geosite:ru` не мешает `rkn-blocked`
забирать заблокированные `.ru`-поддомены — proxy-правило идёт выше).

| # | Что | Куда |
|---|---|---|
| 1 | реклама: `geosite:category-ads-all`, `geosite:win-spy` | **block** |
| 2 | торренты: `geosite:torrent` | **block** (сервер) / **direct** (клиент) |
| 3 | `geoip:private` | **direct** |
| 4 | **PROXY-БЛОК**: `rkn-blocked`, `geoblock`, `youtube`, `telegram`, `google`, `cloudflare`, `meta`, `twitter`, `github`, `twitch-ads` (geosite + geoip) | **proxy** |
| 5 | **ИГРЫ**: `steam`, `epicgames`, `riot`, `blizzard`, `escapefromtarkov`, `faceit`, `ea`, `ubisoft`, `gog` (+ `geoip:steam`) | **direct** (переключаемо в proxy) |
| 6 | **RU**: `geosite:whitelist`, `geosite:ru`, `geoip:ru` | **direct** |
| 7 | `geosite:twitch` | **direct** |
| 8 | всё остальное | **direct** |

### Пример routing для Xray

```json
{
  "routing": {
    "domainStrategy": "AsIs",
    "rules": [
      { "protocol": ["bittorrent"], "outboundTag": "direct" },
      { "port": "53", "network": "udp", "outboundTag": "dns-out" },
      { "domain": ["geosite:category-ads-all", "geosite:win-spy"], "outboundTag": "block" },
      { "domain": ["geosite:torrent"], "outboundTag": "block" },
      { "ip": ["geoip:private"], "outboundTag": "direct" },

      {
        "domain": ["geosite:rkn-blocked", "geosite:geoblock", "geosite:youtube", "geosite:telegram",
                   "geosite:google", "geosite:cloudflare", "geosite:meta", "geosite:twitter",
                   "geosite:github", "geosite:twitch-ads"],
        "ip": ["geoip:rkn-blocked", "geoip:geoblock", "geoip:google", "geoip:telegram",
               "geoip:cloudflare", "geoip:meta", "geoip:twitter"],
        "outboundTag": "proxy"
      },

      {
        "domain": ["geosite:steam", "geosite:epicgames", "geosite:riot", "geosite:blizzard",
                   "geosite:escapefromtarkov", "geosite:faceit", "geosite:ea",
                   "geosite:ubisoft", "geosite:gog"],
        "ip": ["geoip:steam"],
        "outboundTag": "direct"
      },

      { "domain": ["geosite:whitelist", "geosite:ru"], "ip": ["geoip:ru"], "outboundTag": "direct" },
      { "domain": ["geosite:twitch"], "outboundTag": "direct" },

      { "network": "tcp,udp", "outboundTag": "direct" }
    ]
  }
}
```

Переключить игры в proxy = заменить `outboundTag` на `proxy` в одном правиле (а не 32 CIDR
Valve, как раньше в шаблонах панели).

> В Xray поля правила объединяются по «ИЛИ»: `{"domain": [...], "ip": [...]}` — это
> «домен ИЛИ ip». Теги `proxy`/`block`/`direct`/`dns-out` — из вашего конфига.

## Как это собирается

```
config/geoip.yaml    -> geoip.dat      (ASN / CIDR-листы / Loyalsoldier / Steam SDR / файлы)
config/geosite.yaml  -> geosite.dat    (категории Loyalsoldier / URL-списки доменов / файлы)
config/policy.yaml   -> политика + порядок правил (валидатор + тесты)
config/limits.yaml   -> лимиты размеров и количества записей
data/*-custom/*.txt  -> ручные добавки (применяются ПОСЛЕ источников)
data/ai-overrides.json -> правки ИИ-аудита (та же точка применения)
```

Скрипты:

| Скрипт | Что делает |
|---|---|
| `scripts/build_all.py` | сборка `geoip.dat` + `geosite.dat`, текстовых листингов `release/*/*.txt`, `MANIFEST.json`, `*.sha256sum`; печатает дельту к прошлому `MANIFEST.json` и сводку разрешённых пересечений (`.cache/conflicts-report.json`) |
| `scripts/conflicts.py` | разрешение пересечений категорий: одна запись — один владелец (ownership из policy.yaml) |
| `scripts/validate.py` | гейты: парсинг, категории vs конфиг, политика/приоритеты/ownership, лимиты, **дизъюнктность категорий**, согласованность MANIFEST |
| `scripts/check_coverage.py` | эталонные проверки из `tests/expected.yaml` (домены/адреса → ожидаемая категория/политика) |
| `scripts/xray_smoke.py` | скачивает Xray и гоняет `xray run -test` на конфиге со **всеми** категориями |
| `scripts/probe.py` | «разведка» для ИИ-аудита: DoH-резолв, HTTP-проба, RDAP (чей IP) |
| `scripts/publish_release.sh` | релиз `vYYYY.MM.DD` (ассеты + `.sha256sum`), не трогает ассеты, если sha256 совпали; **удаляет все прежние релизы и теги** — остаётся один актуальный |
| `scripts/build_geoip.py`, `scripts/build_geosite.py` | собственно сборка категорий (включая разрешение пересечений) |
| `scripts/datio.py`, `scripts/gpb.py` | кодек protobuf (geoip/geosite) без внешних зависимостей |
| `scripts/sources.py` | загрузка upstream-источников (ретраи + кэш `.cache/`) |

## Как добавить домен/подсеть

1. Точечно и навсегда — в `data/geosite-custom/<категория>.txt` (формат v2fly
   domain-list-community: `domain:`, `full:`, `keyword:`, `regexp:`; `include:` запрещён)
   или в `data/geoip-custom/<категория>.txt` (CIDR построчно).
2. «Это не работает» — в [`data/requests.txt`](data/requests.txt)
   (одна строка = один случай, с комментарием). Эти строки читает ИИ-аудит.

Ручные списки применяются **после** upstream-источников и дедуплицируются.

## Правки ИИ-аудита (`data/ai-overrides.json`)

```json
{
  "changes": [
    {"op": "add", "list": "geosite/youtube", "value": "domain:youtubekids.com",
     "reason": "...", "source": "...", "confidence": "high", "date": "2026-12-30"},
    {"op": "remove", "list": "geosite/ru", "value": "domain:example.ru", "reason": "dead 30d"},
    {"op": "move", "from": "geosite/ru", "to": "geosite/youtube", "value": "domain:yt.be"}
  ]
}
```

`value` — `domain:...` (geosite) или `cidr:...` (geoip). Применяется при сборке, аудит-след
остаётся в файле.

## ИИ-аудит (DeepSeek)

Ежедневно в 03:40 UTC (после сборки) — `.github/workflows/ai-audit.yml` → `scripts/ai_audit.py`:

1. собирает сводку: категории (записи/дельта к прошлому `MANIFEST.json`), `data/requests.txt`
   (с доказательствами: DoH-резолв, HTTP-код, в каких категориях домен сейчас, RDAP для IP),
   случайную выборку «мёртвых» доменов (NXDOMAIN, по 25 на изменяемую категорию),
   **сэмплы категорий** (по 8 доменов) и **geoip-сэмплы** (по 4 сети + RDAP: name/country/range),
   порядок `ownership` и топ разрешённых сборкой пересечений (`resolved_conflicts`);
2. спрашивает DeepSeek (`deepseek-chat`, промпт — `scripts/prompts/ai_audit.md`) строгим JSON-патчем;
3. валидирует: белый список категорий (`ALLOWED_GEOSITE` / `ALLOWED_GEOIP` в скрипте — `ru`,
   `whitelist`, `private`, `category-ads-all`, `win-spy`, `torrent` менять нельзя; в `ru`/`whitelist`
   разрешён только `move` — «это на самом деле российское»), лимиты за прогон
   (≤50 add / ≤50 remove / ≤10 move), формат `value`;
4. применяет в `data/ai-overrides.json` (если `confidence != low`) → `build_all` + `validate` +
   `check_coverage`; при ошибке — откат;
5. коммитит в `master` (или PR, если ≥10 правок и >10 % категории), затем публикует тег+релиз
   (через `publish_release.sh` — прежние релизы/теги удаляются), отчёт в Telegram (опционально).

Секреты репозитория: **`DEEPSEEK_API_KEY`** (обязателен), `TELEGRAM_BOT_TOKEN` + `TELEGRAM_CHAT_ID`
(+ опционально `TELEGRAM_THREAD_ID` — id темы/топика в супергруппе, уходит как `message_thread_id`).
Предохранитель: `AI_AUDIT_MAX_TOKENS` (по умолчанию 60000) — если прогон съел больше,
правки не применяются. Локально: `DEEPSEEK_API_KEY=... python scripts/ai_audit.py --dry-run`.

## Локальный запуск

Нужен Python 3.11+ (для сборки/валидации) и `pip install pyyaml`; Xray для smoke-теста
скачивается скриптом сам (`.cache/xray/`).

```bash
pip install pyyaml
python scripts/build_all.py      # geoip.dat + geosite.dat + MANIFEST.json -> release/
python scripts/validate.py       # гейты (exit 1 при ошибках)
python scripts/check_coverage.py # эталонные проверки (tests/expected.yaml)
python scripts/xray_smoke.py     # xray run -test со всеми категориями
```

`GSR_CACHE_TTL` (секунды, по умолчанию 3600) — сколько держать скачанное в `.cache/`.

## Источники и благодарности

* [Loyalsoldier/v2ray-rules-dat](https://github.com/Loyalsoldier/v2ray-rules-dat) — база доменных
  категорий (v2fly domain-list-community) и RU-префиксы (GeoIP2-based);
* [v2fly/domain-list-community](https://github.com/v2fly/domain-list-community) — формат и
  источник домен-списков;
* [1andrevich/Re-filter-lists](https://github.com/1andrevich/Re-filter-lists) — актуальные списки
  блокировок РФ (`domains_all.lst`, `community.lst`, `ipsum.lst`);
* [antifilter.download](https://antifilter.download/) — `ipsum.lst`, community `domains.lst`;
* [stat.ripe.net](https://stat.ripe.net/) (RIPE NCC) — announced-prefixes по ASN;
* [ipdeny.com](https://www.ipdeny.com/ipblocks/) — агрегированные RU-префиксы (RIR-based);
* Steam SDR: `api.steampowered.com/ISteamApps/GetSDRConfig`;
* Cloudflare: `cloudflare.com/ips-v4`, `ips-v6`.

Идея «хирургической фильтрации» и набор категорий — по мотивам
[hydraponique/roscomvpn-*](https://github.com/hydraponique).

## Дорожная карта

- **MVP (сейчас):** `geoip.dat` + `geosite.dat`, категории выше, валидатор, релизы.
- **Дальше:** `ai_audit.py` (ежедневный аудит на DeepSeek: чистка мусора, добор пропущенного,
  разбор `data/requests.txt`, авто-коммит изменений в `data/ai-overrides.json` + отчёт в Telegram);
  облегчение (`geosite.dat` меньше за счёт dedupe/сворачивания поддоменов);
  форматы `.mrs` (Mihomo), `.srs` (sing-box), `.txt` и клиентский профиль Mihomo — **после MVP**.

## Структура

```
config/     geoip.yaml, geosite.yaml, policy.yaml, limits.yaml
data/       geoip-custom/, geosite-custom/, ai-overrides.json, requests.txt
scripts/    сборка, валидация, тесты, smoke, публикация
tests/      expected.yaml (эталонные проверки), xray-smoke.json (генерируется)
release/    артефакты сборки (в git не попадает, публикуется в Releases)
.github/    workflows/build.yml (03:10 UTC ежедневно)
```

## Лицензия

MIT (см. [LICENSE](LICENSE)). Данные upstream-источников — под их собственными лицензиями.
