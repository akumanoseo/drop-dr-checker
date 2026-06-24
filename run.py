# -*- coding: utf-8 -*-
"""
Дроп + DR — одна команда, один результат.

Берёт список "грязных" ссылок из папки input/, чистит до корневых доменов,
проверяет на дроп (RDAP + DNS) и для свободных доменов тянет Domain Rating
из бесплатного Ahrefs API.

Итог: результат.xlsx — две колонки: домен (доступный к регистрации) и его DR.

Запуск:
    python run.py
    python run.py input/мой_список.txt     # можно указать файл явно
"""
import asyncio
import re
import sys
import time
from datetime import datetime, timezone
from pathlib import Path
from typing import Dict, List, Optional, Tuple

import httpx
import tldextract
import dns.asyncresolver

# ── Настройки (трогать не обязательно) ──────────────────────────────
RDAP_CONCURRENCY = 30      # сколько RDAP-запросов параллельно
RDAP_RPS = 12              # лимит RDAP, запросов/сек (если ловишь 429 — уменьши)
RDAP_RETRIES = 4           # повторы при троттлинге реестра
RDAP_TIMEOUT = 12
DNS_CONCURRENCY = 200
DNS_TIMEOUT = 5
DR_CONCURRENCY = 3         # параллельных запросов DR к Ahrefs (бережно)
DR_DELAY_MS = 400          # пауза между запросами DR
DR_RETRIES = 4
DR_TIMEOUT = 20
PROGRESS_EVERY = 50
# ────────────────────────────────────────────────────────────────────

IANA_BOOTSTRAP_URL = "https://data.iana.org/rdap/dns.json"
AHREFS_DR_API = "https://api.ahrefs.com/v3/public/domain-rating-free"

HERE = Path(__file__).resolve().parent
INPUT_DIR = HERE / "input"
RESULT_FILE = HERE / "результат.xlsx"

_EXTRACT = tldextract.TLDExtract(suffix_list_urls=())  # без сетевых запросов


def log(msg: str) -> None:
    print(msg, flush=True)


# ============================================================
#  1. Очистка ссылок до корневых доменов
# ============================================================
def clean_to_root_domain(raw) -> Optional[str]:
    """'http://https//www.SITE.co.uk:8080/path?x' -> 'site.co.uk'. None если мусор."""
    if not raw:
        return None
    s = str(raw).strip().lower()
    if not s or s.startswith("#"):
        return None
    s = re.sub(r"^[a-z]+:\/\/", "", s)   # http:// https://
    s = re.sub(r"^[a-z]+:?\/\/", "", s)  # битый двойной протокол: https//
    s = re.sub(r"^\/+", "", s)
    s = s.split("/")[0].split("?")[0].split("#")[0]
    s = s.split("@")[-1].split(":")[0].strip(".")
    if not s:
        return None
    ext = _EXTRACT.extract_str(s)
    if not ext.suffix or not ext.domain:
        return None
    result = f"{ext.domain}.{ext.suffix}"
    if not re.fullmatch(r"[a-z0-9-]+(\.[a-z0-9-]+)+", result):
        return None
    return result


def read_raw_lines(path: Path) -> List[str]:
    """Читает .xlsx (авто-выбор колонки с URL) или .txt."""
    if path.suffix.lower() in (".xlsx", ".xlsm"):
        import openpyxl
        wb = openpyxl.load_workbook(path, read_only=True, data_only=True)
        rows = [r for r in wb.worksheets[0].iter_rows(values_only=True)]
        wb.close()
        if not rows:
            return []
        ncol = max(len(r) for r in rows)
        probe = rows[: min(200, len(rows))]
        best_col, best_hits = 0, -1
        for c in range(ncol):
            hits = sum(1 for r in probe if c < len(r) and clean_to_root_domain(r[c]))
            if hits > best_hits:
                best_col, best_hits = c, hits
        return [r[best_col] for r in rows if best_col < len(r) and r[best_col] not in (None, "")]
    return [ln for ln in path.read_text(encoding="utf-8", errors="replace").splitlines() if ln.strip()]


def stage_clean(path: Path) -> List[str]:
    log(f"[1/3] Очистка   <-  {path.name}")
    raw = read_raw_lines(path)
    seen, clean = set(), []
    for item in raw:
        d = clean_to_root_domain(item)
        if d and d not in seen:
            seen.add(d)
            clean.append(d)
    log(f"      строк: {len(raw)}  ->  уникальных доменов: {len(clean)}")
    return clean


# ============================================================
#  2. Дроп-чек (RDAP + DNS)
# ============================================================
class RateLimiter:
    def __init__(self, rps: float):
        self.min_interval = 1.0 / rps if rps > 0 else 0
        self._lock = asyncio.Lock()
        self._last = 0.0

    async def wait(self):
        if self.min_interval <= 0:
            return
        async with self._lock:
            delta = time.monotonic() - self._last
            if delta < self.min_interval:
                await asyncio.sleep(self.min_interval - delta)
            self._last = time.monotonic()


async def load_rdap_bootstrap(client) -> Dict[str, str]:
    r = await client.get(IANA_BOOTSTRAP_URL)
    r.raise_for_status()
    out = {}
    for tlds, bases in r.json().get("services", []):
        if bases:
            base = bases[0].rstrip("/")
            for t in tlds:
                out[t.lower()] = base
    return out


async def rdap_check(client, limiter, base, domain) -> str:
    """'registered' | 'available' | 'unknown'. С ретраями: реестры троттлят соединениями."""
    url = f"{base}/domain/{domain}"
    for attempt in range(RDAP_RETRIES + 1):
        try:
            await limiter.wait()
            sc = (await client.get(url, headers={"accept": "application/rdap+json, application/json"})).status_code
            if sc == 200:
                return "registered"
            if sc == 404:
                return "available"
            if sc not in (429, 500, 502, 503, 504):
                return "unknown"
        except Exception:
            pass  # SSLError/таймаут от троттлинга — повторим
        if attempt < RDAP_RETRIES:
            await asyncio.sleep(1.5 * (attempt + 1))
    return "unknown"


async def dns_alive(resolver, domain) -> bool:
    for rtype in ("NS", "SOA"):
        try:
            ans = await resolver.resolve(domain, rtype)
            if ans and len(ans) > 0:
                return True
        except Exception:
            continue
    return False


async def stage_drop(domains: List[str]) -> List[str]:
    log(f"[2/3] Дроп-чек  ·  {len(domains)} доменов (RDAP + DNS)")
    if not domains:
        return []
    limiter = RateLimiter(RDAP_RPS)
    resolver = dns.asyncresolver.Resolver()
    resolver.timeout = resolver.lifetime = DNS_TIMEOUT
    sem_rdap = asyncio.Semaphore(RDAP_CONCURRENCY)
    sem_dns = asyncio.Semaphore(DNS_CONCURRENCY)

    total = len(domains)
    done = 0
    free = 0
    lock = asyncio.Lock()
    candidates: List[str] = []

    async with httpx.AsyncClient(timeout=RDAP_TIMEOUT, follow_redirects=True) as client:
        tld_map = await load_rdap_bootstrap(client)

        async def process(domain: str):
            nonlocal done, free
            tld = _EXTRACT.extract_str(domain).suffix.lower()
            base = tld_map.get(tld, "")
            verdict = "unknown" if not base else None
            if base:
                async with sem_rdap:
                    verdict = await rdap_check(client, limiter, base, domain)

            is_candidate = False
            if verdict in ("available", "unknown"):
                async with sem_dns:
                    alive = await dns_alive(resolver, domain)
                # кандидат = RDAP говорит "свободен" И домен не отвечает по DNS
                if verdict == "available" and not alive:
                    is_candidate = True

            async with lock:
                done += 1
                if is_candidate:
                    free += 1
                    candidates.append(domain)
                if done % PROGRESS_EVERY == 0 or done == total:
                    log(f"      {done}/{total} ({done/total*100:4.1f}%) · свободно: {free}")

        await asyncio.gather(*(process(d) for d in domains))

    candidates.sort()
    log(f"      доступно к регистрации: {len(candidates)}")
    return candidates


# ============================================================
#  3. Domain Rating (бесплатный Ahrefs API)
# ============================================================
async def fetch_dr(client, limiter, domain) -> Optional[float]:
    for attempt in range(DR_RETRIES + 1):
        try:
            await limiter.wait()
            resp = await client.get(AHREFS_DR_API,
                                    params={"target": domain, "output": "json"},
                                    headers={"Accept": "application/json", "User-Agent": "Mozilla/5.0"})
            if resp.status_code == 429:
                if attempt < DR_RETRIES:
                    await asyncio.sleep(2 ** attempt)
                    continue
                return None
            if resp.status_code >= 400:
                return None
            dr = (resp.json() or {}).get("domain_rating", {}).get("domain_rating")
            return float(dr) if isinstance(dr, (int, float)) else None
        except Exception:
            if attempt < DR_RETRIES:
                await asyncio.sleep(1 + attempt)
                continue
            return None
    return None


async def stage_dr(domains: List[str]) -> List[Tuple[str, Optional[float]]]:
    log(f"[3/3] Domain Rating  ·  {len(domains)} доменов (Ahrefs)")
    if not domains:
        return []
    limiter = RateLimiter(1000.0 / DR_DELAY_MS if DR_DELAY_MS > 0 else 0)
    sem = asyncio.Semaphore(DR_CONCURRENCY)
    total = len(domains)
    done = 0
    lock = asyncio.Lock()
    out: List[Tuple[str, Optional[float]]] = [None] * total  # type: ignore

    async with httpx.AsyncClient(timeout=DR_TIMEOUT, follow_redirects=True) as client:
        async def process(idx: int, domain: str):
            nonlocal done
            async with sem:
                dr = await fetch_dr(client, limiter, domain)
            out[idx] = (domain, dr)
            async with lock:
                done += 1
                if done % PROGRESS_EVERY == 0 or done == total:
                    log(f"      {done}/{total} ({done/total*100:4.1f}%)")

        await asyncio.gather(*(process(i, d) for i, d in enumerate(domains)))

    out.sort(key=lambda r: (r[1] is None, -(r[1] or 0)))  # по DR убыванием, пустые в конец
    return out


# ============================================================
#  Запись результата
# ============================================================
def write_result(rows: List[Tuple[str, Optional[float]]]) -> Path:
    import openpyxl
    from openpyxl.styles import Font

    wb = openpyxl.Workbook()
    ws = wb.active
    ws.title = "Дропы"
    ws.append(["Домен", "DR"])
    ws["A1"].font = ws["B1"].font = Font(bold=True)
    for domain, dr in rows:
        ws.append([domain, dr])
    ws.column_dimensions["A"].width = 42
    ws.column_dimensions["B"].width = 10
    ws.freeze_panes = "A2"
    wb.save(RESULT_FILE)
    return RESULT_FILE


# ============================================================
#  Точка входа
# ============================================================
def find_input() -> Optional[Path]:
    INPUT_DIR.mkdir(exist_ok=True)
    files = [p for p in INPUT_DIR.iterdir()
             if p.suffix.lower() in (".xlsx", ".xlsm", ".txt", ".csv")]
    if not files:
        return None
    return max(files, key=lambda p: p.stat().st_mtime)  # самый свежий


async def main():
    t0 = time.time()
    arg = sys.argv[1] if len(sys.argv) > 1 else None
    if arg:
        in_path = Path(arg)
        if not in_path.is_absolute():
            in_path = HERE / in_path
    else:
        in_path = find_input()

    if not in_path or not in_path.exists():
        log("Не найден список для обработки.")
        log(f"Положи файл (.xlsx или .txt) в папку: {INPUT_DIR}")
        return

    clean = stage_clean(in_path)
    candidates = await stage_drop(clean)
    rows = await stage_dr(candidates)
    if not rows:
        log("\nСвободных доменов не найдено — таблицу не создаю.")
        return
    write_result(rows)
    got = sum(1 for _, dr in rows if dr is not None)
    log(f"\nГотово за {time.time() - t0:.0f}с.  Доменов в таблице: {len(rows)} (с DR: {got})")
    log(f"Результат: {RESULT_FILE}")


if __name__ == "__main__":
    try:
        sys.stdout.reconfigure(encoding="utf-8")
        sys.stderr.reconfigure(encoding="utf-8")
    except Exception:
        pass
    if sys.platform == "win32":
        asyncio.set_event_loop_policy(asyncio.WindowsSelectorEventLoopPolicy())
    asyncio.run(main())
