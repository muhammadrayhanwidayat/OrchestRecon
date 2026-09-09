"""Telegram notifications. Summaries only - never payloads or response bodies."""

from __future__ import annotations

import html

import requests
from colorama import Fore, Style

_SEV_EMOJI = {"critical": "🔴", "high": "🟠", "medium": "🟡", "low": "🔵", "info": "⚪"}
_SEV_RANK = {"info": 0, "low": 1, "medium": 2, "high": 3, "critical": 4}


class TelegramNotifier:
    def __init__(self, config):
        tg = config.get("telegram", default={}) or {}
        self.enabled = bool(tg.get("enabled", True) and tg.get("token") and tg.get("chat_id"))
        self.token = tg.get("token")
        self.chat_id = tg.get("chat_id")
        self.min_rank = _SEV_RANK.get(str(tg.get("min_severity", "medium")).lower(), 2)
        if not self.enabled and tg.get("enabled", True):
            print(f"{Fore.YELLOW}[!] Telegram disabled (no TELEGRAM_BOT_TOKEN / TELEGRAM_CHAT_ID){Style.RESET_ALL}")

    # ---- transport --------------------------------------------------
    def _send(self, text: str) -> bool:
        if not self.enabled:
            return False
        for chunk_start in range(0, len(text), 3800):
            chunk = text[chunk_start:chunk_start + 3800]
            try:
                r = requests.post(
                    f"https://api.telegram.org/bot{self.token}/sendMessage",
                    json={"chat_id": self.chat_id, "text": chunk,
                          "parse_mode": "HTML", "disable_web_page_preview": True},
                    timeout=10,
                )
                if r.status_code != 200:
                    print(f"{Fore.RED}[✗] Telegram API {r.status_code}{Style.RESET_ALL}")
                    return False
            except requests.RequestException as e:
                print(f"{Fore.RED}[✗] Telegram send failed: {e}{Style.RESET_ALL}")
                return False
        return True

    # ---- messages ----------------------------------------------
    def start(self, targets: list[str]) -> None:
        self._send(f"🚀 <b>OrchestRecon</b> started — {len(targets)} target(s):\n"
                   + "\n".join(f"  • {html.escape(t)}" for t in targets[:20]))

    def target_report(self, report: dict) -> None:
        if not self.enabled:
            return
        st = report.get("stats", {})
        sev = st.get("by_severity", {})
        lines = [f"🎯 <b>{html.escape(report['target'])}</b> — scan complete",
                 f"subdomains {report['assets'].get('subdomains_count', 0)} · "
                 f"live {report['assets'].get('live_count', 0)} · "
                 f"findings {st.get('total', 0)}"]
        if sev:
            lines.append(" · ".join(f"{_SEV_EMOJI.get(k, '')}{k} {v}" for k, v in sorted(
                sev.items(), key=lambda kv: -_SEV_RANK.get(kv[0], 0))))
        top = [f for f in report.get("findings", [])
               if _SEV_RANK.get(f["severity"], 0) >= self.min_rank
               and f.get("confidence") in ("firm", "confirmed")][:5]
        for f in top:
            lines.append(f"{_SEV_EMOJI.get(f['severity'], '')} <b>{html.escape(f['name'])}</b>\n"
                         f"   {html.escape(f['host'])} · {f.get('owasp', '')} · {f.get('confidence', '')}")
        self._send("\n".join(lines))

    def batch_rollup(self, reports: list[dict]) -> None:
        if not self.enabled or len(reports) < 2:
            return
        total = sum(r.get("stats", {}).get("total", 0) for r in reports)
        crit = sum(r.get("stats", {}).get("by_severity", {}).get("critical", 0) for r in reports)
        lines = [f"📊 <b>Batch complete</b> — {len(reports)} targets, {total} findings, {crit} critical"]
        for r in reports:
            st = r.get("stats", {})
            lines.append(f"  • {html.escape(r['target'])}: {st.get('total', 0)} "
                         f"({st.get('by_severity', {}).get('critical', 0)} crit)")
        self._send("\n".join(lines))
