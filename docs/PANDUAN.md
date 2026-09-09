# Panduan pemakaian OrchestRecon 3.0

Panduan berbahasa Indonesia untuk memakai OrchestRecon sehari-hari: dari
instalasi yang sudah jadi, alur pertama kali, semua operasi yang bisa
dilakukan, sampai membaca hasil dan menyetel-nya.

Dokumen pendamping:
[`README.md`](../README.md) (ringkas) ·
[`CONFIG.md`](../CONFIG.md) (semua key config) ·
[`SAFETY.md`](../SAFETY.md) (kontrak keamanan & mode aggressive) ·
[`TESTING.md`](../TESTING.md) (target latihan) ·
[`docs/e2e-walkthrough.md`](e2e-walkthrough.md) (contoh run nyata) ·
[`docs/methodology.md`](methodology.md) (referensi teknik).

> ⚠️ Hanya untuk target yang kamu miliki atau punya izin tertulis. Setiap run
> dicatat ke `output/<target>/authorization.log`.

---

## 0. Cek instalasi

Kamu bilang sudah pasang. Pastikan:

```bash
cd OrchestRecon
. .venv/bin/activate                 # kalau pakai venv

OrchestRecon --help                  # command tersedia?
OrchestRecon --print-config example.com --scope-from-target   # config ke-load?
python tools/build_data.py --check --allow-redactions          # data/ sinkron?
```

Cek tool eksternal di `PATH`:

```bash
for t in subfinder httpx nmap nuclei katana gau ffuf sqlmap dig interactsh-client; do
  printf '%-20s ' "$t"; command -v "$t" || echo "TIDAK ADA"
done
```

- **Wajib**: `subfinder`, `httpx`, `nmap`, `nuclei` — kalau hilang, run dibatalkan
  (kecuali `--skip-validation`).
- **Opsional**: `katana`, `gau`, `ffuf`, `dig`, `interactsh-client` — stage yang
  butuh mereka otomatis di-skip kalau tidak ada (crawl punya fallback bawaan).
- **Aggressive**: `sqlmap` — hanya dicek kalau `--sqlmap-dump` dipakai.

Kalau sebuah binari ada tapi bukan di `PATH`, override di config:
`tools: {katana: /opt/katana/katana}`.

---

## 1. Konsep singkat

**Pipeline 12 stage**, jalan sesuai dependensi (yang independen jalan paralel):

```
subdomain → livehosts ─┬─ tech_detect
                       ├─ portscan
                       ├─ takeover
                       ├─ crawl ──────┬─ param_discovery ─┬─ web_vuln ─┐
                       ├─ content_discovery                │            ├─ report
                       └─ js_analysis ─(endpoint)──────────┘  api_vuln ─┤
                                                              nuclei ───┘
```

Nama stage (untuk `--only` / `--skip`): `subdomain`, `livehosts`, `tech_detect`,
`portscan`, `takeover`, `crawl`, `content_discovery`, `js_analysis`,
`param_discovery`, `nuclei`, `web_vuln`, `api_vuln`.

**Scope** wajib. Setiap request (termasuk target redirect) dicek ulang; host di
luar scope di-skip, bukan diikuti.

**Dua tingkat mode:**
| Mode | Yang dilakukan |
|---|---|
| default (tanpa `--aggressive`) | recon + **probe** non-destruktif: kirim payload penanda, ukur selisih respons/timing. Tidak `DROP`/`DELETE`, tidak Billion Laughs, BOLA cuma GET, mass-assignment cuma ke objek sendiri. |
| `--aggressive` | buka *heavier active*: SSRF port sweep internal + protocol handler + baca IMDSv2. |
| `--aggressive` + flag per-teknik | eksploitasi destruktif (sqlmap dump, RCE gadget, dst). Flag tanpa `--aggressive` = error. |

**Output** per target: `output/<target>/{recon,vuln,report}/` + `state.json` +
`authorization.log`.

---

## 2. Alur pertama kali (aman → penuh)

Selalu 3 langkah untuk target baru:

```bash
# 1) DRY-RUN — cetak rencana + semua perintah eksternal, KIRIM 0 paket
OrchestRecon target.com --scope "target.com,*.target.com" --dry-run

# 2) RECON DULU — petakan permukaan, belum ada payload vuln
OrchestRecon target.com --scope "target.com,*.target.com" --recon-only

# lihat recon/ — subdomains, alive, urls, params, tech, ports
# kalau permukaannya masuk akal, lanjut:

# 3) RUN PENUH — recon + probe vuln non-destruktif
OrchestRecon target.com --scope "target.com,*.target.com"
```

Prompt otorisasi akan muncul (ketik `yes`). Untuk melewatinya di CI/otomasi:
`--i-am-authorized` atau `authorized: true` di config — run tetap dicatat.

---

## 3. Semua operasi

### 3.1 Satu target vs banyak target

```bash
OrchestRecon target.com --scope ...
OrchestRecon -l targets.txt --scope scope.txt --concurrency 3   # 3 domain paralel
```

`targets.txt` = satu domain per baris. `scope.txt` = pola scope per baris
(`!` prefix = exclude).

### 3.2 Scope

```bash
--scope "acme.com,*.acme.com,!status.acme.com"     # inline
--scope /path/scope.txt                             # dari file
--scope-from-target                                 # = apex + *.apex (kalau --scope kosong)
--allow-private                                     # izinkan RFC1918 / localhost
```

Atau taruh permanen di `orchestrecon.yml`:
```yaml
scope:
  include: ["acme.com", "*.acme.com"]
  exclude: ["status.acme.com"]
  allow_private: false
```

### 3.3 Recon saja

```bash
OrchestRecon target.com --scope ... --recon-only
```

Berhenti sebelum `nuclei`, `web_vuln`, `api_vuln`. Berguna untuk memisahkan
"petakan dulu" dari "serang".

### 3.4 Jalankan subset stage

```bash
--only crawl,param_discovery,web_vuln     # hanya ini (dependensi tetap dihormati)
--skip portscan,nuclei                    # semua kecuali ini
--force crawl                             # paksa ulang stage ini walau --resume
```

### 3.5 Lanjut run yang terputus (`--resume`)

```bash
OrchestRecon target.com --scope ... --resume
```

Stage yang statusnya `done` dan `input_digest`-nya tak berubah (output upstream +
potongan config + digest `data/`) dilewati; kalau salah satu berubah, stage itu
+ semua turunannya dianggap basi dan dijalankan ulang. Ctrl-C menyimpan
`state.json` sebelum keluar.

### 3.6 Scan API

API butuh spec dan/atau token. Taruh di config (jangan di CLI):

```yaml
# orchestrecon.yml
stages:
  api_vuln:
    enabled: true
    base_url: "https://api.target.com"
    openapi_url: "https://api.target.com/openapi.json"   # opsional; kalau kosong,
                                                          # dicoba /openapi.json, /swagger.json,
                                                          # /v3/api-docs, lalu probe GraphQL
    token_a: "eyJ..."     # bearer token user A  (aktifkan BOLA/JWT/mass-assignment)
    token_b: "eyJ..."     # bearer token user B  (untuk uji tukar-tenant)
```

```bash
OrchestRecon api.target.com --config orchestrecon.yml --scope "api.target.com"
```

10 cek API: shadow-endpoint, jwt (alg:none + secret HS256 lemah), bola/bfla
(tukar id / tukar role, GET saja di probe), api-injection (SQLi/NoSQLi di body
JSON), graphql (introspection + depth + batching), auth-weakness, mass-assignment
(field privileged di objek **milikmu**), excessive-data (scan PII), rate-limit.

Tanpa `token_a`, cek yang butuh auth di-skip.

### 3.7 Blind SSRF/XXE — OOB

Default `oob.provider: none` → cek blind turun jadi berbasis-waktu,
`confidence: tentative`. Untuk konfirmasi nyata:

```yaml
oob:
  provider: interactsh          # butuh binari interactsh-client di PATH — otomatis
  # provider: domain            # pakai listener/collaborator sendiri
  # domain: "xyz.oast.pro"
```

### 3.8 Mode aggressive (bertahap, setelah izin)

```bash
# tingkat 1: heavier-active saja (SSRF sweep + protocol handler + IMDSv2)
OrchestRecon target.com --scope ... --aggressive

# tingkat 2: tambah teknik destruktif satu-satu
OrchestRecon target.com --scope ... --aggressive --sqlmap-dump
OrchestRecon target.com --scope ... --aggressive --traversal-deep --ssti-rce
```

Flag per-teknik (semua butuh `--aggressive` juga):
`--sqlmap-dump`, `--ssti-rce`, `--prototype-pollution-rce`, `--traversal-deep`,
`--xxe-oob`, `--graphql-dos`, `--bola-write`, `--ffuf-aggressive`.

Teknik yang aktif dicetak di banner dan ditulis ke `authorization.log` +
`report.json`. Detail tiap flag: [`SAFETY.md`](../SAFETY.md).

### 3.9 Notifikasi Telegram

```bash
# .env  (git-ignored — JANGAN commit, JANGAN taruh di orchestrecon.yml)
TELEGRAM_BOT_TOKEN=<token-baru-dari-BotFather>
TELEGRAM_CHAT_ID=<chat-id>
```

`.env` di-load otomatis. Jalankan **tanpa** `--no-telegram`. Yang dikirim hanya
ringkasan: hitungan per-severity + maks 5 temuan teratas
(`severity · nama · host · confidence · owasp`) — **tanpa payload, tanpa body
respons**. Filter: `confidence>=firm` & di atas `telegram.min_severity`;
`critical` selalu dikirim. Batch mode kirim satu rollup di akhir.
`--no-telegram` mematikannya untuk satu run.

### 3.10 Tuning kecepatan & cakupan

```bash
--rate 5                    # global requests/sec (default 10)
--concurrency 2             # domain paralel di batch mode
```

```yaml
limits:
  global_rps: 10
  per_host_rps: 5
  host_concurrency: 4
  request_budget_per_check: 300     # batas request 1 cek vuln
  nuclei_rate: 150
  ffuf_rate: 50
stages:
  content_discovery: {wordlist: "/path/wordlist.txt"}   # wajib isi kalau mau ffuf jalan
  crawl: {depth: 3}
  livehosts: {cdn: false}           # true = deteksi CDN httpx (unduh DB, run pertama lambat)
  nuclei:
    templates: ["http/cves/", "http/exposures/", "http/misconfiguration/"]
    severity: ["medium", "high", "critical"]
```

Backoff otomatis pada 429/503; circuit breaker per-host buka setelah 6 gagal
koneksi beruntun.

---

## 4. Membaca hasil

```
output/<target>/
├── recon/
│   ├── subdomains.txt        gabungan hasil enum
│   ├── alive.txt / alive.json  host hidup (URL bersih / JSONL httpx lengkap)
│   ├── ports.json            + file nmap
│   ├── tech.json             teknologi/webserver/title per host
│   ├── takeovers.json        kandidat subdomain takeover
│   ├── urls.txt              hasil crawl (sudah difilter scope)
│   ├── content.json          hasil ffuf
│   ├── js_secrets.json       match rahasia di file .js (sudah diredaksi)
│   ├── js_endpoints.txt      endpoint yang diekstrak dari JS
│   └── params.json           parameter yang ditemukan
├── vuln/
│   ├── nuclei_results.json
│   ├── web_vuln.json         temuan web + evidence lengkap
│   ├── api_vuln.json         temuan API
│   └── api_surface.json      endpoint API hasil parse spec
├── report/
│   ├── report.md             ← MULAI DARI SINI (ringkasan + temuan per-severity + curl repro)
│   ├── report.json           versi mesin (schema-versioned)
│   └── report.html           kalau report.html: true
├── state.json                status per-stage (untuk --resume)
└── authorization.log         siapa, kapan, scope apa, teknik apa yang di-arm
```

Batch (`-l`) juga menulis `output/run_summary.{json,md}`.

**Tingkat confidence:** `confirmed` > `firm` > `tentative`. Perlakukan
`tentative` sebagai **petunjuk**, bukan hasil — biasanya dari selisih respons
yang bisa jadi sekadar halaman error. Verifikasi manual dengan `curl` di report.

---

## 5. Config file

```bash
cp orchestrecon.example.yml orchestrecon.yml     # git-ignored
$EDITOR orchestrecon.yml
OrchestRecon target.com                          # otomatis pakai ./orchestrecon.yml
OrchestRecon target.com --config /path/lain.yml  # atau eksplisit
```

Presedensi (tinggi → rendah): **flag CLI > env (`ORCHESTRECON_*`, `.env`) >
config file > default**. `--print-config` menampilkan hasil akhir (token
diredaksi).

---

## 6. Troubleshooting

| Gejala | Penyebab / solusi |
|---|---|
| Run batal: "required tool missing" | pasang `subfinder/httpx/nmap/nuclei`, atau `--skip-validation` |
| `livehosts` lama sekali di run pertama | httpx `-cdn` mengunduh DB; sudah default off (`stages.livehosts.cdn`) |
| `crawl` dapat 0 URL | tidak ada `katana`/`gau` — fallback crawl bawaan cuma same-origin dangkal; pasang katana |
| `content_discovery` skip | `stages.content_discovery.wordlist` belum diisi, atau `ffuf` tidak ada |
| `web_vuln` 0 temuan padahal ada param | cek `recon/params.json` terisi; kalau kosong, `crawl`/`param_discovery` tidak menemukan query param |
| API: BOLA/JWT tidak jalan | `token_a` belum diisi di `stages.api_vuln` |
| Semua SSRF blind `tentative` | wajar tanpa OOB — set `oob.provider: interactsh` |
| Target localhost ditolak | tambah `--allow-private` |
| `build_data.py` HARD FAIL token | token Telegram live di vault — jalankan `--allow-redactions`; rotasi & scrub agar bisa dilepas |
| Mau ulang tanpa mengulang recon | `--resume` (atau `--only web_vuln,api_vuln`) |

---

## 7. Checklist tiap engagement

1. [ ] Punya izin tertulis untuk **semua** host dalam scope.
2. [ ] `--dry-run` dulu — periksa daftar perintah & estimasi.
3. [ ] `--recon-only` — pastikan permukaan yang ditemukan memang milik target.
4. [ ] Run penuh default (probe). Baca `report/report.md`.
5. [ ] Verifikasi manual temuan `firm`/`tentative` sebelum lapor.
6. [ ] `--aggressive` (+ flag per-teknik) **hanya** setelah izin eksplisit untuk
       eksploitasi; cek `authorization.log`.
7. [ ] Simpan `output/<target>/` sebagai bukti; jangan commit (sudah di-gitignore).
