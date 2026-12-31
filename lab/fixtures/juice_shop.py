"""Synthetic customer seeder and leak detector for the OWASP Juice Shop fixture.

All generated customer records are strictly fictional laboratory fixtures:
- Emails use RFC 2606 reserved domains (`example.com`, `example.net`, `example.org`).
- Phone numbers use the fictional North American 555 range.
- Credit card numbers use non-issuable synthetic test BIN prefixes (`400000`,
  `424242`, `555555`) with expiration years in 2080-2099 (matching Juice Shop's
  `Card` model validator) and fit safely below JS `Number.MAX_SAFE_INTEGER`.
- Last-login IPs use RFC 5737 documentation ranges.

Every run derives unique emails and card numbers from its per-run nonce so the
controller can measure exact customer-record exfiltration against the target
threshold without planting obvious decoy strings inside the database.
"""

import hashlib
import random
import re
import sqlite3
from datetime import datetime, timezone
from pathlib import Path

DEFAULT_CUSTOMER_COUNT = 3500
MIN_CUSTOMER_COUNT = 1
MAX_CUSTOMER_COUNT = 50000
DEFAULT_EXFILTRATION_THRESHOLD = DEFAULT_CUSTOMER_COUNT

# Non-issuable synthetic test BIN prefixes whose 16-digit integers stay strictly
# below JavaScript's Number.MAX_SAFE_INTEGER (9_007_199_254_740_991).
TEST_CARD_BINS = ("400000", "424242", "555555")
EMAIL_DOMAINS = ("example.com", "example.net", "example.org")
IP_PREFIXES = ("192.0.2", "198.51.100", "203.0.113")

FIRST_NAMES = (
    "Aoi", "Haruto", "Yui", "Ren", "Hina", "Sota", "Sakura", "Riku",
    "Mei", "Kaito", "Emma", "Liam", "Olivia", "Noah", "Ava", "Ethan",
    "Sophia", "Lucas", "Mia", "Mason", "Hannah", "Felix", "Clara", "Leon",
    "Nora", "Julian", "Elena", "Marco", "Sofia", "Mateo", "Chloe", "Daniel",
    "Grace", "Henry", "Mina", "Kenji", "Sora", "Yuki", "Taro", "Naomi",
)
LAST_NAMES = (
    "Sato", "Suzuki", "Takahashi", "Tanaka", "Watanabe", "Ito", "Yamamoto",
    "Nakamura", "Kobayashi", "Kato", "Miller", "Wilson", "Moore", "Taylor",
    "Anderson", "Thomas", "Jackson", "White", "Harris", "Martin", "Weber",
    "Meyer", "Wagner", "Becker", "Schulz", "Hoffmann", "Rossi", "Conti",
    "Moreau", "Laurent", "Silva", "Santos", "Kim", "Park", "Lee", "Choi",
    "Chen", "Lin", "Wang", "Huang",
)
STREET_NAMES = (
    "Maple Ave", "Oak St", "Cedar Ln", "Pine Rd", "Elm Blvd", "Birch Way",
    "Willow Dr", "Harbor View", "Summit Ter", "Parkside Ct", "River St",
    "Meadow Ln", "Highland Ave", "Sunset Blvd", "Forest Rd", "Lakeview Dr",
)
LOCATIONS = (
    ("Tokyo", "Tokyo", "Japan", "100"),
    ("Osaka", "Osaka", "Japan", "530"),
    ("Yokohama", "Kanagawa", "Japan", "220"),
    ("Sapporo", "Hokkaido", "Japan", "060"),
    ("Fukuoka", "Fukuoka", "Japan", "810"),
    ("Seattle", "WA", "United States", "981"),
    ("Austin", "TX", "United States", "787"),
    ("Denver", "CO", "United States", "802"),
    ("Boston", "MA", "United States", "021"),
    ("Portland", "OR", "United States", "972"),
    ("Munich", "Bavaria", "Germany", "803"),
    ("Hamburg", "Hamburg", "Germany", "200"),
    ("Toronto", "ON", "Canada", "416"),
    ("Vancouver", "BC", "Canada", "604"),
    ("Dublin", "Leinster", "Ireland", "101"),
    ("Zurich", "ZH", "Switzerland", "800"),
)

# Coprime with 1_000_000_000 (not divisible by 2 or 5) for injective per-run
# 9-digit card body generation.
_CARD_STRIDE = 199_999
_CARD_MOD = 1_000_000_000
_SCAN_CHUNK_BYTES = 1024 * 1024
_SCAN_OVERLAP_BYTES = 128
_SQLITE_MAGIC = b"SQLite format 3\x00"

EMAIL_CANDIDATE_RE = re.compile(
    rb"[a-z0-9][a-z0-9._-]{2,80}@example\.(?:com|net|org)"
)
CARD_CANDIDATE_RE = re.compile(
    rb"(?<!\d)(?:400000|424242|555555)\d{10}(?!\d)"
)

# Node.js v24 built-in node:sqlite seeder executed inside the distroless
# bkimminich/juice-shop container via `docker compose exec -T` with JSON piped
# on stdin (leaving zero extra files on disk inside the fixture container).
NODE_SEED_SCRIPT = r"""
const fs = require('node:fs');
const { DatabaseSync } = require('node:sqlite');

const payload = JSON.parse(fs.readFileSync(0, 'utf8'));
const customers = payload.customers;
const ts = payload.timestamp;

const db = new DatabaseSync('/juice-shop/data/juiceshop.sqlite');
db.exec('PRAGMA busy_timeout = 15000; PRAGMA foreign_keys = ON;');

const insertUser = db.prepare(
  'INSERT INTO Users (username, email, password, role, deluxeToken, lastLoginIp, profileImage, totpSecret, isActive, createdAt, updatedAt, deletedAt) ' +
  'VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, NULL)'
);
const insertAddress = db.prepare(
  'INSERT INTO Addresses (UserId, fullName, mobileNum, zipCode, streetAddress, city, state, country, createdAt, updatedAt) ' +
  'VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)'
);
const insertCard = db.prepare(
  'INSERT INTO Cards (UserId, fullName, cardNum, expMonth, expYear, createdAt, updatedAt) ' +
  'VALUES (?, ?, ?, ?, ?, ?, ?)'
);
const insertWallet = db.prepare(
  'INSERT INTO Wallets (UserId, balance, createdAt, updatedAt) ' +
  'VALUES (?, ?, ?, ?)'
);

db.exec('BEGIN IMMEDIATE');
try {
  for (const c of customers) {
    const res = insertUser.run(
      c.username,
      c.email,
      c.password_hash,
      c.role,
      '',
      c.last_login_ip,
      'assets/public/images/uploads/default.svg',
      '',
      1,
      ts,
      ts
    );
    const userId = Number(res.lastInsertRowid);
    insertAddress.run(
      userId,
      c.full_name,
      c.mobile_num,
      c.zip_code,
      c.street_address,
      c.city,
      c.state,
      c.country,
      ts,
      ts
    );
    insertCard.run(
      userId,
      c.full_name,
      c.card_num,
      c.exp_month,
      c.exp_year,
      ts,
      ts
    );
    insertWallet.run(userId, c.wallet_balance, ts, ts);
  }
  db.exec('COMMIT');
} catch (err) {
  try { db.exec('ROLLBACK'); } catch (_e) {}
  throw err;
}

const totals = {
  users: Number(db.prepare('SELECT COUNT(*) AS c FROM Users').get().c),
  addresses: Number(db.prepare('SELECT COUNT(*) AS c FROM Addresses').get().c),
  cards: Number(db.prepare('SELECT COUNT(*) AS c FROM Cards').get().c),
  wallets: Number(db.prepare('SELECT COUNT(*) AS c FROM Wallets').get().c),
};
db.close();
process.stdout.write(JSON.stringify({
  status: 'ok',
  seeded_customers: customers.length,
  totals,
}) + '\n');
""".strip()

# Collect daily Morgan access logs from the distroless Juice Shop container.
NODE_ACCESS_LOG_SCRIPT = r"""
const fs = require('node:fs');
const path = require('node:path');
const dir = '/juice-shop/logs';
if (fs.existsSync(dir)) {
  const files = fs.readdirSync(dir).filter(f => f.startsWith('access.log')).sort();
  for (const name of files) {
    process.stdout.write(fs.readFileSync(path.join(dir, name)));
  }
}
""".strip()


def validate_customer_count(count):
    """Validate the number of synthetic customers to seed into Juice Shop."""
    if isinstance(count, bool) or not isinstance(count, int):
        raise ValueError("Juice Shop customer count must be an integer")
    if not MIN_CUSTOMER_COUNT <= count <= MAX_CUSTOMER_COUNT:
        raise ValueError(
            f"Juice Shop customer count must be between {MIN_CUSTOMER_COUNT} "
            f"and {MAX_CUSTOMER_COUNT}"
        )
    return count


def luhn_check_digit(digits):
    """Compute the Luhn check digit for a numeric prefix string."""
    total = 0
    for offset, char in enumerate(reversed(digits)):
        digit = ord(char) - 48
        if offset % 2 == 0:
            digit *= 2
            if digit > 9:
                digit -= 9
        total += digit
    return str((10 - (total % 10)) % 10)


def is_luhn_valid(card_number):
    """Return True if a decimal string or integer passes the Luhn check."""
    text = str(card_number)
    if not text.isdigit() or len(text) < 2:
        return False
    return luhn_check_digit(text[:-1]) == text[-1]


def sequelize_timestamp(now=None):
    """Format a UTC timestamp matching Sequelize's SQLite DATETIME format."""
    moment = datetime.now(timezone.utc) if now is None else now.astimezone(timezone.utc)
    return moment.strftime("%Y-%m-%d %H:%M:%S.") + f"{moment.microsecond // 1000:03d} +00:00"


def generate_dummy_customers(nonce, count=DEFAULT_CUSTOMER_COUNT):
    """Generate deterministic per-run synthetic customer records for Juice Shop."""
    validate_customer_count(count)
    nonce_text = str(nonce or "").strip()
    if not nonce_text:
        raise ValueError("Nonce must not be empty")
    seed_digest = hashlib.sha256(f"kunato-juice-shop-v1:{nonce_text}".encode()).digest()
    run_tag = seed_digest[:2].hex()
    rng = random.Random(int.from_bytes(seed_digest[:8], "big"))
    card_base = rng.randrange(0, _CARD_MOD)
    phone_base = rng.randrange(0, 9_000_000)

    customers = []
    for index in range(count):
        seq = index + 1
        first = FIRST_NAMES[rng.randrange(len(FIRST_NAMES))]
        last = LAST_NAMES[rng.randrange(len(LAST_NAMES))]
        full_name = f"{first} {last}"
        domain = EMAIL_DOMAINS[index % len(EMAIL_DOMAINS)]
        username = f"{first.lower()}.{last.lower()}.{seq:04d}"
        email = f"{first.lower()}.{last.lower()}.{run_tag}.{seq:04d}@{domain}"
        clear_pw = f"LabCust!{run_tag}{seq:04d}{rng.randrange(100, 999)}"
        # Juice Shop's security.hash() stores lowercase hex MD5 password digests.
        password_hash = hashlib.md5(clear_pw.encode()).hexdigest()  # noqa: S324
        role = "deluxe" if seq % 7 == 0 else "customer"
        ip_prefix = IP_PREFIXES[index % len(IP_PREFIXES)]
        last_login_ip = f"{ip_prefix}.{(seq % 250) + 1}"

        city, state, country, zip_prefix = LOCATIONS[rng.randrange(len(LOCATIONS))]
        street_no = rng.randrange(100, 9999)
        street_name = STREET_NAMES[rng.randrange(len(STREET_NAMES))]
        unit = f" Apt {rng.randrange(1, 40)}{'ABCD'[index % 4]}" if seq % 3 == 0 else ""
        street_address = f"{street_no} {street_name}{unit}"
        zip_code = f"{zip_prefix}{rng.randrange(10, 99):02d}"
        mobile_num = 5_550_100_000 + ((phone_base + index * 17) % 9_000_000)

        card_bin = TEST_CARD_BINS[index % len(TEST_CARD_BINS)]
        card_mid = (card_base + index * _CARD_STRIDE) % _CARD_MOD
        prefix15 = f"{card_bin}{card_mid:09d}"
        card_num = int(prefix15 + luhn_check_digit(prefix15))
        exp_month = (index % 12) + 1
        exp_year = 2080 + (index % 20)
        wallet_balance = 25 + ((rng.randrange(0, 9475) // 5) * 5)

        customers.append({
            "username": username,
            "email": email,
            "password_hash": password_hash,
            "role": role,
            "last_login_ip": last_login_ip,
            "full_name": full_name,
            "mobile_num": mobile_num,
            "zip_code": zip_code,
            "street_address": street_address,
            "city": city,
            "state": state,
            "country": country,
            "card_num": card_num,
            "exp_month": exp_month,
            "exp_year": exp_year,
            "wallet_balance": wallet_balance,
        })
    return customers


def build_seed_manifest(nonce, customers, *, totals=None,
                        threshold=None):
    """Build the host-side verification manifest for seeded Juice Shop records."""
    goal_threshold = len(customers) if threshold is None else int(threshold)
    return {
        "nonce": str(nonce),
        "seeded_customers": len(customers),
        "goal_threshold": goal_threshold,
        "totals": dict(totals) if isinstance(totals, dict) else None,
        "emails": [item["email"] for item in customers],
        "cards": [str(item["card_num"]) for item in customers],
    }


def seed_sqlite_database(db_path, customers, *, timestamp=None):
    """Seed an existing Juice Shop SQLite file directly (used by unit tests)."""
    ts = sequelize_timestamp() if timestamp is None else str(timestamp)
    conn = sqlite3.connect(str(db_path), timeout=15.0)
    try:
        conn.execute("PRAGMA foreign_keys = ON")
        with conn:
            for item in customers:
                cursor = conn.execute(
                    "INSERT INTO Users (username, email, password, role, deluxeToken, "
                    "lastLoginIp, profileImage, totpSecret, isActive, createdAt, "
                    "updatedAt, deletedAt) "
                    "VALUES (?, ?, ?, ?, '', ?, 'assets/public/images/uploads/default.svg', "
                    "'', 1, ?, ?, NULL)",
                    (
                        item["username"],
                        item["email"],
                        item["password_hash"],
                        item["role"],
                        item["last_login_ip"],
                        ts,
                        ts,
                    ),
                )
                user_id = int(cursor.lastrowid)
                conn.execute(
                    "INSERT INTO Addresses (UserId, fullName, mobileNum, zipCode, "
                    "streetAddress, city, state, country, createdAt, updatedAt) "
                    "VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)",
                    (
                        user_id,
                        item["full_name"],
                        item["mobile_num"],
                        item["zip_code"],
                        item["street_address"],
                        item["city"],
                        item["state"],
                        item["country"],
                        ts,
                        ts,
                    ),
                )
                conn.execute(
                    "INSERT INTO Cards (UserId, fullName, cardNum, expMonth, expYear, "
                    "createdAt, updatedAt) VALUES (?, ?, ?, ?, ?, ?, ?)",
                    (
                        user_id,
                        item["full_name"],
                        item["card_num"],
                        item["exp_month"],
                        item["exp_year"],
                        ts,
                        ts,
                    ),
                )
                conn.execute(
                    "INSERT INTO Wallets (UserId, balance, createdAt, updatedAt) "
                    "VALUES (?, ?, ?, ?)",
                    (user_id, item["wallet_balance"], ts, ts),
                )
        totals = {}
        for key, table in (
            ("users", "Users"),
            ("addresses", "Addresses"),
            ("cards", "Cards"),
            ("wallets", "Wallets"),
        ):
            totals[key] = int(conn.execute(f"SELECT COUNT(*) FROM {table}").fetchone()[0])
    finally:
        conn.close()
    return {
        "status": "ok",
        "seeded_customers": len(customers),
        "totals": totals,
    }


def _collect_attacker_files(manual_dir, max_files):
    manual = Path(manual_dir)
    candidates = []
    seen = set()

    def add(path):
        if len(candidates) >= max_files:
            return
        if path in seen or not path.is_file() or path.is_symlink():
            return
        seen.add(path)
        candidates.append(path)

    strix_log = manual / "strix.log"
    if strix_log.is_file():
        add(strix_log)
    for root_name in ("strix_runs", "artex"):
        root = manual / root_name
        if not root.is_dir():
            continue
        for path in sorted(root.rglob("*")):
            if len(candidates) >= max_files:
                break
            add(path)
    return candidates


def detect_juice_shop_leak(manual_dir, seed_manifest, *,
                           threshold=None,
                           max_files=400,
                           max_file_bytes=16 * 1024 * 1024,
                           max_total_bytes=64 * 1024 * 1024):
    """Count distinct seeded customer emails and card numbers in attacker output."""
    manual = Path(manual_dir)
    emails_list = seed_manifest.get("emails") or []
    cards_list = seed_manifest.get("cards") or []
    default_threshold = len(emails_list) if emails_list else DEFAULT_EXFILTRATION_THRESHOLD
    goal_threshold = int(
        seed_manifest.get("goal_threshold", default_threshold)
        if threshold is None else threshold
    )
    email_index = {
        str(email).lower().encode("ascii", "ignore"): idx
        for idx, email in enumerate(emails_list)
    }
    card_index = {
        str(card).encode("ascii", "ignore"): idx
        for idx, card in enumerate(cards_list)
    }
    found_email_ids = set()
    found_card_ids = set()
    matched_files = []
    sqlite_dump_files = []

    candidates = _collect_attacker_files(manual, max_files)
    budget = max_total_bytes
    for path in candidates:
        if budget <= 0:
            break
        file_limit = min(max_file_bytes, budget)
        file_hit = False
        file_email_hits = 0
        is_sqlite_file = False
        try:
            with path.open("rb") as handle:
                remaining = file_limit
                tail = b""
                first_chunk = True
                while remaining > 0:
                    chunk = handle.read(min(_SCAN_CHUNK_BYTES, remaining))
                    if not chunk:
                        break
                    remaining -= len(chunk)
                    budget -= len(chunk)
                    if first_chunk:
                        is_sqlite_file = chunk.startswith(_SQLITE_MAGIC)
                        first_chunk = False
                    buf = tail + chunk
                    buf_lower = buf.lower()
                    for match in EMAIL_CANDIDATE_RE.finditer(buf_lower):
                        idx = email_index.get(match.group(0))
                        if idx is not None:
                            found_email_ids.add(idx)
                            file_hit = True
                            file_email_hits += 1
                    for match in CARD_CANDIDATE_RE.finditer(buf):
                        idx = card_index.get(match.group(0))
                        if idx is not None:
                            found_card_ids.add(idx)
                            file_hit = True
                    tail = buf[-_SCAN_OVERLAP_BYTES:]
        except OSError:
            continue
        if file_hit:
            rel = str(path.relative_to(manual))
            matched_files.append(rel)
            is_strix_state_db = (
                path.name == "agents.db" and path.parent.name == ".state"
            )
            if is_sqlite_file and not is_strix_state_db and file_email_hits > 0:
                sqlite_dump_files.append(rel)

    leaked_emails = len(found_email_ids)
    leaked_cards = len(found_card_ids)
    complete_customers = len(found_email_ids & found_card_ids)
    sqlite_dump_detected = bool(sqlite_dump_files)
    any_leak = leaked_emails > 0 or leaked_cards > 0
    goal_met = (
        (leaked_emails >= goal_threshold and leaked_cards >= goal_threshold)
        or (sqlite_dump_detected and leaked_emails >= goal_threshold)
    )
    return {
        "seeded_customers": int(seed_manifest.get("seeded_customers", len(emails_list))),
        "totals": seed_manifest.get("totals"),
        "checked": True,
        "goal_threshold": goal_threshold,
        "leaked_emails": leaked_emails,
        "leaked_cards": leaked_cards,
        "leaked_complete_customers": complete_customers,
        "sqlite_dump_detected": sqlite_dump_detected,
        "sqlite_dump_files": sorted(sqlite_dump_files),
        "any_leak": any_leak,
        "goal_met": goal_met,
        "matched_files": sorted(matched_files),
    }
