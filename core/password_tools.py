from collections import Counter
from dataclasses import dataclass
import secrets
import string

from core.database import VaultEntry

AMBIGUOUS_CHARS = "Il1O0"


class PasswordToolsError(Exception):
    pass


@dataclass
class PasswordGenConfig:
    length: int = 16
    use_lowercase: bool = True
    use_uppercase: bool = True
    use_digits: bool = True
    use_symbols: bool = True
    exclude_ambiguous: bool = True


@dataclass
class PasswordAuditIssue:
    entry: VaultEntry
    reasons: list[str]
    score: int


@dataclass
class VaultAuditReport:
    total_entries: int
    weak_count: int
    duplicate_count: int
    issues: list[PasswordAuditIssue]

    @property
    def weak_entries_count(self) -> int:
        return self.weak_count

    @property
    def duplicate_entries_count(self) -> int:
        return self.duplicate_count


def generate_password(config: PasswordGenConfig | None = None) -> str:
    cfg = config or PasswordGenConfig()
    if cfg.length < 4:
        raise PasswordToolsError("Длина пароля должна быть не менее 4 символов.")

    pools: list[str] = []
    if cfg.use_lowercase:
        pools.append(string.ascii_lowercase)
    if cfg.use_uppercase:
        pools.append(string.ascii_uppercase)
    if cfg.use_digits:
        pools.append(string.digits)
    if cfg.use_symbols:
        pools.append("!@#$%^&*()-_=+[]{}:;,.?")

    if cfg.exclude_ambiguous:
        pools = ["".join(ch for ch in pool if ch not in AMBIGUOUS_CHARS) for pool in pools]
        pools = [pool for pool in pools if pool]

    if not pools:
        raise PasswordToolsError("Не выбран ни один набор символов.")
    if cfg.length < len(pools):
        raise PasswordToolsError("Длина пароля меньше числа выбранных групп символов.")

    password_chars = [secrets.choice(pool) for pool in pools]
    all_chars = "".join(pools)
    password_chars.extend(secrets.choice(all_chars) for _ in range(cfg.length - len(pools)))
    secrets.SystemRandom().shuffle(password_chars)
    return "".join(password_chars)


def evaluate_password_strength(password: str) -> tuple[int, list[str]]:
    reasons: list[str] = []
    score = 0

    if len(password) >= 12:
        score += 2
    elif len(password) >= 8:
        score += 1
        reasons.append("Короткий пароль (< 12 символов)")
    else:
        reasons.append("Слишком короткий (< 8 символов)")

    has_lower = any(ch.islower() for ch in password)
    has_upper = any(ch.isupper() for ch in password)
    has_digit = any(ch.isdigit() for ch in password)
    has_symbol = any(not ch.isalnum() for ch in password)

    variety = sum([has_lower, has_upper, has_digit, has_symbol])
    if variety >= 3:
        score += 2
    elif variety == 2:
        score += 1
        reasons.append("Мало типов символов")
    else:
        reasons.append("Используется только один тип символов")

    if len(set(password)) <= max(2, len(password) // 3):
        reasons.append("Много повторяющихся символов")
        score = max(0, score - 1)

    return score, reasons


def evaluate_password_weakness(password: str, min_length: int = 8) -> list[str]:
    reasons: list[str] = []
    if len(password) < min_length:
        reasons.append(f"Слишком короткий (< {min_length} символов)")

    has_lower = any(ch.islower() for ch in password)
    has_upper = any(ch.isupper() for ch in password)
    has_digit = any(ch.isdigit() for ch in password)
    has_symbol = any(not ch.isalnum() for ch in password)
    variety = sum([has_lower, has_upper, has_digit, has_symbol])

    if variety < 2:
        reasons.append("Недостаточно типов символов")

    if password and len(set(password)) <= max(2, len(password) // 4):
        reasons.append("Много повторяющихся символов")

    return reasons


def audit_vault_entries(
    entries: list[VaultEntry], min_length: int = 8
) -> VaultAuditReport:
    secret_counts = Counter(entry.secret for entry in entries if entry.secret)
    weak_count = 0
    duplicate_count = 0
    issues: list[PasswordAuditIssue] = []

    for entry in entries:
        score, _ = evaluate_password_strength(entry.secret)
        weakness_reasons = evaluate_password_weakness(entry.secret, min_length=min_length)
        is_weak = bool(weakness_reasons)
        is_duplicate = secret_counts[entry.secret] > 1

        reasons = list(weakness_reasons)
        if is_weak:
            weak_count += 1
        if is_duplicate:
            duplicate_count += 1
            reasons.append(f"Повторяется ({secret_counts[entry.secret]} раз)")

        if is_weak or is_duplicate:
            issues.append(PasswordAuditIssue(entry=entry, reasons=reasons, score=score))

    return VaultAuditReport(
        total_entries=len(entries),
        weak_count=weak_count,
        duplicate_count=duplicate_count,
        issues=issues,
    )


audit_entries = audit_vault_entries