from pathlib import Path
import pytest

from core.crypto import CryptoError
from core.database import DatabaseError, VaultDatabase
from core.password_tools import (
    PasswordGenConfig,
    PasswordToolsError,
    audit_entries,
    evaluate_password_weakness,
    generate_password,
)


def test_vault_lifecycle_and_wrong_password(tmp_path: Path) -> None:
    db_path = tmp_path / "vault.db"
    db = VaultDatabase(db_path)
    assert db.is_initialized() is False

    key = db.initialize_vault("StrongMaster_2026", iterations=20_000)
    assert db.is_initialized() is True

    with pytest.raises(DatabaseError):
        db.initialize_vault("AnotherMaster_2026", iterations=20_000)

    entry_id = db.add_entry(
        fernet_key=key,
        title="Mail",
        secret="P@ssw0rd_Mail_99",
        username="user@example.com",
        category="Email",
        note="backup code in safe",
        is_favorite=True,
    )

    with pytest.raises(CryptoError):
        db.unlock("WrongMasterPassword")

    unlocked_key = db.unlock("StrongMaster_2026")
    entry = db.get_entry(entry_id, unlocked_key)
    assert entry is not None
    assert entry.title == "Mail"
    assert entry.secret == "P@ssw0rd_Mail_99"
    assert entry.note == "backup code in safe"
    assert entry.is_favorite is True

    assert db.update_entry(
        entry_id=entry_id,
        fernet_key=unlocked_key,
        title="Mail Updated",
        secret="NewP@ssw0rd_2026!",
        username="user@example.com",
        category="Email",
        is_favorite=False,
    )
    updated = db.get_entry(entry_id, unlocked_key)
    assert updated is not None
    assert updated.title == "Mail Updated"
    assert updated.secret == "NewP@ssw0rd_2026!"
    assert updated.is_favorite is False

    assert db.delete_entry(entry_id) is True
    assert db.get_entry(entry_id, unlocked_key) is None


def test_password_generator_and_audit(tmp_path: Path) -> None:
    cfg = PasswordGenConfig(length=18, exclude_ambiguous=True)
    pwd = generate_password(cfg)
    assert len(pwd) == 18
    assert not any(ch in "0O1lI" for ch in pwd)
    assert evaluate_password_weakness(pwd, min_length=10) == []

    with pytest.raises(PasswordToolsError):
        generate_password(PasswordGenConfig(length=2))

    with pytest.raises(PasswordToolsError):
        generate_password(
            PasswordGenConfig(
                length=12,
                use_lowercase=False,
                use_uppercase=False,
                use_digits=False,
                use_symbols=False,
            )
        )

    db = VaultDatabase(tmp_path / "audit.db")
    key = db.initialize_vault("MasterAudit_123", iterations=20_000)

    db.add_entry(key, "Service A", "SameSecret123!", username="a")
    db.add_entry(key, "Service B", "SameSecret123!", username="b")
    db.add_entry(key, "Weak Service", "1234", username="c")

    entries = db.list_entries(key)
    report = audit_entries(entries, min_length=10)

    assert report.total_entries == 3
    assert report.duplicate_entries_count == 2
    assert report.weak_entries_count >= 1


def test_decoy_vault_isolation_and_clean_audit(tmp_path: Path) -> None:
    main_db = VaultDatabase(tmp_path / "vault.db")
    decoy_db = VaultDatabase(tmp_path / "decoy.db")

    main_key = main_db.initialize_vault("MainMaster_999!", iterations=20_000)
    decoy_key = decoy_db.initialize_vault("DecoyMaster_111!", iterations=20_000)

    main_db.add_entry(main_key, "Work VPN", "Vpn#Ultra99_Secret", category="Работа", is_favorite=True)
    decoy_db.add_entry(decoy_key, "Notes", "Note#Safe88_Pass", category="Личное")

    with pytest.raises(CryptoError):
        main_db.unlock("DecoyMaster_111!")

    with pytest.raises(CryptoError):
        decoy_db.unlock("MainMaster_999!")

    main_entries = main_db.list_entries(main_key)
    decoy_entries = decoy_db.list_entries(decoy_key)

    assert len(main_entries) == 1
    assert main_entries[0].title == "Work VPN"
    assert len(decoy_entries) == 1
    assert decoy_entries[0].title == "Notes"

    clean_report = audit_entries(main_entries, min_length=10)
    assert clean_report.weak_entries_count == 0
    assert clean_report.duplicate_entries_count == 0
    assert clean_report.issues == []