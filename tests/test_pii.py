from ai_guardrails.pii import detect, luhn_ok, redact


def test_luhn_accepts_visa_test_number() -> None:
    assert luhn_ok("4111111111111111")
    assert not luhn_ok("4111111111111112")


def test_email_is_tokenized() -> None:
    result = redact("Please write to jane.doe@example.com today.")
    assert result.text == "Please write to [EMAIL_1] today."
    assert result.findings[0].pii_type == "email"
    assert result.token_map["[EMAIL_1]"] == "jane.doe@example.com"


def test_indian_phone_and_pan() -> None:
    text = "Call +91 9876543210 and quote PAN ABCDE1234F."
    result = redact(text)
    types = {item.pii_type for item in result.findings}
    assert types == {"phone", "pan"}
    assert "[PHONE_1]" in result.text
    assert "[PAN_1]" in result.text


def test_aadhaar_grouped_and_plain() -> None:
    text = "Aadhaar 2345 6789 0128 or 234567890128 should be redacted."
    result = redact(text)
    assert len(result.findings) == 2
    assert all(item.pii_type == "aadhaar" for item in result.findings)
    assert "[AADHAAR_1]" in result.text and "[AADHAAR_2]" in result.text


def test_credit_card_requires_luhn() -> None:
    valid = redact("Charge 4111 1111 1111 1111 and close the ticket.")
    assert valid.findings[0].pii_type == "credit_card"
    invalid = detect("This is not a card: 4111 1111 1111 1112.")
    assert all(item[0] != "credit_card" for item in invalid)


def test_mask_strategy_keeps_last_four_for_cards() -> None:
    result = redact("Card 4111111111111111", strategy="mask")
    assert result.text == "Card ****1111"


def test_hash_strategy_is_stable() -> None:
    first = redact("jane.doe@example.com", strategy="hash")
    second = redact("jane.doe@example.com", strategy="hash")
    assert first.text == second.text
    assert first.text.startswith("[EMAIL:")


def test_ssn_jwt_and_api_key() -> None:
    jwt = (
        "eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9."
        "eyJzdWIiOiIxMjM0NTY3ODkwIn0."
        "SflKxwRJSMeKKF2QT4fwpMeJf36POk6yJV_adQssw5c"
    )
    text = f"ssn 123-45-6789 token {jwt} key sk-abcdefghijklmnopqrstuvwxyz1234"
    types = {item[0] for item in detect(text)}
    assert {"ssn", "jwt", "api_key"} <= types


def test_overlapping_spans_keep_higher_priority() -> None:
    # A 16-digit Luhn-valid card must not also be reported as something else.
    matches = detect("4111111111111111")
    assert len(matches) == 1
    assert matches[0][0] == "credit_card"
