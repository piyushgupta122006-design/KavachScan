from decimal import Decimal, InvalidOperation
import re
from urllib.parse import parse_qs, urlsplit

from app.schemas import ScanFlag, ScanResult, Severity, score_to_verdict

VPA_REGEX = re.compile(r"^[a-zA-Z0-9._-]{2,64}@[a-zA-Z0-9.-]{2,64}$")
MCC_REGEX = re.compile(r"^\d{4}$")

PROTECTED_BRANDS = {
    "sbi",
    "hdfc",
    "icici",
    "axis",
    "kotak",
    "pnb",
    "canara",
    "rbi",
    "npci",
    "uidai",
    "aadhaar",
    "irctc",
    "epfo",
    "paytm",
    "phonepe",
    "gpay",
    "googlepay",
    "bhim",
    "amazon",
    "flipkart",
    "myntra",
    "swiggy",
    "zomato",
    "jio",
    "airtel",
    "bsnl",
    "indiapost",
    "bluedart",
    "delhivery",
}

LURE_TERMS = {
    "refund",
    "cashback",
    "kyc",
    "prize",
    "lottery",
    "reward",
    "claim",
    "bonus",
    "winner",
    "unblock",
    "verify",
    "urgent",
    "suspended",
    "challan",
    "pmkisan",
    "subsidy",
    "helpdesk",
    "customercare",
}

IMPERSONATION_MODIFIERS = {
    "official",
    "care",
    "support",
    "help",
    "helpdesk",
    "customercare",
    "desk",
    "team",
    "verify",
    "update",
    "service",
    "refund",
    "kyc",
    "prize",
    "offer",
    "cashback",
    "india",
}


def _first_param(params: dict[str, list[str]], key: str) -> str | None:
    values = params.get(key)
    if not values:
        return None
    val = values[0].strip()
    return val if val else None


def _tokens(text: str) -> list[str]:
    return re.findall(r"[a-z0-9]+", text.lower())


def _add_flag(
    flags: list[ScanFlag], rule: str, points: int, severity: Severity, evidence: str
) -> None:
    flags.append(ScanFlag(rule=rule, points=points, severity=severity, evidence=evidence))


def _parse_decimal(raw_value: str) -> Decimal | None:
    try:
        dec = Decimal(raw_value)
    except (InvalidOperation, ValueError):
        return None
    if not dec.is_finite():
        return None
    return dec


def _find_brand_hits(tokens: list[str], compact_text: str) -> set[str]:
    hits = {t for t in tokens if t in PROTECTED_BRANDS}
    for brand in PROTECTED_BRANDS:
        if re.search(rf"(?:^|[^a-z]){re.escape(brand)}(?:[0-9]|kyc|care|help|support|refund|official)", compact_text):
            hits.add(brand)
    return hits


def _find_lure_hits(text: str) -> set[str]:
    lowered = text.lower()
    tokens = set(_tokens(lowered))
    hits = tokens.intersection(LURE_TERMS)
    for term in LURE_TERMS:
        if term in re.sub(r"[^a-z]", "", lowered):
            hits.add(term)
    if "customer care" in lowered or "help desk" in lowered or "pm kisan" in lowered:
        hits.add("customer_care/pm_kisan")
    return hits


def scan_upi(payload: str) -> ScanResult:
    """Parse and evaluate a UPI intent URI for fraud and payment traps."""
    raw = payload.strip()
    if not raw:
        raise ValueError("UPI payload cannot be empty.")

    parsed = urlsplit(raw)
    if parsed.scheme.lower() != "upi":
        raise ValueError("Invalid UPI URI: payload must start with 'upi://'.")

    action = (parsed.netloc or parsed.path.lstrip("/")).lower() or "unknown"
    params = parse_qs(parsed.query, keep_blank_values=True)

    pa = _first_param(params, "pa")
    pn = _first_param(params, "pn")
    am = _first_param(params, "am")
    mc = _first_param(params, "mc")
    cu = _first_param(params, "cu")
    tn = _first_param(params, "tn")
    mam = _first_param(params, "mam")

    flags: list[ScanFlag] = []

    # 1. Intent action check (collect/mandate trap)
    if action in {"collect", "mandate"}:
        _add_flag(
            flags,
            "COLLECT_OR_MANDATE_INTENT",
            45,
            "CRITICAL",
            f"URI uses 'upi://{action}', which can trigger pull or recurring debits.",
        )
    elif action != "pay":
        _add_flag(
            flags,
            "UNUSUAL_UPI_INTENT",
            20,
            "MEDIUM",
            f"Unexpected UPI intent action '{action}' instead of 'pay'.",
        )

    # 2. Payee VPA validation
    pa_user = ""
    pa_psp = ""
    if not pa:
        _add_flag(flags, "MISSING_VPA", 45, "HIGH", "Missing payee address ('pa') parameter.")
    elif not VPA_REGEX.fullmatch(pa):
        _add_flag(flags, "INVALID_VPA_FORMAT", 35, "HIGH", f"Malformed payee VPA '{pa}'.")
    else:
        pa_user, pa_psp = pa.lower().split("@", 1)

    # 3. Payee name presence
    if not pn:
        _add_flag(
            flags,
            "MISSING_PAYEE_NAME",
            15,
            "MEDIUM",
            "Missing payee name ('pn') conceals recipient identity.",
        )

    # 4. Merchant Category Code validity
    has_valid_mc = bool(mc and MCC_REGEX.fullmatch(mc) and mc != "0000")
    if mc and not MCC_REGEX.fullmatch(mc):
        _add_flag(
            flags,
            "INVALID_MCC",
            10,
            "LOW",
            f"Merchant category code '{mc}' is not a valid 4-digit MCC.",
        )

    # 5. Lure / social engineering keywords (scan-to-receive fraud)
    combined_text = " ".join(part for part in (pa_user, pn, tn) if part)
    lure_hits = sorted(_find_lure_hits(combined_text))
    if lure_hits:
        _add_flag(
            flags,
            "LURE_SOCIAL_ENGINEERING",
            35,
            "HIGH",
            f"Deceptive lure terms ({', '.join(lure_hits)}) found in payment QR.",
        )

    # 6. Brand / bank / government impersonation
    pa_tokens = _tokens(pa_user)
    pn_tokens = _tokens(pn or "")
    pa_brands = _find_brand_hits(pa_tokens, pa_user)
    pn_brands = _find_brand_hits(pn_tokens, (pn or "").lower())
    all_brands = sorted(pa_brands | pn_brands)

    if all_brands:
        mismatch = bool(pn_brands and not (pn_brands & pa_brands))
        has_digits_in_pa = any(ch.isdigit() for ch in pa_user)
        has_modifier = bool(set(pa_tokens) & IMPERSONATION_MODIFIERS) or bool(
            set(pn_tokens) & IMPERSONATION_MODIFIERS
        )
        if mismatch or not has_valid_mc or has_digits_in_pa or has_modifier:
            reasons = []
            if mismatch:
                reasons.append("VPA username does not match claimed brand in payee name")
            if not has_valid_mc:
                reasons.append("no verified merchant category code (mc)")
            if has_digits_in_pa or has_modifier:
                reasons.append("suspicious digits or support/official modifier in handle")
            _add_flag(
                flags,
                "BRAND_IMPERSONATION",
                35,
                "HIGH",
                f"Possible impersonation of {', '.join(all_brands)}: {'; '.join(reasons)}.",
            )

    # 7. Pre-filled payment traps (am & mam)
    parsed_amount: Decimal | None = None
    if am is not None:
        parsed_amount = _parse_decimal(am)
        if parsed_amount is None or parsed_amount <= 0:
            _add_flag(
                flags,
                "INVALID_AMOUNT",
                20,
                "MEDIUM",
                f"Pre-filled amount '{am}' is invalid or non-positive.",
            )
        elif not has_valid_mc:
            if parsed_amount >= Decimal("5000"):
                _add_flag(
                    flags,
                    "PREFILLED_HIGH_AMOUNT_TRAP",
                    35,
                    "HIGH",
                    f"High pre-filled amount ({parsed_amount}) without verified merchant code (mc).",
                )
            elif parsed_amount >= Decimal("1000"):
                _add_flag(
                    flags,
                    "PREFILLED_PAYMENT_TRAP",
                    25,
                    "MEDIUM",
                    f"Pre-filled amount ({parsed_amount}) on unverified VPA without merchant code.",
                )
            else:
                _add_flag(
                    flags,
                    "PREFILLED_UNVERIFIED_AMOUNT",
                    15,
                    "MEDIUM",
                    f"Pre-filled amount ({parsed_amount}) on personal/unverified VPA without mc.",
                )
        else:
            if parsed_amount >= Decimal("10000"):
                _add_flag(
                    flags,
                    "HIGH_PREFILLED_MERCHANT_AMOUNT",
                    20,
                    "MEDIUM",
                    f"Large pre-filled merchant amount ({parsed_amount}); verify before PIN entry.",
                )
            else:
                _add_flag(
                    flags,
                    "PREFILLED_AMOUNT_NOTICE",
                    10,
                    "LOW",
                    f"Pre-filled amount ({parsed_amount}) with MCC {mc}; confirm amount before paying.",
                )

    if mam is not None:
        parsed_mam = _parse_decimal(mam)
        if parsed_mam is None or parsed_mam <= 0:
            _add_flag(
                flags,
                "INVALID_MINIMUM_AMOUNT",
                15,
                "MEDIUM",
                f"Invalid minimum amount ('mam') value '{mam}'.",
            )
        elif parsed_amount is None or parsed_mam > parsed_amount:
            _add_flag(
                flags,
                "MINIMUM_AMOUNT_LOCK",
                15,
                "MEDIUM",
                f"Minimum amount lock (mam={parsed_mam}) restricts lowering payment.",
            )

    total_points = sum(flag.points for flag in flags)
    risk_score, verdict = score_to_verdict(total_points)

    extracted_data = {
        "action": action,
        "pa": pa,
        "pa_user": pa_user or None,
        "pa_psp": pa_psp or None,
        "pn": pn,
        "am": str(parsed_amount) if parsed_amount is not None else am,
        "mc": mc,
        "cu": cu,
        "tn": tn,
        "mam": mam,
        "has_valid_mc": has_valid_mc,
        "raw_uri": raw,
    }

    return ScanResult(
        risk_score=risk_score,
        verdict=verdict,
        category="UPI",
        extracted_data=extracted_data,
        flags=flags,
    )
