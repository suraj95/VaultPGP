"""Normalize verify inputs so a clearsigned block works from any sensible field."""

BEGIN_PGP_SIGNED_MESSAGE = "-----BEGIN PGP SIGNED MESSAGE-----"
BEGIN_PGP_SIGNATURE = "-----BEGIN PGP SIGNATURE-----"
END_PGP_SIGNATURE = "-----END PGP SIGNATURE-----"


def is_clearsigned_armor(text: str) -> bool:
    t = text.strip()
    return (
        BEGIN_PGP_SIGNED_MESSAGE in t
        and BEGIN_PGP_SIGNATURE in t
        and END_PGP_SIGNATURE in t
    )


def coalesce_verify_fields(
    message: str | None,
    signature: str | None,
    signed_message: str | None,
    *,
    clearsigned: str | None = None,
) -> tuple[str | None, str | None, str | None]:
    """
    Returns (message, signature, signed_message) for PGPService.verify.

    - Full clearsigned email may be pasted into `signed_message`, `clearsigned`, or `message`.
    - If a complete clearsigned block is present, detached fields are ignored.
    """
    m = (message or "").strip() or None
    sig = (signature or "").strip() or None
    sm = (signed_message or "").strip() or None
    cs = (clearsigned or "").strip() or None

    if cs:
        sm = cs

    if m and is_clearsigned_armor(m) and not sm:
        sm = m
        m = None

    if sm and is_clearsigned_armor(sm):
        return None, None, sm

    if m and is_clearsigned_armor(m) and sm and is_clearsigned_armor(sm):
        sm = sm if len(sm) >= len(m) else m
        return None, None, sm

    return m, sig, sm
