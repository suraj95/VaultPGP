import base64
from typing import Any, Literal, cast

from fastapi import APIRouter, HTTPException, Request
from fastapi.responses import HTMLResponse, JSONResponse, PlainTextResponse
from pydantic import BaseModel, Field, ValidationError, model_validator

from app.config import Settings
from app.services.pgp_service import PGPService
from app.text_utils import normalize_armored_pgp_text
from app.verify_coalesce import coalesce_verify_fields

router = APIRouter()


def _settings(request: Request) -> Settings:
    return request.app.state.settings


def _normalize_recipient_mode(raw: str) -> Literal["self", "other"]:
    v = (raw or "other").strip().lower()
    if v in ("self", "mine", "me", "my"):
        return "self"
    return "other"


def _resolve_recipient_armor(
    settings: Settings,
    recipient_mode: Literal["self", "other"],
    pasted_armor: str,
) -> str:
    if recipient_mode == "self":
        pub = settings.public_key_armored()
        if not pub:
            raise ValueError(
                "Set OPENPGP_PUBLIC_KEY in .env to encrypt to your own key."
            )
        return pub
    pasted = (pasted_armor or "").strip()
    if not pasted:
        raise ValueError(
            "Paste the recipient's armored public key, or choose 'My public key'."
        )
    return pasted


def _pgp(request: Request) -> PGPService:
    svc = getattr(request.app.state, "pgp_service", None)
    if svc is None:
        raise HTTPException(
            status_code=503,
            detail="GnuPG is not available on PATH.",
        )
    return svc


def _template_ctx(request: Request) -> dict[str, Any]:
    svc: PGPService | None = getattr(request.app.state, "pgp_service", None)
    settings: Settings = request.app.state.settings
    return {
        "request": request,
        "bootstrap_error": getattr(request.app.state, "pgp_bootstrap_error", None),
        "gpg_ok": getattr(request.app.state, "gpg_ok", False),
        "has_secret_key": bool(svc and svc.has_secret_key),
        "has_public_key": bool(settings.public_key_armored()),
    }


def _json_request_body(request: Request) -> bool:
    return "application/json" in (request.headers.get("content-type") or "")


def _accepts_application_json_response(request: Request) -> bool:
    """Client wants a JSON object back (e.g. Swagger, JS clients)."""
    return "application/json" in (request.headers.get("accept") or "")


def _wants_structured_json_response(request: Request) -> bool:
    """Use JSON for verify (and similar) when body is JSON or Accept asks for JSON."""
    return _accepts_application_json_response(request) or _json_request_body(request)


def _wants_armored_plain_response(request: Request) -> bool:
    """Raw armored PGP text — avoids JSON escaping newlines as \\n."""
    if request.query_params.get("format") == "plain":
        return True
    accept = request.headers.get("accept", "")
    return "text/plain" in accept


def _verify_result_payload(v: Any) -> dict[str, Any]:
    return {
        "ok": True,
        "valid": bool(v.valid),
        "username": v.username,
        "key_id": v.key_id,
        "trust_text": v.trust_text,
        "stderr": getattr(v, "stderr", None),
    }


def _verify_error_display(v: Any) -> str:
    """Map GnuPG / python-gnupg outcomes to short UI copy."""
    stderr = (getattr(v, "stderr", None) or "").strip()
    status = (getattr(v, "status", None) or "").strip()

    if not v.valid and ("NO_PUBKEY" in stderr or "No public key" in stderr):
        return (
            "GnuPG does not have the signer's public key. Paste their armored "
            "public key in “Signer's public key” below and verify again."
        )

    # No valid signature material (NODATA → FAILURE gpg-exit 33554433 = GPG_ERR_GENERAL).
    if not v.valid and _verify_looks_like_missing_openpgp_data(status, stderr):
        return (
            "GnuPG did not find a valid OpenPGP signature in what you submitted. "
            "For a **clearsigned** message, paste the whole block from "
            "-----BEGIN PGP SIGNED MESSAGE----- through -----END PGP SIGNATURE-----. "
            "For **detached** verification, put the exact original text in “Original message” "
            "and only the armored detached signature in “Detached signature” (not ciphertext)."
        )

    return (status or stderr or "Invalid signature.").strip()


def _verify_looks_like_missing_openpgp_data(status: str, stderr: str) -> bool:
    # BADSIG / valid parses also end with FAILURE gpg-exit 33554433 — do not treat as "no data".
    if any(x in stderr for x in ("BADSIG", "ERRSIG", "GOODSIG", "VALIDSIG", "EXPKEYSIG", "REVKEYSIG")):
        return False
    s = f"{status}\n{stderr}".lower()
    if "[gnupg:] nodata" in s or "no valid openpgp data found" in s:
        return True
    if status == "signature expected but not found":
        return True
    if status.startswith("error - ") and "gpg-exit" in status and "nodata" in s:
        return True
    return False


# --- Request bodies (JSON) / same field names as HTML forms ---


class EncryptBody(BaseModel):
    plaintext: str
    recipient_mode: Literal["self", "other"] = Field(
        default="other",
        description="'self' uses OPENPGP_PUBLIC_KEY from .env; 'other' uses recipient_public_key.",
    )
    recipient_public_key: str | None = Field(
        default=None,
        description="Required when recipient_mode is 'other'.",
    )

    @model_validator(mode="after")
    def other_needs_pasted_key(self) -> "EncryptBody":
        if self.recipient_mode == "other":
            if not (self.recipient_public_key or "").strip():
                raise ValueError(
                    "recipient_public_key is required when recipient_mode is 'other'."
                )
        return self


class DecryptBody(BaseModel):
    ciphertext: str


SignOutputMode = Literal["encrypted_signed", "clearsigned", "detached"]


class SignBody(BaseModel):
    message: str
    output: SignOutputMode = Field(
        default="encrypted_signed",
        description=(
            "encrypted_signed: armored PGP MESSAGE (signed+encrypted to OPENPGP_PUBLIC_KEY); "
            "paste into Decrypt. Other values: clearsigned or detached signature armor."
        ),
    )

    @model_validator(mode="before")
    @classmethod
    def _legacy_detached(cls, data: Any) -> Any:
        if not isinstance(data, dict) or "output" in data:
            return data
        if "detached" not in data:
            return data
        raw = data["detached"]
        det = raw in (True, "true", "True", "1", 1, "yes", "on")
        return {**data, "output": "detached" if det else "clearsigned"}


class VerifyBody(BaseModel):
    message: str | None = None
    signature: str | None = None
    signed_message: str | None = Field(
        default=None,
        description="Full clearsigned block (same as clearsigned).",
    )
    clearsigned: str | None = Field(
        default=None,
        description=(
            "Inline signed text: from -----BEGIN PGP SIGNED MESSAGE----- through "
            "-----END PGP SIGNATURE-----."
        ),
    )
    signer_public_key: str | None = Field(
        default=None,
        description="Armored public key of the signer, if not already available to GnuPG.",
    )

    @model_validator(mode="after")
    def check_one_mode(self) -> "VerifyBody":
        m, s, sm = coalesce_verify_fields(
            self.message,
            self.signature,
            self.signed_message,
            clearsigned=self.clearsigned,
        )
        if sm:
            return self.model_copy(
                update={
                    "message": None,
                    "signature": None,
                    "signed_message": sm,
                    "clearsigned": None,
                }
            )
        if s and not m:
            raise ValueError(
                "Detached verification requires the original message and the detached signature."
            )
        if not s and not sm:
            raise ValueError(
                "Provide clearsigned (or signed_message) with a full BEGIN PGP SIGNED MESSAGE block, "
                "or message plus signature for detached verification."
            )
        return self.model_copy(
            update={
                "message": m,
                "signature": s,
                "signed_message": None,
                "clearsigned": None,
            }
        )


@router.get("/", response_class=HTMLResponse)
def home(request: Request):
    t = request.app.state.templates
    return t.TemplateResponse(request, "index.html", _template_ctx(request))


@router.post("/encrypt")
async def encrypt(request: Request):
    svc = _pgp(request)
    settings = _settings(request)

    if "application/json" in request.headers.get("content-type", ""):
        try:
            body = EncryptBody.model_validate(await request.json())
        except ValidationError as e:
            err = e.errors()[0]["msg"] if e.errors() else str(e)
            if _wants_armored_plain_response(request):
                return PlainTextResponse(err, status_code=400)
            if _accepts_application_json_response(request):
                return JSONResponse(status_code=400, content={"ok": False, "error": err})
            if _json_request_body(request):
                return PlainTextResponse(err, status_code=400)
            return PlainTextResponse(err, status_code=400)
        plaintext = body.plaintext
        recipient_mode = body.recipient_mode
        recipient_public_key = (body.recipient_public_key or "").strip()
    else:
        form = await request.form()
        plaintext = str(form.get("plaintext", ""))
        recipient_mode = _normalize_recipient_mode(str(form.get("recipient_mode", "other")))
        recipient_public_key = str(form.get("recipient_public_key", ""))

    try:
        armor_for_gpg = _resolve_recipient_armor(
            settings, recipient_mode, recipient_public_key
        )
        armored = svc.encrypt(plaintext, armor_for_gpg)
    except (ValueError, RuntimeError) as e:
        if _wants_armored_plain_response(request):
            return PlainTextResponse(str(e), status_code=400)
        if _accepts_application_json_response(request):
            return JSONResponse(status_code=400, content={"ok": False, "error": str(e)})
        if _json_request_body(request):
            return PlainTextResponse(str(e), status_code=400)
        t = request.app.state.templates
        ctx = _template_ctx(request)
        ctx.update(
            encrypt_error=str(e),
            encrypt_cipher=None,
            plaintext=plaintext,
            recipient_mode=recipient_mode,
            recipient_public_key=recipient_public_key,
        )
        return t.TemplateResponse(request, "index.html", ctx)

    if _wants_armored_plain_response(request):
        return PlainTextResponse(
            armored,
            media_type="text/plain; charset=utf-8",
        )

    if _accepts_application_json_response(request):
        b64 = base64.b64encode(armored.encode("utf-8")).decode("ascii")
        return {
            "ok": True,
            "ciphertext": armored,
            "ciphertext_b64": b64,
            "recipient_mode": recipient_mode,
        }

    if _json_request_body(request):
        return PlainTextResponse(armored, media_type="text/plain; charset=utf-8")

    t = request.app.state.templates
    ctx = _template_ctx(request)
    ctx.update(
        encrypt_error=None,
        encrypt_cipher=armored,
        plaintext=plaintext,
        recipient_mode=recipient_mode,
        recipient_public_key=recipient_public_key,
    )
    return t.TemplateResponse(request, "index.html", ctx)


@router.post("/decrypt")
async def decrypt(request: Request):
    svc = _pgp(request)
    if "application/json" in request.headers.get("content-type", ""):
        body = DecryptBody.model_validate(await request.json())
        ciphertext = normalize_armored_pgp_text(body.ciphertext)
    else:
        form = await request.form()
        ciphertext = normalize_armored_pgp_text(str(form.get("ciphertext", "")))

    try:
        out = svc.decrypt(ciphertext)
    except RuntimeError as e:
        if _wants_armored_plain_response(request):
            return PlainTextResponse(str(e), status_code=400)
        if _accepts_application_json_response(request):
            return JSONResponse(status_code=400, content={"ok": False, "error": str(e)})
        if _json_request_body(request):
            return PlainTextResponse(str(e), status_code=400)
        t = request.app.state.templates
        ctx = _template_ctx(request)
        ctx.update(decrypt_error=str(e), decrypt_plain=None, ciphertext=ciphertext)
        return t.TemplateResponse(request, "index.html", ctx)

    if _wants_armored_plain_response(request):
        return PlainTextResponse(out, media_type="text/plain; charset=utf-8")

    if _accepts_application_json_response(request):
        return {
            "ok": True,
            "plaintext": out,
            "plaintext_b64": base64.b64encode(out.encode("utf-8")).decode("ascii"),
        }

    if _json_request_body(request):
        return PlainTextResponse(out, media_type="text/plain; charset=utf-8")

    t = request.app.state.templates
    ctx = _template_ctx(request)
    ctx.update(decrypt_error=None, decrypt_plain=out, ciphertext=ciphertext)
    return t.TemplateResponse(request, "index.html", ctx)


@router.post("/sign")
async def sign(request: Request):
    svc = _pgp(request)
    settings = _settings(request)
    if "application/json" in request.headers.get("content-type", ""):
        raw = await request.json()
        body = SignBody.model_validate(raw)
        message, out_mode = body.message, body.output
    else:
        form = await request.form()
        message = str(form.get("message", ""))
        raw_mode = str(form.get("sign_mode", "encrypted_signed")).strip().lower()
        if raw_mode in ("encrypted_signed", "clearsigned", "detached"):
            out_mode = cast(SignOutputMode, raw_mode)
        else:
            out_mode = "encrypted_signed"

    try:
        if out_mode == "encrypted_signed":
            pub = settings.public_key_armored()
            if not pub:
                raise ValueError(
                    "Set OPENPGP_PUBLIC_KEY in .env to produce signed+encrypted output for Decrypt."
                )
            sig_out = svc.encrypt_and_sign(message, pub)
        elif out_mode == "clearsigned":
            sig_out = svc.sign(message, detached=False)
        else:
            sig_out = svc.sign(message, detached=True)
    except (RuntimeError, ValueError) as e:
        if _wants_armored_plain_response(request):
            return PlainTextResponse(str(e), status_code=400)
        if _accepts_application_json_response(request):
            return JSONResponse(status_code=400, content={"ok": False, "error": str(e)})
        if _json_request_body(request):
            return PlainTextResponse(str(e), status_code=400)
        t = request.app.state.templates
        ctx = _template_ctx(request)
        ctx.update(
            sign_error=str(e),
            sign_output=None,
            sign_message=message,
            sign_mode=out_mode,
        )
        return t.TemplateResponse(request, "index.html", ctx)

    if _wants_armored_plain_response(request):
        return PlainTextResponse(sig_out, media_type="text/plain; charset=utf-8")

    if _accepts_application_json_response(request):
        return {
            "ok": True,
            "output": out_mode,
            "signature": sig_out,
            "signature_b64": base64.b64encode(sig_out.encode("utf-8")).decode("ascii"),
        }

    if _json_request_body(request):
        return PlainTextResponse(sig_out, media_type="text/plain; charset=utf-8")

    t = request.app.state.templates
    ctx = _template_ctx(request)
    ctx.update(
        sign_error=None,
        sign_output=sig_out,
        sign_message=message,
        sign_mode=out_mode,
    )
    return t.TemplateResponse(request, "index.html", ctx)


def _verify_ui_echo(
    *,
    message: str | None,
    signature: str | None,
    signed_message: str | None,
    clearsigned: str | None,
    signer_public_key: str | None,
) -> dict[str, str]:
    return {
        "verify_clearsigned": (clearsigned or signed_message or ""),
        "verify_message": message or "",
        "verify_signature": signature or "",
        "verify_signer_public_key": signer_public_key or "",
    }


@router.post("/verify")
async def verify(request: Request):
    svc = _pgp(request)
    clearsigned: str | None = None
    signer_public_key: str | None = None
    if "application/json" in request.headers.get("content-type", ""):
        try:
            body = VerifyBody.model_validate(await request.json())
        except ValidationError as e:
            err = e.errors()[0]["msg"] if e.errors() else str(e)
            if _wants_structured_json_response(request):
                return JSONResponse(status_code=400, content={"ok": False, "error": err})
            return PlainTextResponse(err, status_code=400)
        message, signature, signed_message = (
            body.message,
            body.signature,
            body.signed_message,
        )
        clearsigned = body.clearsigned
        signer_public_key = (body.signer_public_key or "").strip() or None
    else:
        form = await request.form()
        message = str(form.get("message", "")).strip() or None
        signature = str(form.get("signature", "")).strip() or None
        signed_message = str(form.get("signed_message", "")).strip() or None
        clearsigned = str(form.get("clearsigned", "")).strip() or None
        signer_public_key = str(form.get("signer_public_key", "")).strip() or None

    echo = _verify_ui_echo(
        message=message,
        signature=signature,
        signed_message=signed_message,
        clearsigned=clearsigned,
        signer_public_key=signer_public_key,
    )

    try:
        v = svc.verify(
            message=message,
            signature=signature,
            signed_message=signed_message,
            clearsigned=clearsigned,
            signer_public_key=signer_public_key,
        )
    except ValueError as e:
        if _wants_structured_json_response(request):
            return JSONResponse(status_code=400, content={"ok": False, "error": str(e)})
        t = request.app.state.templates
        ctx = _template_ctx(request)
        ctx.update(
            verify_attempted=True,
            verify_error=str(e),
            verify_ok=False,
            verify_username=None,
            verify_key_id=None,
            verify_trust_text=None,
            **echo,
        )
        return t.TemplateResponse(request, "index.html", ctx)
    except Exception as e:  # noqa: BLE001
        if _wants_structured_json_response(request):
            return JSONResponse(status_code=400, content={"ok": False, "error": str(e)})
        t = request.app.state.templates
        ctx = _template_ctx(request)
        ctx.update(
            verify_attempted=True,
            verify_error=str(e),
            verify_ok=False,
            verify_username=None,
            verify_key_id=None,
            verify_trust_text=None,
            **echo,
        )
        return t.TemplateResponse(request, "index.html", ctx)

    payload = _verify_result_payload(v)
    if _wants_structured_json_response(request):
        if not v.valid:
            payload["ok"] = False
            payload["error"] = _verify_error_display(v)
            payload["detail_stderr"] = getattr(v, "stderr", None)
        return payload

    t = request.app.state.templates
    ctx = _template_ctx(request)
    ctx.update(
        verify_attempted=True,
        verify_error=None if v.valid else _verify_error_display(v),
        verify_ok=bool(v.valid),
        verify_username=v.username,
        verify_key_id=v.key_id,
        verify_trust_text=v.trust_text,
        **echo,
    )
    return t.TemplateResponse(request, "index.html", ctx)
