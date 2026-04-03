import shutil
import tempfile
from pathlib import Path

import gnupg

from app.config import Settings
from app.text_utils import normalize_armored_pgp_text
from app.verify_coalesce import coalesce_verify_fields


class PGPService:
    """OpenPGP operations in an ephemeral GnuPG home directory."""

    def __init__(
        self,
        *,
        gpg: gnupg.GPG,
        homedir: str,
        has_secret_key: bool,
        openpgp_passphrase: str | None = None,
        default_signing_fingerprint: str | None = None,
    ) -> None:
        self._gpg = gpg
        self._homedir = homedir
        self.has_secret_key = has_secret_key
        self._openpgp_passphrase = openpgp_passphrase
        self._default_signing_fingerprint = default_signing_fingerprint

    @property
    def _gpg_passphrase(self) -> str | None:
        """python-gnupg treats passphrase='' like a set passphrase (enables --passphrase-fd) — use None instead."""
        p = self._openpgp_passphrase
        return None if p is None or p == "" else p

    @staticmethod
    def _new_gpg_home() -> tuple[tempfile.TemporaryDirectory[str], gnupg.GPG]:
        tmp = tempfile.TemporaryDirectory(prefix="vaultpgp-gnupg-")
        gpg = gnupg.GPG(
            gnupghome=tmp.name,
            options=["--trust-model", "always"],
        )
        return tmp, gpg

    @classmethod
    def empty(cls) -> "PGPService":
        if not shutil.which("gpg"):
            raise RuntimeError("gpg is not available on PATH.")
        tmp, gpg = cls._new_gpg_home()
        instance = cls(
            gpg=gpg,
            homedir=tmp.name,
            has_secret_key=False,
            openpgp_passphrase=None,
            default_signing_fingerprint=None,
        )
        instance._tmpdir = tmp  # noqa: SLF001
        return instance

    @classmethod
    def from_settings(cls, settings: Settings) -> "PGPService":
        if not shutil.which("gpg"):
            raise RuntimeError("gpg is not available on PATH.")

        tmp, gpg = cls._new_gpg_home()
        homedir = tmp.name
        armored = settings.private_key_armored()
        has_secret = False
        passphrase = settings.openpgp_key_passphrase

        default_fp: str | None = None
        if armored:
            imp = gpg.import_keys(armored)
            if not imp.fingerprints:
                tmp.cleanup()
                raise RuntimeError("Could not import OpenPGP secret key from OPENPGP_PRIVATE_KEY.")
            has_secret = True
            default_fp = imp.fingerprints[0]

        instance = cls(
            gpg=gpg,
            homedir=homedir,
            has_secret_key=has_secret,
            openpgp_passphrase=passphrase,
            default_signing_fingerprint=default_fp,
        )
        instance._tmpdir = tmp  # noqa: SLF001
        return instance

    @classmethod
    def for_testing(
        cls,
        *,
        secret_key_armored: str,
        passphrase: str | None = None,
    ) -> "PGPService":
        if not shutil.which("gpg"):
            raise RuntimeError("gpg is not available on PATH.")
        tmp, gpg = cls._new_gpg_home()
        imp = gpg.import_keys(secret_key_armored)
        if not imp.fingerprints:
            tmp.cleanup()
            raise RuntimeError("Test key import failed.")
        instance = cls(
            gpg=gpg,
            homedir=tmp.name,
            has_secret_key=True,
            openpgp_passphrase=passphrase,
            default_signing_fingerprint=imp.fingerprints[0],
        )
        instance._tmpdir = tmp  # noqa: SLF001
        return instance

    def close(self) -> None:
        if hasattr(self, "_tmpdir"):
            self._tmpdir.cleanup()

    def encrypt(self, plaintext: str, recipient_public_armored: str) -> str:
        imp = self._gpg.import_keys(recipient_public_armored.strip())
        if not imp.fingerprints:
            raise ValueError("No valid OpenPGP public key found for the recipient.")
        fp = imp.fingerprints[0]
        result = self._gpg.encrypt(plaintext, fp, always_trust=True)
        if not result.ok:
            raise RuntimeError(result.status or "Encryption failed.")
        return str(result)

    def encrypt_and_sign(self, plaintext: str, recipient_public_armored: str) -> str:
        """Sign then encrypt to recipient; armored PGP MESSAGE suitable for :meth:`decrypt`."""
        if not self.has_secret_key:
            raise RuntimeError("Set OPENPGP_PRIVATE_KEY in .env to sign.")
        imp = self._gpg.import_keys(recipient_public_armored.strip())
        if not imp.fingerprints:
            raise ValueError("No valid OpenPGP public key found for the recipient.")
        fp = imp.fingerprints[0]
        sign_arg: str | bool = self._default_signing_fingerprint or True
        result = self._gpg.encrypt(
            plaintext,
            fp,
            always_trust=True,
            sign=sign_arg,
            passphrase=self._gpg_passphrase,
        )
        if not result.ok:
            raise RuntimeError(result.status or "Encrypt/sign failed.")
        return str(result)

    def decrypt(self, ciphertext: str) -> str:
        if not self.has_secret_key:
            raise RuntimeError("Set OPENPGP_PRIVATE_KEY in .env to decrypt.")
        result = self._gpg.decrypt(
            ciphertext.strip(),
            passphrase=self._gpg_passphrase,
            always_trust=True,
        )
        if not result.ok:
            raise RuntimeError(result.status or "Decryption failed.")
        return str(result)

    def sign(self, message: str, *, detached: bool = True) -> str:
        if not self.has_secret_key:
            raise RuntimeError("Set OPENPGP_PRIVATE_KEY in .env to sign.")
        kw: dict = {"passphrase": self._gpg_passphrase}
        if self._default_signing_fingerprint:
            # Ephemeral keyring: gpg must be told which secret key signs (avoids INV_SGNR).
            kw["keyid"] = self._default_signing_fingerprint
        if detached:
            result = self._gpg.sign(
                message,
                detach=True,
                clearsign=False,
                **kw,
            )
        else:
            result = self._gpg.sign(
                message,
                clearsign=True,
                detach=False,
                **kw,
            )
        # python-gnupg Sign has no .ok; truthy means SIG_CREATED / fingerprint set.
        if not result:
            msg = result.status or getattr(result, "stderr", None) or "Signing failed."
            raise RuntimeError(str(msg).strip() if msg else "Signing failed.")
        return str(result)

    def verify_detached(self, message: str, signature_armored: str) -> gnupg.Verify:
        with tempfile.NamedTemporaryFile(
            mode="w",
            encoding="utf-8",
            suffix=".asc",
            delete=False,
        ) as sigf:
            sigf.write(signature_armored.strip())
            sig_path = sigf.name
        try:
            data = message.encode("utf-8")
            return self._gpg.verify_data(sig_path, data)
        finally:
            Path(sig_path).unlink(missing_ok=True)

    def verify_cleartext(self, signed_text: str) -> gnupg.Verify:
        return self._gpg.verify(signed_text)

    def import_signer_public_key(self, armored_public_key: str | None) -> None:
        """Import the signer's key so verify can succeed (ephemeral keyring may lack it)."""
        raw = (armored_public_key or "").strip()
        if not raw:
            return
        armored = normalize_armored_pgp_text(raw)
        imp = self._gpg.import_keys(armored)
        if not imp.fingerprints:
            raise ValueError(
                "Could not import signer_public_key — paste a valid armored public key block."
            )

    def verify(
        self,
        *,
        message: str | None = None,
        signature: str | None = None,
        signed_message: str | None = None,
        clearsigned: str | None = None,
        signer_public_key: str | None = None,
    ) -> gnupg.Verify:
        self.import_signer_public_key(signer_public_key)
        m, sig, sm = coalesce_verify_fields(
            message,
            signature,
            signed_message,
            clearsigned=clearsigned,
        )
        if sm:
            return self.verify_cleartext(normalize_armored_pgp_text(sm))
        if sig:
            sig = normalize_armored_pgp_text(sig)
            if not (m or "").strip():
                raise ValueError("Detached verification needs both message and signature.")
            return self.verify_detached(m or "", sig)
        raise ValueError(
            "Paste a clearsigned block (BEGIN PGP SIGNED MESSAGE through END PGP SIGNATURE), "
            "or provide message + signature for detached verification."
        )
