import shutil
import subprocess
from contextlib import asynccontextmanager
from pathlib import Path

from fastapi import FastAPI
from fastapi.staticfiles import StaticFiles
from starlette.templating import Jinja2Templates

from app.config import Settings
from app.routers import pgp as pgp_router
from app.services.pgp_service import PGPService


def _gpg_available() -> bool:
    return shutil.which("gpg") is not None


@asynccontextmanager
async def lifespan(app: FastAPI):
    settings = Settings()
    app.state.settings = settings
    app.state.gpg_ok = _gpg_available()
    app.state.pgp_bootstrap_error: str | None = None

    service: PGPService | None = None
    if app.state.gpg_ok:
        try:
            service = PGPService.from_settings(settings)
        except RuntimeError as e:
            app.state.pgp_bootstrap_error = str(e)
            try:
                service = PGPService.empty()
            except RuntimeError:
                service = None
    app.state.pgp_service = service

    yield

    if service is not None:
        service.close()


app = FastAPI(
    title="VaultPGP",
    description="Encrypt, decrypt, sign, and verify OpenPGP messages.",
    lifespan=lifespan,
)

templates_dir = Path(__file__).resolve().parent / "templates"
app.state.templates = Jinja2Templates(directory=str(templates_dir))
app.include_router(pgp_router.router)

static_dir = Path(__file__).resolve().parent / "static"
app.mount("/static", StaticFiles(directory=str(static_dir)), name="static")


@app.get("/health")
def health():
    gpg_ok = shutil.which("gpg") is not None
    try:
        if gpg_ok:
            subprocess.run(
                ["gpg", "--version"],
                capture_output=True,
                check=True,
                timeout=5,
            )
    except (subprocess.CalledProcessError, subprocess.TimeoutExpired, FileNotFoundError):
        gpg_ok = False

    return {
        "status": "ok" if gpg_ok else "degraded",
        "gpg_on_path": gpg_ok,
    }
