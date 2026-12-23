from datetime import timezone
from fastapi import Request
from fastapi.responses import Response
from fastapi.templating import Jinja2Templates

from app.config import settings
from app.security.auth import CSRF_COOKIE, ensure_utc, get_or_create_csrf
from app.security.demo import DEMO_ACCOUNTS, local_demo_enabled
from app.security.sanitizer import mask_last4

templates = Jinja2Templates(
    directory=str(settings.BASE_DIR / "app" / "templates"),
)
templates.env.autoescape = True


def format_utc(dt) -> str:
    if dt is None:
        return "—"
    aware = ensure_utc(dt)
    return aware.astimezone(timezone.utc).strftime("%Y-%m-%d %H:%M:%S UTC")


def format_local_input(dt) -> str:
    if dt is None:
        return ""
    aware = ensure_utc(dt)
    return aware.astimezone(timezone.utc).strftime("%Y-%m-%dT%H:%M")


templates.env.filters["format_utc"] = format_utc
templates.env.filters["format_local_input"] = format_local_input
templates.env.filters["mask_last4"] = mask_last4


def render_template(
    request: Request,
    template_name: str,
    context: dict | None = None,
    status_code: int = 200,
) -> Response:
    csrf_nonce, csrf_token = get_or_create_csrf(request)
    ctx = {
        "request": request,
        "csrf_token": csrf_token,
        "app_name": settings.APP_NAME,
        "local_demo": local_demo_enabled(request),
    }
    if template_name == "login.html" and ctx["local_demo"]:
        ctx["demo_accounts"] = DEMO_ACCOUNTS
    if context:
        ctx.update(context)

    response = templates.TemplateResponse(
        request=request,
        name=template_name,
        context=ctx,
        status_code=status_code,
    )
    if request.cookies.get(CSRF_COOKIE) != csrf_nonce:
        response.set_cookie(
            key=CSRF_COOKIE,
            value=csrf_nonce,
            httponly=True,
            samesite="lax",
            secure=settings.SECURE_COOKIES,
            path="/",
        )
    return response


def dashboard_url_for_role(role: str) -> str:
    if role == "doctor":
        return "/doctor/dashboard"
    if role == "nurse":
        return "/nurse/dashboard"
    if role == "admin":
        return "/admin/dashboard"
    return "/patient/dashboard"
