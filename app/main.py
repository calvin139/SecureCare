from fastapi import FastAPI, HTTPException, Request, status
from fastapi.responses import JSONResponse, RedirectResponse
from fastapi.staticfiles import StaticFiles
from starlette.middleware.base import BaseHTTPMiddleware

from app.config import settings
from app.database import Base, SessionLocal, engine
from app.models import User
from app.routes import admin_routes, auth_routes, doctor_routes, nurse_routes, patient_routes, shared_routes
from app.security.auth import SESSION_COOKIE, decode_session_token
from app.security.rbac import AuthRedirectException
from app.web import dashboard_url_for_role, render_template

Base.metadata.create_all(bind=engine)

app = FastAPI(
    title=settings.APP_NAME,
    docs_url=None,
    redoc_url=None,
)


class SecurityHeadersMiddleware(BaseHTTPMiddleware):
    """Apply defense-in-depth HTTP security headers including strict CSP."""

    async def dispatch(self, request: Request, call_next):
        response = await call_next(request)
        response.headers["Content-Security-Policy"] = (
            "default-src 'self'; "
            "script-src 'self'; "
            "style-src 'self'; "
            "img-src 'self' data:; "
            "font-src 'self'; "
            "frame-ancestors 'none'; "
            "base-uri 'self'; "
            "form-action 'self'"
        )
        response.headers["X-Content-Type-Options"] = "nosniff"
        response.headers["X-Frame-Options"] = "DENY"
        response.headers["Referrer-Policy"] = "strict-origin-when-cross-origin"
        response.headers["Permissions-Policy"] = "geolocation=(), microphone=(), camera=()"
        if not request.url.path.startswith("/static/"):
            response.headers["Cache-Control"] = "no-store, no-cache, must-revalidate"
            response.headers["Pragma"] = "no-cache"
        return response


app.add_middleware(SecurityHeadersMiddleware)
app.mount("/static", StaticFiles(directory=str(settings.BASE_DIR / "app" / "static")), name="static")

app.include_router(auth_routes.router)
app.include_router(patient_routes.router)
app.include_router(doctor_routes.router)
app.include_router(nurse_routes.router)
app.include_router(shared_routes.router)
app.include_router(admin_routes.router)


@app.exception_handler(AuthRedirectException)
async def auth_redirect_handler(request: Request, exc: AuthRedirectException):
    return RedirectResponse(url="/login", status_code=status.HTTP_303_SEE_OTHER)


@app.exception_handler(HTTPException)
async def http_exception_handler(request: Request, exc: HTTPException):
    accept = request.headers.get("accept", "")
    if request.url.path.startswith("/api/") or "application/json" in accept:
        return JSONResponse(status_code=exc.status_code, content={"detail": exc.detail})

    titles = {
        400: "Bad Request",
        401: "Unauthorized",
        403: "403 Forbidden — Access Denied",
        404: "404 Not Found",
        423: "Account Locked",
    }
    title = titles.get(exc.status_code, f"Error {exc.status_code}")

    current_user = None
    back_url = "/login"
    payload = decode_session_token(request.cookies.get(SESSION_COOKIE))
    if payload and "sub" in payload:
        db = SessionLocal()
        try:
            current_user = db.query(User).filter(User.id == int(payload["sub"])).first()
            if current_user:
                back_url = dashboard_url_for_role(current_user.role)
        except Exception:
            current_user = None
        finally:
            db.close()

    return render_template(
        request,
        "error.html",
        {
            "status_code": exc.status_code,
            "error_title": title,
            "error_detail": str(exc.detail),
            "current_user": current_user,
            "back_url": back_url,
        },
        status_code=exc.status_code,
    )
