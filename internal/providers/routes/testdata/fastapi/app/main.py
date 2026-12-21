"""Synthetic test data for the routes extractor."""
from fastapi import FastAPI, Depends
from fastapi.staticfiles import StaticFiles
from .routers import items
from app.routers.admin import router as admin_router
from .deps import require_admin

app = FastAPI(title="sample")
API = "/api"

@app.get("/health")
async def health():
    # @app.get("/commented")
    return {"ok": "@app.get('/in-a-string')"}

app.include_router(items.router, prefix=API)
app.include_router(admin_router, prefix=f"{API}", dependencies=[Depends(require_admin)])
app.mount("/static", StaticFiles(directory="static"), name="static")
