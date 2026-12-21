from fastapi import APIRouter
from ..deps import CurrentUser

router = APIRouter(prefix="/items", tags=["items"])

@router.get("/")
def list_items(user: CurrentUser):
    return []

@router.api_route("/{item_id}", methods=["GET", "PUT"])
def item(item_id: int, user: CurrentUser):
    return {}

@router.get("/files/{file_path:path}")
def files(file_path: str):
    return {}
