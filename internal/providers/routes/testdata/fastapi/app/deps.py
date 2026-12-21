from typing import Annotated
from fastapi import Depends

def get_current_user():
    return "user"

def require_admin():
    return True

CurrentUser = Annotated[str, Depends(get_current_user)]
