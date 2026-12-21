from flask import Blueprint

bp = Blueprint("catalog", __name__, url_prefix="/catalog")


def product(slug):
    return ""


bp.add_url_rule("/p/<path:slug>", "product", product)
