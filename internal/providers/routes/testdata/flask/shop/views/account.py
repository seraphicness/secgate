from flask import Blueprint
from flask_login import login_required

bp = Blueprint("account", __name__, url_prefix="/account")


@bp.route("/profile", methods=["GET", "POST"])
@login_required
def profile():
    return ""


@bp.get("/orders/<int:order_id>")
def order(order_id):
    return ""


@bp.before_request
def load_session():
    pass
