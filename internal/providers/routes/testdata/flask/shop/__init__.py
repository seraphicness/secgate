"""Synthetic test data for the routes extractor."""
from flask import Flask
from .views.account import bp as account_bp
from .views import catalog


def create_app():
    app = Flask(__name__)
    app.register_blueprint(account_bp)
    app.register_blueprint(catalog.bp, url_prefix="/shop")

    @app.route("/")
    def index():
        return "ok"

    return app
