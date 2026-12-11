"""Shared test bed for the security foundation tests.

Builds a fresh Flask app wired with ``security_api.register_security`` against
an in-memory SQLite engine (StaticPool keeps one shared connection). Does NOT
import server/app.py — that module monkey-patches with eventlet and must stay
out of the pytest process (see test_app_smoke.py's subprocess isolation).
"""

import os
import sys
from pathlib import Path

import pytest
from sqlalchemy import create_engine
from sqlalchemy.pool import StaticPool

SERVER_DIR = Path(__file__).resolve().parent
if str(SERVER_DIR) not in sys.path:
    sys.path.insert(0, str(SERVER_DIR))

from security_models import Base  # noqa: E402
from security_api import register_security  # noqa: E402

ADMIN = "root-admin"
OPERATOR = "ops-user"
VIEWER = "read-only"


@pytest.fixture()
def security_app():
    engine = create_engine(
        "sqlite://",
        poolclass=StaticPool,
        connect_args={"check_same_thread": False},
    )
    Base.metadata.create_all(engine)

    from flask import Flask

    app = Flask(__name__)
    app.config["TESTING"] = False  # real error handlers must run
    app.config["SECURITY_CORS_ORIGINS"] = ["http://localhost:3000"]
    register_security(app, engine)

    @app.get("/api/health")
    def health():  # the smoke-tested public endpoint
        return {"status": "healthy"}

    return app


@pytest.fixture()
def client(security_app):
    return security_app.test_client()


def seed_user(app, username, password, role, org_id=None):
    """Insert a user directly (used for multi-organisation scenarios)."""
    from security_models import Organisation, User, make_session_factory

    store = app.extensions["security"]
    with make_session_factory(store["engine"])() as session:
        if org_id is None:
            org = Organisation(name=f"org-for-{username}-{os.urandom(3).hex()}")
            session.add(org)
            session.flush()
            org_id = org.id
        user = User(organisation_id=org_id, username=username, role=role)
        user.set_password(password)
        session.add(user)
        session.commit()
        return org_id, user.id


def bootstrap_admin(client, org="Acme Security", username=ADMIN, password="correct horse battery"):
    resp = client.post("/api/auth/bootstrap", json={
        "org_name": org, "username": username, "password": password,
    })
    assert resp.status_code == 201, resp.get_data(as_text=True)
    return resp


def login(client, username, password):
    return client.post("/api/auth/login", json={"username": username, "password": password})


def login_as(client, username, password):
    resp = login(client, username, password)
    assert resp.status_code == 200, resp.get_data(as_text=True)
    return resp


def create_scope(client, networks, profiles, name="lab-net"):
    return client.post("/api/scopes", json={
        "name": name, "networks": networks, "allowed_profiles": profiles,
    })
