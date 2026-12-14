import asyncio
import os

import httpx
import uvloop
from tempfile import TemporaryDirectory

from cryptography.fernet import Fernet
import pytest


_test_directory = TemporaryDirectory(prefix="authlab-tests-")
os.environ["AUTHLAB_DB_PATH"] = f"{_test_directory.name}/authlab.db"
os.environ["AUTHLAB_MFA_KEY"] = Fernet.generate_key().decode()
os.environ["AUTHLAB_ORIGIN"] = "http://localhost:8000"


@pytest.fixture
def client():
    from app.database import Base, engine
    from app.main import app

    Base.metadata.drop_all(engine)
    Base.metadata.create_all(engine)
    transport = httpx.ASGITransport(app=app)
    async_client = httpx.AsyncClient(transport=transport, base_url=os.environ["AUTHLAB_ORIGIN"])

    class Client:
        cookies = async_client.cookies

        def get(self, path, **kwargs):
            return asyncio.run(async_client.get(path, **kwargs), loop_factory=uvloop.new_event_loop)

        def post(self, path, **kwargs):
            return asyncio.run(async_client.post(path, **kwargs), loop_factory=uvloop.new_event_loop)

    yield Client()
    asyncio.run(async_client.aclose(), loop_factory=uvloop.new_event_loop)
