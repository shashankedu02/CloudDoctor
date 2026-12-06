import pytest


@pytest.fixture(autouse=True)
def isolated_database(tmp_path, monkeypatch):
    """Every test gets its own SQLite file, so running tests never touches a developer's real scan history."""
    path = tmp_path / "test.db"
    monkeypatch.setenv("CLOUDDOCTOR_DB_PATH", str(path))
    monkeypatch.setenv("CLOUDDOCTOR_ALLOWED_HOSTS", "localhost,127.0.0.1,[::1],testserver")  # the test client calls itself "testserver"
    return path
