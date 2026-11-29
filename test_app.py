"""Basic smoke tests; run with pytest after installing requirements."""
import importlib

def test_health_and_public_pages(monkeypatch, tmp_path):
    monkeypatch.setenv('SECRET_KEY', 'test-secret-key-for-local-testing-only')
    monkeypatch.setenv('DATABASE_PATH', str(tmp_path / 'test.db'))
    monkeypatch.setenv('UPLOAD_DIR', str(tmp_path / 'uploads'))
    import app as module
    module = importlib.reload(module)
    module.app.config['TESTING'] = True
    client = module.app.test_client()
    assert client.get('/health').json == {'status': 'ok'}
    assert client.get('/').status_code == 200
    assert client.get('/register').status_code == 200
    assert client.get('/login').status_code == 200
