"""Production WSGI entrypoint for Gunicorn (Linux/macOS) or Waitress (Windows)."""
from app import create_app

application = create_app()
app = application

if __name__ == '__main__':
    from waitress import serve
    host = app.config['HOST']
    port = app.config['PORT']
    print(f"Serving Nocel via Waitress on http://{host}:{port}")
    serve(application, host=host, port=port, threads=8)
