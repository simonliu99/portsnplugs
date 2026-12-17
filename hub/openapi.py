import json

from hub.app import create_app

if __name__ == "__main__":
    app = create_app(fixture="minimal", origin="https://localhost", machine_enabled=True)
    print(json.dumps(app.openapi(), indent=2))
