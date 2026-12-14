import json

from hub.app import create_app

if __name__ == "__main__":
    app = create_app(fixture="minimal", origin="http://localhost")
    print(json.dumps(app.openapi(), indent=2))
