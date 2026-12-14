"""Report a test container's exit status or unexpected readiness."""

import selectors
import subprocess
import sys

container, created = sys.argv[1:]
with subprocess.Popen(
    [
        "docker", "events", "--since", created,
        "--filter", "type=container", "--filter", f"container={container}",
        "--filter", "event=die", "--filter", "event=health_status: healthy",
        "--format", "{{.Action}}",
    ],
    stdout=subprocess.PIPE,
    text=True,
) as events:
    try:
        assert events.stdout is not None
        with selectors.DefaultSelector() as selector:
            selector.register(events.stdout, selectors.EVENT_READ)
            if not selector.select(timeout=20):
                raise SystemExit("Container produced neither an exit nor a readiness event")
            outcome = events.stdout.readline().strip()
        if outcome == "die":
            print(subprocess.check_output(["docker", "wait", container], text=True, timeout=5).strip())
        elif outcome == "health_status: healthy":
            print("ready")
        else:
            raise SystemExit(f"Unexpected Docker event: {outcome!r}")
    finally:
        if events.poll() is None:
            events.terminate()
            try:
                events.wait(timeout=5)
            except subprocess.TimeoutExpired:
                events.kill()
                events.wait(timeout=5)
