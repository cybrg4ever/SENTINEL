# SENTINEL

A read-only security configuration assessment and evidence explorer. The approved live target is the owner's portfolio homepage. Architecture nodes are conceptual; review items are not confirmed exploits.

## Local
Run `python app.py` and open http://127.0.0.1:8765.

## Render (free hobby instance)
Create a Blueprint from this repository using `render.yaml`. It provisions a Python web service on the free plan with an automatically generated SENTINEL_PASSWORD. Open the service URL over HTTPS. Sign in as `sentinel` with the generated password from the service's Environment settings; keep this password private. The live assessment button is enabled when the backend is reachable.

One assessment per minute is allowed across the instance. The service accepts no user-supplied target URLs. The scanner makes one bounded GET request and follows no redirects. No report is persisted. The free instance may sleep or restart; rate-limit state is in memory. This prototype is not intended for production.

## GitHub Pages
The static dashboard supports local report import only. It cannot run Python.
