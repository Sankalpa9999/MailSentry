# MailSentry — Frontend Only

This is the standalone frontend package for the MailSentry project. It follows:
1. The uploaded MailSentry Project Charter (functional scope, risk categories, explainability, privacy boundaries).
2. The supplied screenshot (two-column Email Triage interface).

## Included files

- `index.html` — page structure
- `styles.css` — screenshot-inspired responsive UI
- `app.js` — browser-side email parsing, API calls, result rendering, history and remediation controls
- `config.js` — backend URL configuration
- `run_frontend.bat` — Windows launcher
- `run_frontend.sh` — macOS/Linux launcher

## Run the frontend

### Windows
1. Install Python 3.10+ (the frontend launcher uses Python's built-in static web server).
2. Extract this ZIP.
3. Double-click `run_frontend.bat`.
4. Open `http://127.0.0.1:3000`.

### macOS / Linux
```bash
chmod +x run_frontend.sh
./run_frontend.sh
```
Open `http://127.0.0.1:3000`.

## Connect to the FastAPI backend

The default backend URL is set in `config.js`:
```js
window.MAILSENTRY_API_BASE = "http://127.0.0.1:8000";
```
Change this only if the backend runs at a different address.

The frontend uses these endpoints from the current MailSentry backend:
- `GET /api/health`
- `POST /api/analyze`
- `GET /api/history?limit=100`
- `PATCH /api/history/{assessment_id}/action`

### Required backend CORS setup

Because the frontend runs on port 3000 and the backend runs on port 8000, they are different origins. The FastAPI backend must allow the frontend origin. The backend developer can add this to the FastAPI app:

```python
from fastapi.middleware.cors import CORSMiddleware

app.add_middleware(
    CORSMiddleware,
    allow_origins=["http://127.0.0.1:3000", "http://localhost:3000"],
    allow_credentials=False,
    allow_methods=["*"],
    allow_headers=["*"],
)
```

Restart FastAPI after adding CORS. If the backend is served from a different host, update both `config.js` and the CORS allow-list.

## How email input works

- Sample selector loads three synthetic demonstration emails.
- `.eml` and `.txt` files can be selected or dragged into the upload area.
- File size is limited to 250 KB.
- The browser reads the file as text; it does not upload the original file.
- The frontend extracts From, Subject, body text, URLs and attachment filenames where present.
- The extracted text fields are sent to `POST /api/analyze`.
- Links are displayed as text and are not opened or fetched.
- Attachments are never opened, executed or uploaded.

## Backend response expected

The frontend is compatible with the current API response:
```json
{
  "id": 1,
  "score": 35,
  "risk_level": "Medium",
  "guidance": "Proceed with caution...",
  "indicators": [
    {
      "key": "urgency",
      "title": "Linguistic urgency and pressure",
      "points": 15,
      "explanation": "Urgent language was detected.",
      "recommendation": "Verify independently."
    }
  ],
  "created_at": "2026-12-16T12:00:00+00:00"
}
```

The frontend displays the score and explanations returned by the backend. It does not calculate or override the risk score.

## Functional boundaries to be aware of

The Charter's core frontend scope is supported: raw email input, explainable risk cards, Low/Medium/High presentation, and report/dismiss workflow.

The screenshot also depicts optional AI coaching, verified-domain offsets, a remediation note, and additional parsed metadata. The current backend API does not expose an AI coaching endpoint, verified-domain metadata, or note persistence. The frontend shows an honest message for AI coaching and indicates that remediation notes are not persisted by the current API. These features require backend work before they can be fully functional.

## Troubleshooting

- **Backend unavailable:** Start the FastAPI server on port 8000. The frontend itself should still open on port 3000.
- **CORS error:** Ask the backend developer to add the CORS middleware snippet above.
- **404 on API:** Confirm the backend exposes the endpoint paths listed above.
- **Wrong backend address:** Edit `config.js`.
- **Port 3000 busy:** Change `3000` in `run_frontend.bat` / `run_frontend.sh` and add that origin to backend CORS.

This ZIP contains frontend files only. It does not include or replace the backend, scoring engine, or database.
