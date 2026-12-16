Consolidated M3 review
Already working

- Raw email parsing
- Input validation and length limits
- Feature extraction
- Eight-rule scoring integration
- Risk classification
- 72 passing automated tests
- 15-email evaluation dataset from Shobhit

Needs final verification

- Sanitisation warning preservation
- HTML handling and scoring input
- Attachment extension consistency
- Insufficient-evidence behaviour
- 

python -m unittest discover -s tests -p "test*.py" -v

python evaluate_corpus.py

python demo_email.py







python -m uvicorn backend.api:app

python -m uvicorn backend.api:app --reload

.\frontend\run_frontend.bat



| Service               | Address                                           |
| --------------------- | ------------------------------------------------- |
| Frontend homepage     | `<span>http://127.0.0.1:3000</span>`            |
| FastAPI documentation | `<span>http://127.0.0.1:8000/docs</span>`       |
| Backend health        | `<span>http://127.0.0.1:8000/api/health</span>` |
