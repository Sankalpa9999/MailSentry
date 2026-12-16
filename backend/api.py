
import sqlite3
import json

from pathlib import Path
from datetime import datetime, timezone
from typing import Union, Literal

from fastapi import FastAPI, HTTPException, Query
from fastapi.middleware.cors import CORSMiddleware
from pydantic import BaseModel, Field

from backend.pipeline import analyze_email


# --------------------------------------------------
# 1. APPLICATION CONFIGURATION
# --------------------------------------------------

app = FastAPI(
    title="MailSentry API",
    description="Backend API for MailSentry email phishing detection",
    version="1.0.0"
)

app.add_middleware(
    CORSMiddleware,
    allow_origins=[
        "http://127.0.0.1:3000",
        "http://localhost:3000"
    ],
    allow_credentials=False,
    allow_methods=["*"],
    allow_headers=["*"]
)


# --------------------------------------------------
# 2. DATABASE CONFIGURATION
# --------------------------------------------------

DATABASE_PATH = (
    Path(__file__).resolve().parent.parent
    / "data"
    / "mailsentry.db"
)


def get_connection():

    connection = sqlite3.connect(DATABASE_PATH)
    connection.row_factory = sqlite3.Row

    return connection


def initialize_database():

    DATABASE_PATH.parent.mkdir(parents=True, exist_ok=True)

    with get_connection() as connection:

        connection.execute("""
            CREATE TABLE IF NOT EXISTS assessments (

                id INTEGER PRIMARY KEY AUTOINCREMENT,

                created_at TEXT NOT NULL,

                sender TEXT,

                risk_level TEXT NOT NULL,

                score INTEGER NOT NULL,

                action TEXT DEFAULT 'pending',

                indicators TEXT
            )
        """)

        connection.commit()


@app.on_event("startup")
def startup_event():

    initialize_database()


# --------------------------------------------------
# 3. REQUEST MODELS
# --------------------------------------------------

class EmailRequest(BaseModel):

    sender: str = ""
    subject: str = ""
    body: str = ""

    links: Union[list[str], str] = Field(
        default_factory=list
    )

    attachments: Union[list[str], str] = Field(
        default_factory=list
    )


class ActionRequest(BaseModel):

    action: Literal["reported", "dismissed"]


# --------------------------------------------------
# 4. INPUT NORMALIZATION
# --------------------------------------------------

def normalize_list(value, separator=None):

    if isinstance(value, list):
        return value

    if isinstance(value, str):

        if separator:

            return [
                item.strip()
                for item in value.split(separator)
                if item.strip()
            ]

        return [
            item.strip()
            for item in value.splitlines()
            if item.strip()
        ]

    return []


# --------------------------------------------------
# 5. RISK GUIDANCE
# --------------------------------------------------

def get_guidance(risk_level):

    if risk_level == "High":

        return (
            "High-risk indicators detected. "
            "Do not interact with this email; "
            "report it to IT Security."
        )

    elif risk_level == "Medium":

        return (
            "Proceed with caution. "
            "Verify the sender through a trusted channel."
        )

    return (
        "No overt malicious indicators were detected "
        "by the configured rules. "
        "A low score does not guarantee that an email is safe."
    )


# --------------------------------------------------
# 6. CONVERT RULES INTO FRONTEND INDICATORS
# --------------------------------------------------

def build_indicators(triggered_rules):

    indicators = []

    for rule in triggered_rules:

        if not rule.get("triggered", False):
            continue

        indicators.append({

            "key": rule.get("rule_id", ""),

            "title": rule.get("rule_name", "Risk indicator"),

            "points": rule.get("points", 0),

            "explanation": rule.get("explanation", ""),

            "recommendation": (
                "Verify the email using an official "
                "website or trusted communication channel."
            )

        })

    return indicators


# --------------------------------------------------
# 7. HEALTH CHECK
# --------------------------------------------------

@app.get("/api/health")
def health_check():

    return {
        "status": "healthy",
        "message": "MailSentry API is running"
    }


# --------------------------------------------------
# 8. EMAIL ANALYSIS
# --------------------------------------------------

@app.post("/api/analyze")
def analyze_email_endpoint(email: EmailRequest):

    # Convert request into a dictionary
    email_data = email.model_dump()

    # Normalize links and attachments
    email_data["links"] = normalize_list(
        email_data["links"]
    )

    email_data["attachments"] = normalize_list(
        email_data["attachments"],
        separator=","
    )

    # Run the existing MailSentry pipeline
    result = analyze_email(email_data)

    if not result["success"]:

        raise HTTPException(
            status_code=400,
            detail=result["error"]
        )

    data = result["data"]

    # Get actual backend scoring results
    score = data["score"]

    risk_level = data["risk_level"]

    triggered_rules = data["triggered_rules"]

    # Prepare frontend indicators
    indicators = build_indicators(triggered_rules)

    # Prepare guidance
    guidance = get_guidance(risk_level)

    # Save assessment in SQLite
    created_at = datetime.now(timezone.utc).isoformat()

    try:

        with get_connection() as connection:

            cursor = connection.execute(
                """
                INSERT INTO assessments
                (
                    created_at,
                    sender,
                    risk_level,
                    score,
                    action,
                    indicators
                )
                VALUES (?, ?, ?, ?, ?, ?)
                """,

                (
                    created_at,
                    email_data["sender"],
                    risk_level,
                    score,
                    "pending",
                    json.dumps(indicators)
                )
            )

            assessment_id = cursor.lastrowid

            connection.commit()

    except sqlite3.Error as error:

        raise HTTPException(
            status_code=500,
            detail=f"Could not save assessment: {error}"
        )

    # Return frontend-compatible response
    return {

        "id": assessment_id,

        "created_at": created_at,

        "sender": email_data["sender"],

        "score": score,

        "raw_score": data["raw_score"],

        "risk_level": risk_level,

        "guidance": guidance,

        "indicators": indicators,

        "triggered_rules": triggered_rules,

        "rules_checked": data["rules_checked"],

        "evidence_status": result["evidence_status"],

        "cleaned_body": data["cleaned_body"]

    }


# --------------------------------------------------
# 9. ASSESSMENT HISTORY
# --------------------------------------------------

@app.get("/api/history")
def get_history(
    limit: int = Query(default=100, ge=1, le=500)
):

    try:

        with get_connection() as connection:

            rows = connection.execute(
                """
                SELECT
                    id,
                    created_at,
                    sender,
                    risk_level,
                    score,
                    action

                FROM assessments

                ORDER BY id DESC

                LIMIT ?
                """,

                (limit,)
            ).fetchall()

        return [
            dict(row)
            for row in rows
        ]

    except sqlite3.Error as error:

        raise HTTPException(
            status_code=500,
            detail=f"Could not retrieve history: {error}"
        )


# --------------------------------------------------
# 10. REPORT OR DISMISS AN ASSESSMENT
# --------------------------------------------------

@app.patch("/api/history/{assessment_id}/action")
def update_assessment_action(
    assessment_id: int,
    request: ActionRequest
):

    try:

        with get_connection() as connection:

            existing = connection.execute(
                """
                SELECT id
                FROM assessments
                WHERE id = ?
                """,

                (assessment_id,)
            ).fetchone()

            if existing is None:

                raise HTTPException(
                    status_code=404,
                    detail="Assessment not found."
                )

            connection.execute(
                """
                UPDATE assessments

                SET action = ?

                WHERE id = ?
                """,

                (
                    request.action,
                    assessment_id
                )
            )

            connection.commit()

        return {

            "success": True,

            "id": assessment_id,

            "action": request.action,

            "message": "Assessment action updated successfully."

        }

    except sqlite3.Error as error:

        raise HTTPException(
            status_code=500,
            detail=f"Could not update assessment: {error}"
        )
