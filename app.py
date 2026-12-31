
import os
import re
import sqlite3
import hashlib
import secrets
import hmac
import time
import html
import xml.etree.ElementTree as ET
from pathlib import Path
from typing import Optional
from urllib.parse import urlparse

import httpx
from fastapi import FastAPI, HTTPException, Header, Query
from fastapi.middleware.cors import CORSMiddleware
from pydantic import BaseModel, Field

BASE_DIR = Path(__file__).resolve().parent
DB_PATH = BASE_DIR / "episcope.db"
SECRET_KEY = os.getenv("EPISCOPE_SECRET_KEY")

WHO_FEED = "https://www.who.int/feeds/entity/csr/don/en/rss.xml"
WHO_PAGE = "https://www.who.int/emergencies/disease-outbreak-news"

FEED_CACHE = {
    "alerts": [],
    "updated": 0,
    "available": False
}

FEED_CACHE_SECONDS = 900

COUNTRIES = [
    "Afghanistan", "Albania", "Algeria", "Argentina", "Australia",
    "Austria", "Bangladesh", "Belgium", "Bhutan", "Brazil",
    "Cambodia", "Cameroon", "Canada", "China", "Colombia",
    "Democratic Republic of the Congo", "Ecuador", "Egypt",
    "Ethiopia", "France", "Germany", "Ghana", "India",
    "Indonesia", "Iran", "Iraq", "Italy", "Japan", "Kenya",
    "Malaysia", "Mexico", "Mozambique", "Myanmar", "Nepal",
    "Nigeria", "Pakistan", "Peru", "Philippines", "Russia",
    "Rwanda", "Saudi Arabia", "Singapore", "South Africa",
    "South Korea", "Spain", "Sri Lanka", "Sudan", "Thailand",
    "Uganda", "Ukraine", "United Kingdom", "United States",
    "Vietnam", "Zambia", "Zimbabwe"
]

if not SECRET_KEY:
    raise RuntimeError(
        "Set the EPISCOPE_SECRET_KEY environment variable."
    )

app = FastAPI(
    title="EpiScope API",
    description="Global disease intelligence platform using official public-health sources",
    version="3.0.0"
)

app.add_middleware(
    CORSMiddleware,
    allow_origins=[
        "https://episcopeai.netlify.app"
    ],
    allow_credentials=True,
    allow_methods=["*"],
    allow_headers=["*"]
)


def connect():
    db = sqlite3.connect(DB_PATH)
    db.row_factory = sqlite3.Row
    db.execute("PRAGMA foreign_keys = ON")
    return db


def initialize_database():
    schema_path = BASE_DIR / "schema.sql"

    if schema_path.exists():
        with connect() as db:
            db.executescript(
                schema_path.read_text(encoding="utf-8")
            )


def hash_password(password):
    salt = secrets.token_hex(16)
    hashed = hashlib.pbkdf2_hmac(
        "sha256",
        password.encode(),
        salt.encode(),
        200000
    ).hex()
    return f"{salt}${hashed}"


def verify_password(password, stored):
    try:
        salt, expected = stored.split("$")
        actual = hashlib.pbkdf2_hmac(
            "sha256",
            password.encode(),
            salt.encode(),
            200000
        ).hex()
        return hmac.compare_digest(actual, expected)
    except (ValueError, AttributeError):
        return False


def create_token(user_id):
    payload = f"{user_id}:{int(time.time())}"
    signature = hmac.new(
        SECRET_KEY.encode(),
        payload.encode(),
        hashlib.sha256
    ).hexdigest()
    return f"{payload}:{signature}"


def get_user(authorization: Optional[str]):
    if not authorization or not authorization.startswith("Bearer "):
        raise HTTPException(
            status_code=401,
            detail="Authentication required"
        )

    try:
        user_id, issued, signature = authorization[7:].split(":")
        payload = f"{user_id}:{issued}"

        expected = hmac.new(
            SECRET_KEY.encode(),
            payload.encode(),
            hashlib.sha256
        ).hexdigest()

        if not hmac.compare_digest(signature, expected):
            raise ValueError()

        issued_time = int(issued)

        if issued_time > time.time() + 60:
            raise ValueError()

        if time.time() - issued_time > 86400:
            raise HTTPException(
                status_code=401,
                detail="Session expired"
            )

        with connect() as db:
            user = db.execute(
                "SELECT id, email, role FROM users WHERE id = ?",
                (int(user_id),)
            ).fetchone()

        if not user:
            raise ValueError()

        return dict(user)

    except HTTPException:
        raise
    except Exception:
        raise HTTPException(
            status_code=401,
            detail="Invalid session"
        )


def clean_text(value):
    value = html.unescape(value or "")
    value = re.sub(r"<[^>]*>", " ", value)
    return re.sub(r"\s+", " ", value).strip()


def extract_country(title, description):
    text = f"{title} {description}".lower()

    matches = [
        country for country in COUNTRIES
        if re.search(
            rf"(?<![a-z]){re.escape(country.lower())}(?![a-z])",
            text
        )
    ]

    return matches[0] if len(matches) == 1 else None


class RegisterRequest(BaseModel):
    email: str
    password: str = Field(min_length=8, max_length=128)


class LoginRequest(BaseModel):
    email: str
    password: str


class AssistantRequest(BaseModel):
    message: str = Field(min_length=2, max_length=3000)
    provider: str
    api_key: str = Field(min_length=10, max_length=500)


class SIRRequest(BaseModel):
    population: int = Field(gt=0, le=1000000000)
    initial_infected: int = Field(gt=0)
    initial_recovered: int = Field(default=0, ge=0)
    beta: float = Field(gt=0, le=10)
    gamma: float = Field(gt=0, le=10)
    days: int = Field(default=100, ge=1, le=1000)


async def fetch_who_alerts(force=False):
    now = time.time()

    if (
        not force
        and FEED_CACHE["updated"]
        and now - FEED_CACHE["updated"] < FEED_CACHE_SECONDS
    ):
        return FEED_CACHE["alerts"], FEED_CACHE["available"]

    try:
        async with httpx.AsyncClient(
            timeout=25,
            follow_redirects=True,
            headers={
                "User-Agent": "EpiScope/3.0 public-health-education"
            }
        ) as client:
            response = await client.get(WHO_FEED)
            response.raise_for_status()

        root = ET.fromstring(response.content)
        alerts = []

        for item in root.findall(".//item"):
            title = clean_text(item.findtext("title"))
            description = clean_text(item.findtext("description"))
            link = clean_text(item.findtext("link"))
            published = clean_text(item.findtext("pubDate"))

            parsed_url = urlparse(link)

            if (
                not title
                or parsed_url.scheme != "https"
                or parsed_url.hostname not in [
                    "who.int",
                    "www.who.int"
                ]
            ):
                continue

            country = extract_country(title, description)

            alerts.append({
                "id": secrets.token_hex(8),
                "title": title,
                "description": description[:1200],
                "url": link,
                "published": published,
                "source": "World Health Organization",
                "source_type": "Official World Health Organization publication",
                "verification": "Published by WHO",
                "classification": "Confirmed or potential public-health event; consult original report",
                "country": country,
                "location_precision": (
                    "Country-level identification from publication text"
                    if country else "Location not confidently identified"
                )
            })

        FEED_CACHE["alerts"] = alerts
        FEED_CACHE["updated"] = now
        FEED_CACHE["available"] = True

        return alerts, True

    except Exception:
        if FEED_CACHE["updated"]:
            return FEED_CACHE["alerts"], False

        return [], False


@app.on_event("startup")
def startup():
    initialize_database()


@app.get("/")
def root():
    return {
        "name": "EpiScope",
        "version": "3.0.0",
        "status": "running",
        "description": "Global official disease intelligence",
        "docs": "/docs"
    }


@app.get("/health")
def health():
    return {"status": "healthy"}


@app.get("/sources")
def sources():
    return {
        "primary_sources": [
            {
                "name": "World Health Organization",
                "coverage": "Global",
                "type": "Official disease outbreak publications",
                "url": WHO_PAGE,
                "feed": WHO_FEED
            },
            {
                "name": "WHO Regional Office for Africa",
                "coverage": "Africa",
                "type": "Official regional outbreak information",
                "url": "https://www.afro.who.int/health-topics/disease-outbreaks"
            },
            {
                "name": "Africa Centres for Disease Control and Prevention",
                "coverage": "Africa",
                "type": "Official regional public-health information",
                "url": "https://africacdc.org/"
            },
            {
                "name": "Nepal Epidemiology and Disease Control Division",
                "coverage": "Nepal",
                "type": "Official national public-health information",
                "url": "https://edcd.gov.np/"
            },
            {
                "name": "European Centre for Disease Prevention and Control",
                "coverage": "Europe",
                "type": "Official regional disease surveillance",
                "url": "https://www.ecdc.europa.eu/"
            },
            {
                "name": "CDC",
                "coverage": "United States",
                "type": "Official public-health alerts",
                "url": "https://www.cdc.gov/"
            }
        ],
        "notice": "Only the WHO feed is currently connected as a live feed."
    }


@app.get("/official-alerts")
async def official_alerts(
    country: Optional[str] = Query(
        default=None,
        min_length=2,
        max_length=100
    ),
    refresh: bool = False
):
    alerts, available = await fetch_who_alerts(force=refresh)

    filtered = alerts

    if country:
        term = country.strip().lower()
        filtered = [
            alert for alert in alerts
            if term in (
                alert["title"] + " " +
                alert["description"] + " " +
                (alert["country"] or "")
            ).lower()
        ]

    return {
        "status": "available" if available else "unavailable",
        "source": "World Health Organization",
        "source_url": WHO_PAGE,
        "last_updated": (
            time.strftime(
                "%Y-%m-%dT%H:%M:%SZ",
                time.gmtime(FEED_CACHE["updated"])
            )
            if FEED_CACHE["updated"] else None
        ),
        "count": len(filtered),
        "country_filter": country,
        "alerts": filtered,
        "notice": (
            "WHO Disease Outbreak News includes selected confirmed and "
            "potential public-health events. It is not a complete record "
            "of all global outbreaks. Open the original publication for "
            "its exact classification and location."
        )
    }


@app.get("/dashboard/summary")
async def dashboard_summary():
    alerts, available = await fetch_who_alerts()

    with connect() as db:
        disease_count = db.execute(
            "SELECT COUNT(*) FROM diseases"
        ).fetchone()[0]

    return {
        "official_alerts": len(alerts),
        "diseases_in_catalogue": disease_count,
        "feed_available": available,
        "last_updated": (
            time.strftime(
                "%Y-%m-%dT%H:%M:%SZ",
                time.gmtime(FEED_CACHE["updated"])
            )
            if FEED_CACHE["updated"] else None
        )
    }


@app.post("/auth/register")
def register(data: RegisterRequest):
    email = data.email.strip().lower()

    if "@" not in email:
        raise HTTPException(
            status_code=400,
            detail="Invalid email address"
        )

    try:
        with connect() as db:
            db.execute(
                "INSERT INTO users (email, password_hash) VALUES (?, ?)",
                (email, hash_password(data.password))
            )
    except sqlite3.IntegrityError:
        raise HTTPException(
            status_code=409,
            detail="Email already registered"
        )

    return {"message": "Account created successfully"}


@app.post("/auth/login")
def login(data: LoginRequest):
    with connect() as db:
        user = db.execute(
            "SELECT * FROM users WHERE email = ?",
            (data.email.strip().lower(),)
        ).fetchone()

    if not user or not verify_password(
        data.password,
        user["password_hash"]
    ):
        raise HTTPException(
            status_code=401,
            detail="Incorrect email or password"
        )

    return {
        "token": create_token(user["id"]),
        "user": {
            "id": user["id"],
            "email": user["email"],
            "role": user["role"]
        }
    }


@app.get("/me")
def me(authorization: Optional[str] = Header(default=None)):
    return get_user(authorization)


@app.get("/diseases")
def diseases():
    with connect() as db:
        rows = db.execute(
            "SELECT * FROM diseases ORDER BY name"
        ).fetchall()

    return [dict(row) for row in rows]


async def request_ai(provider, api_key, system_prompt, user_message):
    provider = provider.lower().strip()

    if provider not in ["openai", "gemini", "claude"]:
        raise HTTPException(
            status_code=400,
            detail="Unsupported AI provider"
        )

    if provider == "openai":
        url = "https://api.openai.com/v1/responses"
        headers = {
            "Authorization": f"Bearer {api_key}"
        }
        payload = {
            "model": "gpt-4.1-mini",
            "instructions": system_prompt,
            "input": user_message
        }

    elif provider == "gemini":
        url = (
            "https://generativelanguage.googleapis.com/v1beta/"
            "models/gemini-2.5-flash:generateContent"
        )
        headers = {
            "Content-Type": "application/json"
        }
        url += f"?key={api_key}"
        payload = {
            "system_instruction": {
                "parts": [{"text": system_prompt}]
            },
            "contents": [
                {"parts": [{"text": user_message}]}
            ]
        }

    else:
        url = "https://api.anthropic.com/v1/messages"
        headers = {
            "x-api-key": api_key,
            "anthropic-version": "2023-06-01",
            "content-type": "application/json"
        }
        payload = {
            "model": "claude-3-5-haiku-latest",
            "max_tokens": 900,
            "system": system_prompt,
            "messages": [
                {
                    "role": "user",
                    "content": user_message
                }
            ]
        }

    try:
        async with httpx.AsyncClient(timeout=40) as client:
            response = await client.post(
                url,
                headers=headers,
                json=payload
            )

        if response.status_code >= 400:
            raise HTTPException(
                status_code=502,
                detail="AI provider request failed. Check the provider and API key."
            )

        result = response.json()

        if provider == "openai":
            answer = "".join(
                item.get("text", "")
                for output in result.get("output", [])
                for item in output.get("content", [])
                if item.get("type") == "output_text"
            )

        elif provider == "gemini":
            answer = result["candidates"][0]["content"]["parts"][0]["text"]

        else:
            answer = "".join(
                item.get("text", "")
                for item in result.get("content", [])
                if item.get("type") == "text"
            )

        if not answer.strip():
            raise ValueError("Empty AI response")

        return answer

    except HTTPException:
        raise
    except Exception:
        raise HTTPException(
            status_code=502,
            detail="Unable to contact AI provider"
        )


@app.post("/assistant")
async def assistant(
    data: AssistantRequest,
    authorization: Optional[str] = Header(default=None)
):
    get_user(authorization)

    alerts, feed_available = await fetch_who_alerts()

    official_context = "\n".join(
        f"Title: {alert['title']}\n"
        f"Publication date: {alert['published']}\n"
        f"Country: {alert['country'] or 'Not confidently identified'}\n"
        f"Description: {alert['description']}\n"
        f"Official source: {alert['url']}"
        for alert in alerts[:15]
    )

    if not official_context:
        official_context = (
            "No WHO records were retrieved. The feed may be unavailable."
        )

    system_prompt = (
        "You are EpiScope AI, an educational epidemiology and public-health "
        "assistant. Explain diseases, transmission, prevention, surveillance "
        "and epidemiology in clear, age-appropriate language. Never diagnose "
        "a person or prescribe treatment. Never invent outbreak reports, "
        "statistics, dates, locations or sources. Distinguish general "
        "educational knowledge from official reports. WHO Disease Outbreak "
        "News is not a complete list of all global events. If the records "
        "do not answer a question, say so. Encourage people with personal "
        "health concerns to speak with a qualified healthcare professional."
    )

    user_message = (
        f"WHO feed available: {feed_available}\n\n"
        f"Official WHO records:\n{official_context}\n\n"
        f"User question:\n{data.message.strip()}"
    )

    answer = await request_ai(
        data.provider,
        data.api_key,
        system_prompt,
        user_message
    )

    return {
        "answer": answer,
        "sources": [
            {
                "name": "WHO Disease Outbreak News",
                "url": WHO_PAGE
            }
        ],
        "who_feed_available": feed_available,
        "notice": (
            "Educational information only. EpiScope AI does not diagnose "
            "medical conditions."
        )
    }


@app.post("/simulate/sir")
def simulate_sir(data: SIRRequest):
    if data.initial_infected + data.initial_recovered > data.population:
        raise HTTPException(
            status_code=400,
            detail="Initial infected and recovered cannot exceed population."
        )

    susceptible = (
        data.population
        - data.initial_infected
        - data.initial_recovered
    )
    infected = data.initial_infected
    recovered = data.initial_recovered

    S = [susceptible]
    I = [infected]
    R = [recovered]
    days = [0]

    for day in range(1, data.days + 1):
        new_infections = min(
            susceptible,
            data.beta * susceptible * infected / data.population
        )
        new_recoveries = min(
            infected,
            data.gamma * infected
        )

        susceptible -= new_infections
        infected += new_infections - new_recoveries
        recovered += new_recoveries

        S.append(susceptible)
        I.append(infected)
        R.append(recovered)
        days.append(day)

    return {
        "days": days,
        "susceptible": S,
        "infected": I,
        "recovered": R,
        "population": data.population,
        "parameters": {
            "beta": data.beta,
            "gamma": data.gamma
        },
        "notice": "Mathematical simulation only; not a forecast of a real outbreak."
    }


@app.delete("/account")
def delete_account(
    authorization: Optional[str] = Header(default=None)
):
    user = get_user(authorization)

    with connect() as db:
        db.execute(
            "DELETE FROM users WHERE id = ?",
            (user["id"],)
        )

    return {"message": "Account deleted"}
