
import os
import re
import sqlite3
import hashlib
import secrets
import hmac
import time
import html
import csv
import io
from email.utils import parsedate_to_datetime
import xml.etree.ElementTree as ET
from pathlib import Path
from html.parser import HTMLParser
from typing import Optional
from urllib.parse import urlparse

import httpx
from fastapi import FastAPI, HTTPException, Header, Query, Response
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
    description="Global public-health intelligence, historical reports and community prevention resources",
    version="4.0.0"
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

    with connect() as db:
        if schema_path.exists():
            db.executescript(schema_path.read_text(encoding="utf-8"))
        db.execute("""
            CREATE TABLE IF NOT EXISTS watchlist (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                user_id INTEGER NOT NULL,
                keyword TEXT NOT NULL,
                created_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP,
                UNIQUE(user_id, keyword),
                FOREIGN KEY(user_id) REFERENCES users(id) ON DELETE CASCADE
            )
        """)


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


HISTORY_CACHE = {}

class WHOArchiveParser(HTMLParser):
    def __init__(self):
        super().__init__()
        self.links = []
        self.current_href = None
        self.current_text = []

    def handle_starttag(self, tag, attrs):
        if tag == "a":
            self.current_href = dict(attrs).get("href")
            self.current_text = []

    def handle_data(self, data):
        if self.current_href is not None:
            self.current_text.append(data)

    def handle_endtag(self, tag):
        if tag == "a" and self.current_href is not None:
            label = clean_text(" ".join(self.current_text))
            self.links.append((self.current_href, label))
            self.current_href = None
            self.current_text = []


@app.get("/historical-reports")
async def historical_reports(
    year: int = Query(default=2020, ge=1996, le=2026),
    search: Optional[str] = Query(default=None, max_length=100)
):
    now = time.time()
    cached = HISTORY_CACHE.get(year)

    if cached and now - cached["updated"] < 1800:
        reports = cached["reports"]
    else:
        archive_url = f"https://www.who.int/emergencies/emergency-events/item/{year}"
        try:
            async with httpx.AsyncClient(
                timeout=30,
                follow_redirects=True,
                headers={"User-Agent": "EpiScope/3.1 public-health-archive"}
            ) as client:
                response = await client.get(archive_url)
                response.raise_for_status()

            parser = WHOArchiveParser()
            parser.feed(response.text)
            reports = []
            seen = set()

            for href, label in parser.links:
                full_url = httpx.URL(archive_url).join(href)
                parsed = urlparse(str(full_url))
                if parsed.hostname not in ["who.int", "www.who.int"]:
                    continue
                if not ("/disease-outbreak-news/item/" in parsed.path or "/csr/don/" in parsed.path):
                    continue
                if str(full_url) in seen:
                    continue
                seen.add(str(full_url))
                headline = clean_text(label.split("|")[0])
                headline = re.sub(r"^Disease Outbreak News\s*", "", headline, flags=re.IGNORECASE)
                date_match = re.search(r"\b\d{1,2}\s+[A-Za-z]+\s+\d{4}\b", headline)
                report_date = date_match.group(0) if date_match else str(year)
                title = re.sub(r"\s+\d{1,2}\s+[A-Za-z]+\s+\d{4}\s*$", "", headline).strip(" -|")
                if not title:
                    title = headline or f"WHO Disease Outbreak News report ({year})"
                reports.append({
                    "title": title,
                    "date": report_date,
                    "year": year,
                    "url": str(full_url),
                    "source": "World Health Organization",
                    "source_type": "Historical Disease Outbreak News"
                })

            def report_date_key(item):
                try:
                    return time.strptime(item["date"], "%d %B %Y")
                except ValueError:
                    return time.gmtime(0)

            reports.sort(key=report_date_key, reverse=True)
            HISTORY_CACHE[year] = {"reports": reports, "updated": now}
        except Exception:
            if cached:
                reports = cached["reports"]
            else:
                raise HTTPException(status_code=502, detail=f"Unable to retrieve the WHO historical archive for {year}.")

    filtered = reports
    if search and search.strip():
        term = search.strip().lower()
        filtered = [report for report in reports if term in (report["title"] + " " + report.get("date", "")).lower()]

    return {
        "year": year,
        "count": len(filtered),
        "reports": filtered,
        "source": "World Health Organization",
        "archive_url": f"https://www.who.int/emergencies/emergency-events/item/{year}",
        "notice": "These are historical WHO Disease Outbreak News publications. They are source records, not current alerts. Open each original WHO report for its full description, response information and outcome."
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


class WatchlistRequest(BaseModel):
    keyword: str = Field(min_length=2, max_length=80)


@app.get("/analytics")
async def analytics():
    alerts, available = await fetch_who_alerts()
    country_counts = {}
    month_counts = {}
    for alert in alerts:
        country = alert.get("country")
        if country:
            country_counts[country] = country_counts.get(country, 0) + 1
        published = alert.get("published", "")
        try:
            parsed = parsedate_to_datetime(published)
            month = parsed.strftime("%Y-%m")
            month_counts[month] = month_counts.get(month, 0) + 1
        except Exception:
            pass
    return {
        "source": "World Health Organization Disease Outbreak News RSS",
        "feed_available": available,
        "publication_count": len(alerts),
        "countries_mentioned": len(country_counts),
        "country_publications": [
            {"country": key, "publications": value}
            for key, value in sorted(country_counts.items(), key=lambda item: item[1], reverse=True)
        ],
        "monthly_publications": [
            {"month": key, "publications": value}
            for key, value in sorted(month_counts.items())
        ],
        "interpretation": "These charts count publications returned by the current WHO feed. They do not measure disease incidence, prevalence, severity or the total number of outbreaks."
    }


@app.get("/community/resources")
def community_resources(language: str = Query(default="en", pattern="^(en|ne)$")):
    if language == "ne":
        resources = [
            {"category": "सामान्य स्वास्थ्य", "title": "हातको स्वच्छता", "description": "खाना खानुअघि, शौचालय प्रयोग गरेपछि र फोहोर छोएपछि साबुनपानीले हात धुनुहोस्।", "url": "https://www.who.int/health-topics/hand-hygiene", "organization": "WHO"},
            {"category": "रोग रोकथाम", "title": "खोपसम्बन्धी जानकारी", "description": "खोपबारे आधिकारिक जानकारी लिनुहोस् र आफ्नो उमेर तथा अवस्थाअनुसार स्वास्थ्यकर्मीसँग सल्लाह गर्नुहोस्।", "url": "https://www.who.int/health-topics/vaccines-and-immunization", "organization": "WHO"},
            {"category": "सुरक्षित पानी", "title": "पानी, सरसफाइ र स्वच्छता", "description": "सुरक्षित पिउने पानी र सरसफाइले पानी तथा खानाबाट सर्ने रोगको जोखिम घटाउन मद्दत गर्छ।", "url": "https://www.who.int/health-topics/water-sanitation-and-hygiene-wash", "organization": "WHO"},
            {"category": "नेपाल", "title": "इपिडिमियोलोजी तथा रोग नियन्त्रण महाशाखा", "description": "नेपालका आधिकारिक रोग निगरानी तथा जनस्वास्थ्य सूचनाका लागि EDCD हेर्नुहोस्।", "url": "https://edcd.gov.np/", "organization": "EDCD Nepal"}
        ]
    else:
        resources = [
            {"category": "Everyday prevention", "title": "Hand hygiene", "description": "Wash hands with soap and water before eating, after using the toilet and after contact with potentially contaminated surfaces.", "url": "https://www.who.int/health-topics/hand-hygiene", "organization": "WHO"},
            {"category": "Disease prevention", "title": "Vaccines and immunization", "description": "Use official immunization information and ask a qualified health worker about recommendations for your age and circumstances.", "url": "https://www.who.int/health-topics/vaccines-and-immunization", "organization": "WHO"},
            {"category": "Safe water", "title": "Water, sanitation and hygiene", "description": "Safe drinking water, sanitation and hygiene help reduce risks from water- and food-related diseases.", "url": "https://www.who.int/health-topics/water-sanitation-and-hygiene-wash", "organization": "WHO"},
            {"category": "Respiratory health", "title": "Infection prevention and control", "description": "Follow current advice from public-health authorities, improve indoor ventilation where possible and stay informed during respiratory illness outbreaks.", "url": "https://www.who.int/health-topics/infection-prevention-and-control", "organization": "WHO"},
            {"category": "Nepal public health", "title": "Epidemiology and Disease Control Division", "description": "Official Nepal public-health information and disease-control resources.", "url": "https://edcd.gov.np/", "organization": "EDCD Nepal"},
            {"category": "Global alerts", "title": "WHO Disease Outbreak News", "description": "Read official publications about selected confirmed and potential acute public-health events.", "url": "https://www.who.int/emergencies/disease-outbreak-news", "organization": "WHO"}
        ]
    return {
        "language": language,
        "resources": resources,
        "community_note": "Educational resources only. Follow current advice from local public-health authorities and qualified health professionals."
    }


@app.get("/community/campaigns")
def community_campaigns():
    return {
        "campaigns": [
            {"title": "Clean Hands, Safer Communities", "goal": "Promote everyday hand hygiene in schools and shared spaces.", "actions": ["Share an official hand-hygiene resource", "Place reminders near handwashing facilities", "Discuss when handwashing is important"], "source": "WHO", "url": "https://www.who.int/health-topics/hand-hygiene"},
            {"title": "Trusted Information First", "goal": "Help people distinguish official health information from rumours.", "actions": ["Check the publishing organisation", "Check the publication date", "Open the original report before sharing"], "source": "WHO", "url": "https://www.who.int/emergencies/disease-outbreak-news"},
            {"title": "Safe Water Awareness", "goal": "Encourage safe water, sanitation and hygiene practices.", "actions": ["Share local authority guidance", "Promote safe water storage", "Learn where to find official water-quality information"], "source": "WHO", "url": "https://www.who.int/health-topics/water-sanitation-and-hygiene-wash"}
        ]
    }


@app.get("/watchlist")
def get_watchlist(authorization: Optional[str] = Header(default=None)):
    user = get_user(authorization)
    with connect() as db:
        rows = db.execute(
            "SELECT id, keyword, created_at FROM watchlist WHERE user_id = ? ORDER BY created_at DESC",
            (user["id"],)
        ).fetchall()
    return {"items": [dict(row) for row in rows]}


@app.post("/watchlist")
def add_watchlist_item(data: WatchlistRequest, authorization: Optional[str] = Header(default=None)):
    user = get_user(authorization)
    keyword = data.keyword.strip()
    if len(keyword) < 2:
        raise HTTPException(status_code=422, detail="Enter at least two characters.")
    try:
        with connect() as db:
            cursor = db.execute(
                "INSERT INTO watchlist (user_id, keyword) VALUES (?, ?)",
                (user["id"], keyword)
            )
            item_id = cursor.lastrowid
    except sqlite3.IntegrityError:
        raise HTTPException(status_code=409, detail="This watchlist term already exists.")
    return {"id": item_id, "keyword": keyword, "message": "Watchlist term saved."}


@app.delete("/watchlist/{item_id}")
def delete_watchlist_item(item_id: int, authorization: Optional[str] = Header(default=None)):
    user = get_user(authorization)
    with connect() as db:
        cursor = db.execute(
            "DELETE FROM watchlist WHERE id = ? AND user_id = ?",
            (item_id, user["id"])
        )
    if cursor.rowcount == 0:
        raise HTTPException(status_code=404, detail="Watchlist item not found.")
    return {"message": "Watchlist item removed."}


@app.get("/reports/export.csv")
async def export_reports(authorization: Optional[str] = Header(default=None)):
    get_user(authorization)
    alerts, available = await fetch_who_alerts()
    output = io.StringIO()
    writer = csv.writer(output)
    writer.writerow(["Title", "Published", "Country", "Description", "Source", "Source URL", "Feed Available"])
    for alert in alerts:
        writer.writerow([
            alert.get("title", ""), alert.get("published", ""),
            alert.get("country") or "Not confidently identified",
            alert.get("description", ""), alert.get("source", "WHO"),
            alert.get("url", ""), "yes" if available else "no"
        ])
    content = "\ufeff" + output.getvalue()
    return Response(
        content=content,
        media_type="text/csv; charset=utf-8",
        headers={"Content-Disposition": "attachment; filename=episcope-who-publications.csv"}
    )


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
