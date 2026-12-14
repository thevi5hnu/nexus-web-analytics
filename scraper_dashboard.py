import hashlib
import os
import re
import sqlite3
import time
from contextlib import closing
from datetime import datetime
from io import BytesIO
from urllib.parse import urljoin, urlsplit

import pandas as pd
import requests
import altair as alt
import streamlit as st
from bs4 import BeautifulSoup

try:
    from reportlab.lib import colors
    from reportlab.lib.pagesizes import A4, landscape
    from reportlab.lib.styles import ParagraphStyle, getSampleStyleSheet
    from reportlab.lib.units import mm
    from reportlab.platypus import Paragraph, SimpleDocTemplate, Spacer, Table, TableStyle
    from xml.sax.saxutils import escape as xml_escape

    PDF_OK = True
except ImportError:
    PDF_OK = False

# ---------------- PAGE SETTINGS ----------------
st.set_page_config(
    page_title="NEXUS | Web Analytics",
    page_icon="🌐",
    layout="wide",
    initial_sidebar_state="expanded",
)

# ---------------- CUSTOM DESIGN ----------------
st.markdown(
    """
<style>
.stApp { background: #0b1020; color: #f1f5f9; }
header[data-testid="stHeader"] { background: transparent; }
[data-testid="stSidebar"] { background: #111a2e; border-right: 1px solid #26334d; }
[data-testid="stSidebar"] *, [data-testid="stSidebar"] label,
[data-testid="stSidebar"] p, [data-testid="stSidebar"] h1,
[data-testid="stSidebar"] h2, [data-testid="stSidebar"] h3 { color: #e2e8f0 !important; }
.stApp label, .stApp p, .stApp span, .stApp li { color: #e2e8f0; }
.stApp h1, .stApp h2, .stApp h3 { color: #ffffff; }
textarea, input { background: #0f172a !important; color: #f1f5f9 !important;
    border: 1px solid #334155 !important; border-radius: 10px !important; }
[data-baseweb="select"] > div, [data-baseweb="input"] { background: #0f172a !important; }
div[data-testid="stAlert"], div[data-testid="stAlertContainer"],
div[data-testid="stAlert"] > div, div[data-baseweb="notification"] {
    background: #1e293b !important; background-color: #1e293b !important;
    border-radius: 12px !important; }
div[data-testid="stAlert"] { border: 1px solid #475569; border-left: 4px solid #7c3aed; }
div[data-testid="stAlert"] *, div[data-testid="stAlertContainer"] *,
div[data-baseweb="notification"] * { color: #f1f5f9 !important; }
[data-testid="stDataFrame"] { border: 1px solid #26334d; border-radius: 12px; }
[data-testid="stExpander"] { background: #131c33; border: 1px solid #26334d; border-radius: 12px; }
.block-container { padding-top: 3rem; padding-bottom: 3rem; max-width: 1300px; }
.hero {
    background: linear-gradient(120deg, #172554, #312e81, #1e1b4b);
    padding: 28px 32px; border-radius: 18px; margin-bottom: 24px;
    border: 1px solid #3b4a78;
}
.hero h1 { margin: 0; font-size: 2.1rem; color: #ffffff; }
.hero p { margin: 6px 0 0 0; color: #c7d2fe; }
.card {
    background: #131c33; border: 1px solid #26334d; border-radius: 16px;
    padding: 20px 22px;
}
.card .label { color: #94a3b8; font-size: 0.85rem; text-transform: uppercase; letter-spacing: .05em; }
.card .value { font-size: 2rem; font-weight: 700; color: #ffffff; margin-top: 4px; }
.card.good .value { color: #34d399; }
.card.bad .value { color: #f87171; }
.card.info .value { color: #60a5fa; }
.card.warn .value { color: #fbbf24; }
.section-title { font-size: 1.25rem; font-weight: 600; margin: 28px 0 12px 0; color: #e2e8f0; }
.stButton > button, .stDownloadButton > button {
    background: linear-gradient(90deg, #4f46e5, #7c3aed); color: white;
    border: none; border-radius: 10px; padding: 0.6rem 1.2rem; font-weight: 600;
}
.stButton > button:hover, .stDownloadButton > button:hover { filter: brightness(1.15); color: white; }
</style>
""",
    unsafe_allow_html=True,
)

HEADERS = {
    "User-Agent": (
        "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 "
        "(KHTML, like Gecko) Chrome/120.0 Safari/537.36"
    )
}

# ---------------- SESSION STATE ----------------
if "results" not in st.session_state:
    st.session_state.results = []

# ---------------- DATABASE (SQLite) ----------------
DB_FILE = "scraper_data.db"


def get_conn():
    return sqlite3.connect(DB_FILE)


def init_db():
    with closing(get_conn()) as conn:
        conn.execute(
            """CREATE TABLE IF NOT EXISTS scans (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                scanned_at TEXT, total INTEGER, success INTEGER,
                failed INTEGER, paragraphs INTEGER)"""
        )
        conn.execute(
            """CREATE TABLE IF NOT EXISTS scan_results (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                scan_id INTEGER, domain TEXT, website TEXT, title TEXT,
                status_code INTEGER, status TEXT, paragraphs INTEGER,
                headings INTEGER, links INTEGER, response_time REAL)"""
        )
        conn.execute(
            """CREATE TABLE IF NOT EXISTS users (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                username TEXT UNIQUE, password_hash TEXT, salt TEXT,
                created_at TEXT)"""
        )
        cols = [row[1] for row in conn.execute("PRAGMA table_info(scans)")]
        if "user_id" not in cols:
            conn.execute("ALTER TABLE scans ADD COLUMN user_id INTEGER")
        result_cols = [row[1] for row in conn.execute("PRAGMA table_info(scan_results)")]
        for col, kind in [
            ("seo_score", "INTEGER"),
            ("images", "INTEGER"),
            ("internal_links", "INTEGER"),
            ("external_links", "INTEGER"),
            ("emails", "INTEGER"),
            ("size_kb", "REAL"),
        ]:
            if col not in result_cols:
                conn.execute(f"ALTER TABLE scan_results ADD COLUMN {col} {kind}")
        conn.commit()


# ---------------- AUTH (Login / Signup) ----------------
def hash_password(password: str, salt: bytes) -> str:
    return hashlib.pbkdf2_hmac("sha256", password.encode(), salt, 200_000).hex()


def create_user(username: str, password: str):
    username = username.strip().lower()
    if not re.fullmatch(r"[a-z0-9_]{3,20}", username):
        return False, "Username 3-20 characters ka ho (sirf a-z, 0-9, _)."
    if len(password) < 6:
        return False, "Password kam se kam 6 characters ka rakho."
    salt = os.urandom(16)
    try:
        with closing(get_conn()) as conn:
            conn.execute(
                "INSERT INTO users (username, password_hash, salt, created_at) "
                "VALUES (?, ?, ?, ?)",
                (
                    username,
                    hash_password(password, salt),
                    salt.hex(),
                    datetime.now().strftime("%d-%m-%Y %H:%M:%S"),
                ),
            )
            conn.commit()
        return True, "Account ban gaya! Ab Login karo."
    except sqlite3.IntegrityError:
        return False, "Ye username pehle se le liya gaya hai."


def verify_user(username: str, password: str):
    username = username.strip().lower()
    with closing(get_conn()) as conn:
        row = conn.execute(
            "SELECT id, password_hash, salt FROM users WHERE username = ?",
            (username,),
        ).fetchone()
    if row and hash_password(password, bytes.fromhex(row[2])) == row[1]:
        return row[0]
    return None


def save_scan(results: list, user_id: int) -> int:
    ok = sum(1 for r in results if r["Status"] == "Success")
    with closing(get_conn()) as conn:
        cur = conn.execute(
            "INSERT INTO scans (scanned_at, total, success, failed, paragraphs, user_id) "
            "VALUES (?, ?, ?, ?, ?, ?)",
            (
                datetime.now().strftime("%d-%m-%Y %H:%M:%S"),
                len(results),
                ok,
                len(results) - ok,
                sum(r["Paragraphs"] for r in results),
                user_id,
            ),
        )
        scan_id = cur.lastrowid
        conn.executemany(
            "INSERT INTO scan_results (scan_id, domain, website, title, status_code, "
            "status, paragraphs, headings, links, response_time, seo_score, images, "
            "internal_links, external_links, emails, size_kb) "
            "VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)",
            [
                (
                    scan_id, r["Domain"], r["Website"], r["Title"],
                    r["Status Code"], r["Status"], r["Paragraphs"],
                    r["Headings"], r["Links"], r["Response Time (s)"],
                    r["SEO Score"], r["Images"], r["Internal Links"],
                    r["External Links"], r["Emails"], r["Size (KB)"],
                )
                for r in results
            ],
        )
        conn.commit()
    return scan_id


def load_scans(user_id: int) -> pd.DataFrame:
    with closing(get_conn()) as conn:
        return pd.read_sql_query(
            "SELECT id AS ID, scanned_at AS Time, total AS Websites, "
            "success AS Successful, failed AS Failed, paragraphs AS Paragraphs "
            "FROM scans WHERE user_id = ? ORDER BY id DESC",
            conn,
            params=(int(user_id),),
        )


def load_scan_results(scan_id: int, user_id: int) -> list:
    with closing(get_conn()) as conn:
        rows = conn.execute(
            "SELECT domain, website, title, status_code, status, paragraphs, "
            "headings, links, response_time, COALESCE(seo_score, 0), COALESCE(images, 0), "
            "COALESCE(internal_links, 0), COALESCE(external_links, 0), "
            "COALESCE(emails, 0), COALESCE(size_kb, 0) FROM scan_results WHERE scan_id = ? "
            "AND scan_id IN (SELECT id FROM scans WHERE user_id = ?)",
            (int(scan_id), int(user_id)),
        ).fetchall()
    return [
        {
            "Domain": d, "Website": w, "Title": t, "Status Code": sc,
            "Status": s, "Paragraphs": p, "Headings": h, "Links": l,
            "Response Time (s)": rt, "SEO Score": seo, "Images": im,
            "Internal Links": il, "External Links": el, "Emails": em,
            "Size (KB)": kb, "_paragraph_text": [], "_heading_text": [],
            "_emails": [], "_seo_tips": [],
        }
        for d, w, t, sc, s, p, h, l, rt, seo, im, il, el, em, kb in rows
    ]


def delete_all_history(user_id: int):
    with closing(get_conn()) as conn:
        conn.execute(
            "DELETE FROM scan_results WHERE scan_id IN "
            "(SELECT id FROM scans WHERE user_id = ?)",
            (int(user_id),),
        )
        conn.execute("DELETE FROM scans WHERE user_id = ?", (int(user_id),))
        conn.commit()


init_db()


# ---------------- HELPER FUNCTIONS ----------------
def normalize_url(url: str) -> str:
    url = url.strip()
    if url and not url.startswith(("http://", "https://")):
        url = "https://" + url
    return url


EMAIL_RE = re.compile(r"[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}")
FILE_EXTS = {"png", "jpg", "jpeg", "gif", "svg", "webp", "css", "js", "ico"}


def seo_check(url, title, meta_desc, h1_count, images, no_alt, paragraphs, elapsed):
    """Website ko 100 me se score deta hai aur sudharne ke tips banata hai."""
    score, tips = 0, []

    t = len(title) if title and title != "No title" else 0
    if 30 <= t <= 60:
        score += 20
    elif t:
        score += 10
        tips.append(f"Title ki length {t} hai. 30-60 characters sabse achhi mani jati hai.")
    else:
        tips.append("Title tag nahi hai. Har page par title zaroori hai.")

    m = len(meta_desc)
    if 70 <= m <= 160:
        score += 20
    elif m:
        score += 10
        tips.append(f"Meta description {m} characters ki hai. 70-160 ideal hai.")
    else:
        tips.append("Meta description nahi hai. Google search me iska text dikhta hai.")

    if h1_count == 1:
        score += 15
    elif h1_count > 1:
        score += 7
        tips.append(f"{h1_count} H1 headings hain. Ek page par sirf ek H1 rakhna behtar hai.")
    else:
        tips.append("H1 heading nahi mili. Page ki main heading H1 honi chahiye.")

    if images == 0:
        score += 15
    else:
        score += round(15 * (images - no_alt) / images)
        if no_alt:
            tips.append(f"{no_alt} images me alt text nahi hai (accessibility aur SEO dono ke liye zaroori).")

    if paragraphs >= 3:
        score += 10
    elif paragraphs >= 1:
        score += 5
        tips.append("Page par content kam hai. Zyada text se ranking behtar hoti hai.")
    else:
        tips.append("Page par koi paragraph text nahi mila.")

    if url.startswith("https://"):
        score += 10
    else:
        tips.append("Website HTTPS par nahi hai. Secure (HTTPS) hona zaroori hai.")

    if elapsed < 2:
        score += 10
    elif elapsed < 4:
        score += 5
        tips.append(f"Page {elapsed}s me khula. 2 second se kam ho to behtar hai.")
    else:
        tips.append(f"Page bahut slow hai ({elapsed}s). Visitors chhod ke chale jate hain.")

    if not tips:
        tips.append("Bahut badhiya! Is page me koi badi SEO problem nahi mili. ✅")
    return score, tips


def empty_result(url, domain, title, elapsed):
    return {
        "Domain": domain, "Website": url, "Title": title, "Status Code": 0,
        "Status": "Failed", "Paragraphs": 0, "Headings": 0, "Links": 0,
        "Response Time (s)": elapsed, "SEO Score": 0, "Images": 0,
        "Internal Links": 0, "External Links": 0, "Emails": 0, "Size (KB)": 0,
        "_paragraph_text": [], "_heading_text": [], "_emails": [],
        "_seo_tips": ["Website khul nahi payi, isliye SEO check nahi ho saka."],
    }


def scrape_website(url: str, timeout: int) -> dict:
    start = time.time()
    domain = urlsplit(url).netloc or url
    try:
        response = requests.get(url, headers=HEADERS, timeout=timeout)
        elapsed = round(time.time() - start, 2)
        soup = BeautifulSoup(response.text, "html.parser")

        paragraphs = [
            p.get_text(strip=True)
            for p in soup.find_all("p")
            if p.get_text(strip=True)
        ]
        headings = [
            h.get_text(strip=True)
            for h in soup.find_all(["h1", "h2", "h3"])
            if h.get_text(strip=True)
        ]
        anchors = soup.find_all("a", href=True)
        title = soup.title.get_text(strip=True) if soup.title else "No title"

        meta = soup.find("meta", attrs={"name": re.compile("^description$", re.I)})
        meta_desc = (meta.get("content") or "").strip() if meta else ""
        h1_count = len(soup.find_all("h1"))
        imgs = soup.find_all("img")
        no_alt = sum(1 for i in imgs if not (i.get("alt") or "").strip())

        internal = external = 0
        for a in anchors:
            href = a["href"].strip()
            if href.startswith(("#", "mailto:", "tel:", "javascript:")):
                continue
            host = urlsplit(urljoin(url, href)).netloc
            if host == domain:
                internal += 1
            else:
                external += 1

        emails = sorted(
            {
                e.lower()
                for e in EMAIL_RE.findall(response.text)
                if e.rsplit(".", 1)[-1].lower() not in FILE_EXTS
            }
        )

        score, tips = seo_check(
            url, title, meta_desc, h1_count, len(imgs), no_alt, len(paragraphs), elapsed
        )
        ok = 200 <= response.status_code < 400
        return {
            "Domain": domain,
            "Website": url,
            "Title": title,
            "Status Code": response.status_code,
            "Status": "Success" if ok else "Failed",
            "Paragraphs": len(paragraphs),
            "Headings": len(headings),
            "Links": len(anchors),
            "Response Time (s)": elapsed,
            "SEO Score": score,
            "Images": len(imgs),
            "Internal Links": internal,
            "External Links": external,
            "Emails": len(emails),
            "Size (KB)": round(len(response.content) / 1024, 1),
            "_paragraph_text": paragraphs,
            "_heading_text": headings,
            "_emails": emails,
            "_seo_tips": tips,
        }
    except Exception as e:
        return empty_result(url, domain, f"Error: {str(e)[:80]}", round(time.time() - start, 2))


def to_excel(df: pd.DataFrame) -> bytes:
    buffer = BytesIO()
    with pd.ExcelWriter(buffer, engine="openpyxl") as writer:
        df.to_excel(writer, index=False, sheet_name="Scan Results")
    return buffer.getvalue()


def _pdf_text(value, limit: int = 60, escape: bool = True) -> str:
    """PDF ke default font me sirf Latin text chalta hai, baaki '?' ban jata hai."""
    text = str(value).encode("latin-1", "replace").decode("latin-1")
    text = text if len(text) <= limit else text[: limit - 3] + "..."
    return xml_escape(text) if escape else text


def build_pdf(view_df: pd.DataFrame, results: list, username: str) -> bytes:
    buffer = BytesIO()
    doc = SimpleDocTemplate(
        buffer,
        pagesize=landscape(A4),
        leftMargin=14 * mm,
        rightMargin=14 * mm,
        topMargin=14 * mm,
        bottomMargin=14 * mm,
        title="NEXUS Web Analytics Report",
    )
    styles = getSampleStyleSheet()
    h1 = ParagraphStyle("h1", parent=styles["Title"], textColor=colors.HexColor("#312e81"))
    h2 = ParagraphStyle("h2", parent=styles["Heading2"], textColor=colors.HexColor("#1e1b4b"))
    small = ParagraphStyle("small", parent=styles["Normal"], fontSize=8, leading=10)

    total = len(view_df)
    success = int((view_df["Status"] == "Success").sum())
    story = [
        Paragraph("NEXUS Web Analytics Report", h1),
        Paragraph(
            f"User: {_pdf_text(username)} &nbsp;|&nbsp; Generated: "
            f"{datetime.now().strftime('%d-%m-%Y %H:%M')}",
            styles["Normal"],
        ),
        Spacer(1, 8 * mm),
        Paragraph("Summary", h2),
    ]

    summary = [
        ["Total Websites", "Successful", "Failed", "Total Paragraphs", "Avg Response (s)"],
        [
            total,
            success,
            total - success,
            int(view_df["Paragraphs"].sum()) if total else 0,
            round(view_df["Response Time (s)"].mean(), 2) if total else 0,
        ],
    ]
    t = Table(summary, hAlign="LEFT")
    t.setStyle(
        TableStyle(
            [
                ("BACKGROUND", (0, 0), (-1, 0), colors.HexColor("#4f46e5")),
                ("TEXTCOLOR", (0, 0), (-1, 0), colors.white),
                ("FONTNAME", (0, 0), (-1, 0), "Helvetica-Bold"),
                ("ALIGN", (0, 0), (-1, -1), "CENTER"),
                ("GRID", (0, 0), (-1, -1), 0.5, colors.HexColor("#cbd5e1")),
                ("TOPPADDING", (0, 0), (-1, -1), 6),
                ("BOTTOMPADDING", (0, 0), (-1, -1), 6),
            ]
        )
    )
    story += [t, Spacer(1, 8 * mm), Paragraph("Website Results", h2)]

    header = ["Domain", "Title", "Code", "Status", "Para", "Head", "Links", "Time (s)", "SEO"]
    rows = [header]
    for _, r in view_df.iterrows():
        rows.append(
            [
                _pdf_text(r["Domain"], 30, escape=False),
                _pdf_text(r["Title"], 45, escape=False),
                r["Status Code"],
                r["Status"],
                r["Paragraphs"],
                r["Headings"],
                r["Links"],
                r["Response Time (s)"],
                r["SEO Score"],
            ]
        )
    table = Table(
        rows,
        repeatRows=1,
        hAlign="LEFT",
        colWidths=[48 * mm, 76 * mm, 15 * mm, 22 * mm, 15 * mm, 15 * mm, 15 * mm, 20 * mm, 15 * mm],
    )
    table.setStyle(
        TableStyle(
            [
                ("BACKGROUND", (0, 0), (-1, 0), colors.HexColor("#312e81")),
                ("TEXTCOLOR", (0, 0), (-1, 0), colors.white),
                ("FONTNAME", (0, 0), (-1, 0), "Helvetica-Bold"),
                ("FONTSIZE", (0, 0), (-1, -1), 8),
                ("ROWBACKGROUNDS", (0, 1), (-1, -1), [colors.white, colors.HexColor("#f1f5f9")]),
                ("GRID", (0, 0), (-1, -1), 0.4, colors.HexColor("#cbd5e1")),
                ("VALIGN", (0, 0), (-1, -1), "MIDDLE"),
            ]
        )
    )
    story.append(table)

    shown = set(view_df["Website"])
    detail = [r for r in results if r["Website"] in shown and (r["_heading_text"] or r["_paragraph_text"])]
    if detail:
        story += [Spacer(1, 8 * mm), Paragraph("Website Highlights", h2)]
        for r in detail:
            story.append(Paragraph(f"<b>{_pdf_text(r['Domain'], 60)}</b>", styles["Normal"]))
            for h in r["_heading_text"][:4]:
                story.append(Paragraph(f"- {_pdf_text(h, 140)}", small))
            for para in r["_paragraph_text"][:2]:
                story.append(Paragraph(f"* {_pdf_text(para, 220)}", small))
            story.append(Spacer(1, 3 * mm))

    doc.build(story)
    return buffer.getvalue()


CHART_BG = "#131c33"


def _style_chart(chart):
    return (
        chart.configure(background=CHART_BG)
        .configure_view(strokeWidth=0)
        .configure_axis(
            labelColor="#94a3b8", titleColor="#94a3b8",
            gridColor="#26334d", domainColor="#26334d", tickColor="#26334d",
        )
        .configure_legend(labelColor="#cbd5e1", titleColor="#cbd5e1")
    )


def bar_chart(df, x, y, color="#7c3aed", height=260):
    chart = (
        alt.Chart(df)
        .mark_bar(color=color, cornerRadiusTopLeft=6, cornerRadiusTopRight=6)
        .encode(
            x=alt.X(f"{x}:N", sort=None, title=None, axis=alt.Axis(labelAngle=-25)),
            y=alt.Y(f"{y}:Q", title=None),
            tooltip=[x, y],
        )
        .properties(height=height)
    )
    st.altair_chart(_style_chart(chart), use_container_width=True, theme=None)


def line_chart(df, x, y, color="#34d399", height=260):
    chart = (
        alt.Chart(df)
        .mark_line(color=color, point=alt.OverlayMarkDef(color=color, size=70), strokeWidth=3)
        .encode(
            x=alt.X(f"{x}:N", sort=None, title=None, axis=alt.Axis(labelAngle=-25)),
            y=alt.Y(f"{y}:Q", title=None),
            tooltip=[x, y],
        )
        .properties(height=height)
    )
    st.altair_chart(_style_chart(chart), use_container_width=True, theme=None)


def stacked_links_chart(df, height=260):
    long_df = df.melt(
        id_vars="Domain",
        value_vars=["Internal Links", "External Links"],
        var_name="Type",
        value_name="Count",
    )
    chart = (
        alt.Chart(long_df)
        .mark_bar()
        .encode(
            x=alt.X("Domain:N", sort=None, title=None, axis=alt.Axis(labelAngle=-25)),
            y=alt.Y("Count:Q", title=None),
            color=alt.Color(
                "Type:N",
                scale=alt.Scale(
                    domain=["Internal Links", "External Links"],
                    range=["#60a5fa", "#fbbf24"],
                ),
                legend=alt.Legend(orient="top", title=None),
            ),
            tooltip=["Domain", "Type", "Count"],
        )
        .properties(height=height)
    )
    st.altair_chart(_style_chart(chart), use_container_width=True, theme=None)


def stat_card(label: str, value, style: str = "") -> str:
    return f'<div class="card {style}"><div class="label">{label}</div><div class="value">{value}</div></div>'


# ---------------- LOGIN GATE ----------------
if "user_id" not in st.session_state:
    st.session_state.user_id = None
    st.session_state.username = ""

if st.session_state.user_id is None:
    _, mid, _ = st.columns([1, 1.4, 1])
    with mid:
        st.markdown(
            """
<div class="hero" style="text-align:center;">
    <h1>🌐 NEXUS</h1>
    <p>Web Analytics Platform — Login karke shuru karo</p>
</div>
""",
            unsafe_allow_html=True,
        )
        tab_login, tab_signup = st.tabs(["🔑 Login", "📝 Sign Up"])

        with tab_login:
            lu = st.text_input("Username", key="login_user")
            lp = st.text_input("Password", type="password", key="login_pass")
            if st.button("Login", use_container_width=True, key="login_btn"):
                uid = verify_user(lu, lp)
                if uid:
                    st.session_state.user_id = uid
                    st.session_state.username = lu.strip().lower()
                    st.session_state.results = []
                    st.rerun()
                else:
                    st.error("Username ya password galat hai.")

        with tab_signup:
            su = st.text_input("Naya Username", key="signup_user")
            sp = st.text_input("Password (min 6 characters)", type="password", key="signup_pass")
            sp2 = st.text_input("Password dobara", type="password", key="signup_pass2")
            if st.button("Account banao", use_container_width=True, key="signup_btn"):
                if sp != sp2:
                    st.error("Dono password match nahi karte.")
                else:
                    ok, msg = create_user(su, sp)
                    (st.success if ok else st.error)(msg)
    st.stop()

user_id = st.session_state.user_id


# ---------------- EXTRA DB HELPERS ----------------
def get_user_stats(user_id: int) -> dict:
    with closing(get_conn()) as conn:
        row = conn.execute(
            "SELECT COUNT(*), COALESCE(SUM(total), 0), COALESCE(SUM(paragraphs), 0), "
            "MAX(scanned_at) FROM scans WHERE user_id = ?",
            (int(user_id),),
        ).fetchone()
    return {
        "scans": row[0],
        "websites": row[1],
        "paragraphs": row[2],
        "last": row[3] or "—",
    }


def delete_scan(scan_id: int, user_id: int):
    with closing(get_conn()) as conn:
        conn.execute(
            "DELETE FROM scan_results WHERE scan_id IN "
            "(SELECT id FROM scans WHERE id = ? AND user_id = ?)",
            (int(scan_id), int(user_id)),
        )
        conn.execute(
            "DELETE FROM scans WHERE id = ? AND user_id = ?",
            (int(scan_id), int(user_id)),
        )
        conn.commit()


def hero(title: str, subtitle: str):
    st.markdown(
        f'<div class="hero"><h1>{title}</h1><p>{subtitle}</p></div>',
        unsafe_allow_html=True,
    )


def section(title: str):
    st.markdown(f'<div class="section-title">{title}</div>', unsafe_allow_html=True)


# ---------------- NAVIGATION ----------------
PAGE_HOME = "🏠 Home"
PAGE_DASH = "📊 Dashboard"
PAGE_HIST = "🕘 History"
PAGES = [PAGE_HOME, PAGE_DASH, PAGE_HIST]

if "page" not in st.session_state:
    st.session_state.page = PAGE_HOME


def go_to(page: str):
    st.session_state.page = page


def load_scan_and_open(scan_id: int):
    st.session_state.results = load_scan_results(scan_id, user_id)
    st.session_state.page = PAGE_DASH


with st.sidebar:
    st.markdown("## 🌐 NEXUS")
    st.caption(f"👤 Logged in: **{st.session_state.username}**")
    st.divider()
    st.radio("Menu", PAGES, key="page", label_visibility="collapsed")
    st.divider()
    if st.button("🚪 Logout", use_container_width=True):
        st.session_state.user_id = None
        st.session_state.username = ""
        st.session_state.results = []
        st.session_state.page = PAGE_HOME
        st.rerun()


# ======================================================
#                      HOME PAGE
# ======================================================
def page_home():
    hero(
        f"👋 Welcome, {st.session_state.username}!",
        "NEXUS Web Analytics — websites scrape karo, data analyse karo, report export karo.",
    )

    stats = get_user_stats(user_id)
    c1, c2, c3, c4 = st.columns(4)
    c1.markdown(stat_card("Total Scans", stats["scans"], "info"), unsafe_allow_html=True)
    c2.markdown(stat_card("Websites Scanned", stats["websites"], "good"), unsafe_allow_html=True)
    c3.markdown(stat_card("Paragraphs Collected", stats["paragraphs"]), unsafe_allow_html=True)
    c4.markdown(
        f'<div class="card warn"><div class="label">Last Scan</div>'
        f'<div class="value" style="font-size:1.1rem;margin-top:12px;">{stats["last"]}</div></div>',
        unsafe_allow_html=True,
    )

    section("🚀 Kaise use karein?")
    s1, s2, s3 = st.columns(3)
    s1.markdown(
        '<div class="card"><div class="label">Step 1</div>'
        '<div class="value" style="font-size:1.2rem;">🔗 URLs daalo</div>'
        '<p style="color:#94a3b8;margin-top:8px;">Dashboard page par websites ke URLs likho, har URL alag line me.</p></div>',
        unsafe_allow_html=True,
    )
    s2.markdown(
        '<div class="card"><div class="label">Step 2</div>'
        '<div class="value" style="font-size:1.2rem;">📊 Analyse karo</div>'
        '<p style="color:#94a3b8;margin-top:8px;">Search, sorting aur charts se data samjho.</p></div>',
        unsafe_allow_html=True,
    )
    s3.markdown(
        '<div class="card"><div class="label">Step 3</div>'
        '<div class="value" style="font-size:1.2rem;">⬇️ Export karo</div>'
        '<p style="color:#94a3b8;margin-top:8px;">Results CSV ya Excel me download karo. Purane scans History me milenge.</p></div>',
        unsafe_allow_html=True,
    )

    st.write("")
    b1, b2, _ = st.columns([1.4, 1.4, 3])
    b1.button("📊 Dashboard kholo", on_click=go_to, args=(PAGE_DASH,), use_container_width=True)
    b2.button("🕘 History dekho", on_click=go_to, args=(PAGE_HIST,), use_container_width=True)


# ======================================================
#                    DASHBOARD PAGE
# ======================================================
DEFAULT_URLS = "https://example.com\nhttps://httpbin.org/html\nhttps://www.python.org"


def page_dashboard():
    hero("📊 Dashboard", "Multi-website scraping, analysis aur export — ek hi jagah.")

    section("🔗 Websites Scrape Karo")
    col_a, col_b = st.columns([3, 1])
    with col_a:
        urls_text = st.text_area(
            "Har URL alag line me daalo", value=DEFAULT_URLS, height=140, key="urls_text"
        )
    with col_b:
        timeout = st.slider("Timeout (seconds)", 3, 30, 10, key="timeout")
        scan_clicked = st.button("🚀 Scrape All Websites", use_container_width=True)

    if scan_clicked:
        urls = []
        for line in urls_text.splitlines():
            u = normalize_url(line)
            if u and u not in urls:
                urls.append(u)

        if not urls:
            st.warning("Kam se kam ek URL daalo.")
        else:
            new_results = []
            progress = st.progress(0, text="Scraping shuru...")
            for i, u in enumerate(urls, start=1):
                progress.progress(i / len(urls), text=f"Scraping {i}/{len(urls)}: {u}")
                new_results.append(scrape_website(u, timeout))
            progress.empty()
            st.session_state.results = new_results
            save_scan(new_results, user_id)

    results = st.session_state.results
    if not results:
        st.info("Upar URLs daalo aur **Scrape All Websites** dabao.")
        return

    full_df = pd.DataFrame(results)
    export_cols = [c for c in full_df.columns if not c.startswith("_")]
    df = full_df[export_cols].copy()

    # ---------- STATS ----------
    total = len(df)
    success = int((df["Status"] == "Success").sum())
    failed = total - success
    c1, c2, c3, c4, c5 = st.columns(5)
    c1.markdown(stat_card("Total Websites", total, "info"), unsafe_allow_html=True)
    c2.markdown(stat_card("Successful", success, "good"), unsafe_allow_html=True)
    c3.markdown(stat_card("Failed", failed, "bad"), unsafe_allow_html=True)
    ok_df = df[df["Status"] == "Success"]
    avg_seo = round(ok_df["SEO Score"].mean()) if not ok_df.empty else 0
    seo_style = "good" if avg_seo >= 75 else ("warn" if avg_seo >= 50 else "bad")
    c4.markdown(stat_card("Avg SEO Score", f"{avg_seo}/100", seo_style), unsafe_allow_html=True)
    c5.markdown(
        stat_card("Avg Response (s)", round(df["Response Time (s)"].mean(), 2), "warn"),
        unsafe_allow_html=True,
    )

    # ---------- FILTERS ----------
    section("🔍 Search, Filter aur Sort")
    f1, f2, f3, f4 = st.columns([2, 2, 2, 2])
    search = f1.text_input("Search (domain / title)", key="f_search")
    status_filter = f2.multiselect(
        "Status", ["Success", "Failed"], default=["Success", "Failed"], key="f_status"
    )
    sort_col = f3.selectbox(
        "Sort by",
        ["SEO Score", "Paragraphs", "Status Code", "Links", "Headings", "Response Time (s)", "Size (KB)", "Domain"],
        key="f_sort",
    )
    sort_order = f4.selectbox("Order", ["Descending", "Ascending"], key="f_order")

    view = df[df["Status"].isin(status_filter)]
    if search:
        mask = view["Domain"].str.contains(search, case=False, na=False) | view[
            "Title"
        ].str.contains(search, case=False, na=False)
        view = view[mask]
    view = view.sort_values(sort_col, ascending=(sort_order == "Ascending"))

    # ---------- CHARTS ----------
    section("📈 Charts")
    if view.empty:
        st.warning("Filter ke hisaab se koi data nahi mila.")
    else:
        cdf = view.copy()
        cdf["Domain"] = cdf["Website"].str.replace(r"^https?://(www\.)?", "", regex=True)
        ch1, ch2 = st.columns(2)
        with ch1:
            st.caption("SEO Score (100 me se)")
            bar_chart(cdf, "Domain", "SEO Score", color="#34d399")
        with ch2:
            st.caption("Response time (seconds)")
            bar_chart(cdf, "Domain", "Response Time (s)", color="#fbbf24")
        ch3, ch4 = st.columns(2)
        with ch3:
            st.caption("Paragraphs per website")
            bar_chart(cdf, "Domain", "Paragraphs", color="#7c3aed")
        with ch4:
            st.caption("Internal vs External links")
            stacked_links_chart(cdf)

    # ---------- TABLE + DOWNLOADS ----------
    section("📋 Website Results")
    st.dataframe(view, use_container_width=True, hide_index=True)
    d1, d2, d3, _ = st.columns([1, 1, 1, 2])
    d1.download_button(
        "⬇️ Download CSV",
        data=view.to_csv(index=False).encode("utf-8-sig"),
        file_name="scrape_results.csv",
        mime="text/csv",
        use_container_width=True,
    )
    d2.download_button(
        "⬇️ Download Excel",
        data=to_excel(view),
        file_name="scrape_results.xlsx",
        mime="application/vnd.openxmlformats-officedocument.spreadsheetml.sheet",
        use_container_width=True,
    )
    if PDF_OK:
        d3.download_button(
            "📄 Download PDF Report",
            data=build_pdf(view, results, st.session_state.username),
            file_name="scrape_report.pdf",
            mime="application/pdf",
            use_container_width=True,
        )
    else:
        st.caption("PDF ke liye terminal me chalao:  py -m pip install reportlab")

    # ---------- DETAILS ----------
    section("🔎 Detailed Website Data")
    shown_sites = set(view["Website"])
    for r in results:
        if r["Website"] not in shown_sites:
            continue
        icon = "✅" if r["Status"] == "Success" else "❌"
        with st.expander(f"{icon} {r['Domain']} — {r['Title']}"):
            st.write(
                f"**Status Code:** {r['Status Code']}  |  "
                f"**Paragraphs:** {r['Paragraphs']}  |  "
                f"**Links:** {r['Links']} (internal {r['Internal Links']}, external {r['External Links']})  |  "
                f"**Images:** {r['Images']}  |  "
                f"**Size:** {r['Size (KB)']} KB  |  "
                f"**Time:** {r['Response Time (s)']}s"
            )
            st.markdown(f"**SEO Score: {r['SEO Score']}/100**")
            st.progress(min(max(int(r["SEO Score"]), 0), 100) / 100)
            if r["_seo_tips"]:
                st.markdown("**Sudhaar ke tips**")
                for tip in r["_seo_tips"]:
                    st.write(f"- {tip}")
            if r["_emails"]:
                st.markdown(f"**Emails mile ({len(r['_emails'])})**")
                for em in r["_emails"][:10]:
                    st.write(f"- {em}")
            elif r["Emails"]:
                st.caption(f"{r['Emails']} email mile the (list sirf taaza scan me dikhti hai).")
            if r["_heading_text"]:
                st.markdown("**Headings**")
                for h in r["_heading_text"][:8]:
                    st.write(f"- {h}")
            if r["_paragraph_text"]:
                st.markdown("**Paragraphs (pehle 5)**")
                for p in r["_paragraph_text"][:5]:
                    st.write(f"• {p}")
            else:
                st.caption("Text sirf taaza scan me dikhta hai (purane scan me nahi).")


# ======================================================
#                     HISTORY PAGE
# ======================================================
def page_history():
    hero("🕘 Scan History", "Tumhare saare purane scans — load karo, compare karo ya delete karo.")
    scans_df = load_scans(user_id)

    if scans_df.empty:
        st.info("Abhi koi scan save nahi hua. Dashboard par jaakar pehla scan chalao.")
        st.button("📊 Dashboard kholo", on_click=go_to, args=(PAGE_DASH,))
        return

    section("📈 Scans ka trend")
    trend = scans_df.sort_values("ID")[["Time", "Websites", "Paragraphs"]]
    t1, t2 = st.columns(2)
    with t1:
        st.caption("Har scan me websites")
        bar_chart(trend, "Time", "Websites", color="#60a5fa")
    with t2:
        st.caption("Har scan me paragraphs")
        line_chart(trend, "Time", "Paragraphs")

    section("📋 Saare Scans")
    st.dataframe(scans_df, use_container_width=True, hide_index=True)

    section("⚙️ Scan select karo")
    chosen_id = st.selectbox(
        "Scan chuno",
        scans_df["ID"].tolist(),
        format_func=lambda i: f"Scan #{i}  —  "
        f"{scans_df.loc[scans_df['ID'] == i, 'Time'].iloc[0]}",
    )
    b1, b2, b3, _ = st.columns([1.3, 1.3, 1.3, 2])
    b1.button(
        "📂 Dashboard me kholo",
        on_click=load_scan_and_open,
        args=(chosen_id,),
        use_container_width=True,
    )
    if b2.button("🗑️ Ye scan delete", use_container_width=True):
        delete_scan(chosen_id, user_id)
        st.rerun()
    if b3.button("⚠️ Sab delete", use_container_width=True):
        delete_all_history(user_id)
        st.session_state.results = []
        st.rerun()


# ---------------- ROUTER ----------------
current = st.session_state.page
if current == PAGE_HOME:
    page_home()
elif current == PAGE_DASH:
    page_dashboard()
else:
    page_history()