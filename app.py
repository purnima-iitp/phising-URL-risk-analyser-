import streamlit as st, re
from urllib.parse import urlparse

st.set_page_config(page_title="URL Risk Analyzer", page_icon="🛡️", layout="wide")

# ---- "Database" (in-memory sample data) ----
if "users" not in st.session_state:
    st.session_state.users = {"demo": "demo123"}   # sample user
if "db" not in st.session_state:
    st.session_state.db = {}                        # username -> [scans]

# ---- Auth helpers ----
def logged_in(): return "user" in st.session_state

def register(u, p):
    if u in st.session_state.users: st.error("User already exists!")
    elif u and p: st.session_state.users[u] = p; st.success("Registered! Please login."); st.session_state.page = "Login"
    else: st.error("Fill all fields")

def login(u, p):
    if st.session_state.users.get(u) == p:
        st.session_state.user = u; st.session_state.db.setdefault(u, [])
    else: st.error("Invalid credentials")

# ---- URL Analysis ----
def analyze(url):
    url = url.strip()
    if not re.match(r"^https?://[^\s]+\.[^\s]+", url): return None, "Invalid URL format"
    u = urlparse(url.lower()); host = u.netloc; score, recs = 0, []
    checks = [
        ("http (not https)", not u.scheme == "https", 25, "Use HTTPS for secure connection"),
        ("IP address host", bool(re.match(r"^\d{1,3}(\.\d{1,3}){3}$", host)), 25, "Avoid raw IP address URLs"),
        ("Suspicious TLD", host.split(".")[-1] in ("tk","xyz","top","buzz","click","info"), 20, "This TLD is often abused"),
        ("@ symbol in URL", "@" in url, 15, "Remove '@' — it can hide the real domain"),
        ("Many hyphens", host.count("-") >= 3, 10, "Too many hyphens look suspicious"),
        ("Very long URL", len(url) > 75, 10, "Unusually long URLs can be phishing"),
        ("Suspicious words", any(w in host for w in ("login","verify","secure","account","update","bank","paypal")), 15, "Phishing keywords in domain"),
        ("Too many subdomains", host.count(".") >= 4, 10, "Excess subdomains can mask the real site"),
    ]
    for name, bad, pts, rec in checks:
        if bad: score += pts; recs.append(f"⚠️ {name}: {rec}")
    if score == 0: recs = ["✅ No suspicious patterns found"]
    level = "High" if score >= 60 else "Medium" if score >= 30 else "Low"
    return {"url": url, "score": min(score, 100), "level": level, "recs": recs}, None

# ---- UI ----
if not logged_in():
    st.title("🛡️ URL Risk Analyzer")
    tab1, tab2 = st.tabs(["Login", "Register"])
    with tab1:
        u = st.text_input("Username", key="lu"); p = st.text_input("Password", type="password", key="lp")
        if st.button("Login"): login(u, p)
    with tab2:
        u = st.text_input("Username", key="ru"); p = st.text_input("Password", type="password", key="rp")
        if st.button("Register"): register(u, p)
    st.stop()

# ---- Dashboard ----
st.title("🛡️ URL Risk Analyzer")
col1, col2 = st.columns([4, 1])
url = col1.text_input("Enter URL to analyze", placeholder="https://example.com")
if col2.button("🔍 Analyze", use_container_width=True):
    if url:
        result, err = analyze(url)
        if err: st.error(err)
        else:
            st.session_state.db[st.session_state.user].insert(0, result)
            st.toast("Analysis complete!", icon="✅")
    else: st.warning("Enter a URL")

st.divider()
if url and (result := analyze(url)[0]):
    c1, c2 = st.columns(2)
    c1.metric("Risk Score", f"{result['score']}/100")
    color = {"Low": "🟢", "Medium": "🟡", "High": "🔴"}[result["level"]]
    c2.metric("Risk Level", f"{color} {result['level']}")
    with st.expander("📋 Recommendations"):
        for r in result["recs"]: st.write(r)

st.subheader("🕘 Scan History")
history = st.session_state.db[st.session_state.user]
if history:
    for i, h in enumerate(history):
        with st.expander(f"{h['url']} — {h['score']}/100 ({h['level']})"):
            for r in h["recs"]: st.write(r)
else:
    st.info("No scans yet")

if st.sidebar.button("🚪 Logout"):
    del st.session_state.user; st.rerun()
st.sidebar.caption(f"👤 {st.session_state.user}")
