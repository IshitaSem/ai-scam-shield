import { useMemo, useState, type ReactNode } from "react";
import shieldHero from "./assets/ai-shield-hero.jpg";

type View = "overview" | "message" | "website" | "email" | "history" | "safety";

const navItems: { id: View; label: string; icon: string }[] = [
  { id: "overview", label: "Overview", icon: "grid" },
  { id: "message", label: "Message scanner", icon: "message" },
  { id: "website", label: "Website scanner", icon: "globe" },
  { id: "email", label: "Email analyzer", icon: "mail" },
  { id: "history", label: "Scan history", icon: "clock" },
  { id: "safety", label: "Safety centre", icon: "book" },
];

const history = [
  { source: "accounts-verify-secure.net", type: "Website", risk: "Critical", score: 94, time: "2 min ago" },
  { source: "Your parcel is waiting...", type: "Message", risk: "Suspicious", score: 68, time: "Yesterday" },
  { source: "billing@netflix-support.co", type: "Email", risk: "Critical", score: 91, time: "Yesterday" },
  { source: "https://www.nhs.uk", type: "Website", risk: "Safe", score: 4, time: "12 Jun" },
  { source: "Meeting reminder – Tuesday", type: "Email", risk: "Safe", score: 7, time: "11 Jun" },
];

const safetyArticles = [
  { tag: "Phishing", title: "How to spot an urgent payment scam", read: "4 min read", icon: "card", color: "violet" },
  { tag: "Quick guide", title: "Five checks before you click a link", read: "3 min read", icon: "link", color: "blue" },
  { tag: "AI scams", title: "Protect yourself from voice cloning", read: "6 min read", icon: "wave", color: "amber" },
];

function Icon({ name, size = 20 }: { name: string; size?: number }) {
  const paths: Record<string, ReactNode> = {
    grid: <><rect x="3" y="3" width="7" height="7" rx="2"/><rect x="14" y="3" width="7" height="7" rx="2"/><rect x="3" y="14" width="7" height="7" rx="2"/><rect x="14" y="14" width="7" height="7" rx="2"/></>,
    message: <><path d="M21 15a4 4 0 0 1-4 4H8l-5 3V7a4 4 0 0 1 4-4h10a4 4 0 0 1 4 4z"/><path d="M8 9h8M8 13h5"/></>,
    globe: <><circle cx="12" cy="12" r="9"/><path d="M3 12h18M12 3a14 14 0 0 1 0 18M12 3a14 14 0 0 0 0 18"/></>,
    mail: <><rect x="3" y="5" width="18" height="14" rx="3"/><path d="m4 7 8 6 8-6"/></>,
    clock: <><circle cx="12" cy="12" r="9"/><path d="M12 7v5l3 2"/></>,
    book: <><path d="M4 5a3 3 0 0 1 3-3h5v18H7a3 3 0 0 0-3 2zM20 5a3 3 0 0 0-3-3h-5v18h5a3 3 0 0 1 3 2z"/></>,
    bell: <><path d="M18 8a6 6 0 0 0-12 0c0 7-3 7-3 9h18c0-2-3-2-3-9M10 21h4"/></>,
    arrow: <path d="m9 18 6-6-6-6"/>,
    spark: <><path d="m12 3 1.2 3.8L17 8l-3.8 1.2L12 13l-1.2-3.8L7 8l3.8-1.2z"/><path d="m19 14 .7 2.3L22 17l-2.3.7L19 20l-.7-2.3L16 17l2.3-.7z"/></>,
    shield: <><path d="M12 2 4 5v6c0 5.3 3.4 9.4 8 11 4.6-1.6 8-5.7 8-11V5z"/><path d="m8.5 12 2.2 2.2 4.8-5"/></>,
    upload: <><path d="M12 16V4m0 0L7 9m5-5 5 5"/><path d="M5 14v5h14v-5"/></>,
    check: <path d="m5 12 4 4L19 6"/>,
    alert: <><path d="M12 3 2.5 20h19z"/><path d="M12 9v4m0 3v.1"/></>,
    external: <><path d="M14 4h6v6M20 4l-9 9"/><path d="M18 13v6H5V6h6"/></>,
    search: <><circle cx="10.5" cy="10.5" r="6.5"/><path d="m15.5 15.5 5 5"/></>,
    menu: <path d="M4 7h16M4 12h16M4 17h16"/>,
    x: <path d="m6 6 12 12M18 6 6 18"/>,
    card: <><rect x="3" y="5" width="18" height="14" rx="2"/><path d="M3 10h18M7 15h3"/></>,
    link: <><path d="m9 15-1.5 1.5a3.5 3.5 0 0 1-5-5L6 8a3.5 3.5 0 0 1 5 0"/><path d="m15 9 1.5-1.5a3.5 3.5 0 0 1 5 5L18 16a3.5 3.5 0 0 1-5 0"/><path d="m8 12 8 0"/></>,
    wave: <path d="M3 12h2m2-5v10m3-14v18m3-15v12m3-9v6m3-4v2"/>,
    chevron: <path d="m8 10 4 4 4-4"/>,
  };
  return <svg width={size} height={size} viewBox="0 0 24 24" fill="none" stroke="currentColor" strokeWidth="1.8" strokeLinecap="round" strokeLinejoin="round" aria-hidden="true">{paths[name]}</svg>;
}

function Logo() {
  return (
    <div className="logo-wrap">
      <div className="logo-mark"><Icon name="shield" size={24} /></div>
      <div><div className="logo-name">AI Scam Shield</div><div className="logo-sub">PERSONAL CYBER DEFENCE</div></div>
    </div>
  );
}

function Sidebar({ active, onChange, open, close }: { active: View; onChange: (v: View) => void; open: boolean; close: () => void }) {
  return (
    <>
      {open && <button className="sidebar-scrim" onClick={close} aria-label="Close menu" />}
      <aside className={`sidebar ${open ? "sidebar-open" : ""}`}>
        <div className="side-head"><Logo/><button className="mobile-close" onClick={close}><Icon name="x"/></button></div>
        <div className="side-label">WORKSPACE</div>
        <nav>
          {navItems.map((item) => (
            <button key={item.id} className={`nav-item ${active === item.id ? "active" : ""}`} onClick={() => { onChange(item.id); close(); }}>
              <Icon name={item.icon} /><span>{item.label}</span>{item.id === "history" && <b>5</b>}
            </button>
          ))}
        </nav>
        <div className="sidebar-bottom">
          <div className="pro-card">
            <span><Icon name="spark" size={16}/> Shield Plus</span>
            <h4>Stay protected everywhere</h4>
            <p>Unlock real-time browser and inbox protection.</p>
            <button>Explore Plus <Icon name="arrow" size={15}/></button>
          </div>
          <button className="profile">
            <span className="avatar">AM</span><span><strong>Alex Morgan</strong><small>Free protection</small></span><Icon name="chevron" size={16}/>
          </button>
        </div>
      </aside>
    </>
  );
}

function Header({ title, openMenu }: { title: string; openMenu: () => void }) {
  return (
    <header className="topbar">
      <button className="menu-button" onClick={openMenu}><Icon name="menu"/></button>
      <div><h1>{title}</h1><p>Your AI-powered layer of protection</p></div>
      <div className="top-actions">
        <span className="status"><i/> Protection active</span>
        <button className="icon-button"><Icon name="bell"/></button>
        <span className="top-avatar">AM</span>
      </div>
    </header>
  );
}

function Scanner({ onResult }: { onResult: (score: number) => void }) {
  const [mode, setMode] = useState<"message" | "website" | "email">("message");
  const [value, setValue] = useState("");
  const placeholders = {
    message: "Paste a suspicious text message, social media DM or chat here...",
    website: "Enter a website address, e.g. https://example.com",
    email: "Paste the full email content, including the subject and sender...",
  };
  const scan = () => onResult(value.trim() ? 87 : 0);
  return (
    <section className="scanner-card">
      <div className="scanner-head">
        <div><span className="eyebrow"><Icon name="spark" size={15}/> AI THREAT ANALYSIS</span><h2>Check something suspicious</h2><p>Our AI checks for scam patterns, deceptive language and known threats.</p></div>
        <span className="private-badge"><Icon name="shield" size={15}/> Private & encrypted</span>
      </div>
      <div className="scan-tabs">
        {(["message", "website", "email"] as const).map((item) => <button key={item} onClick={() => setMode(item)} className={mode === item ? "active" : ""}><Icon name={item === "message" ? "message" : item === "website" ? "globe" : "mail"} size={18}/>{item === "message" ? "Message" : item === "website" ? "Website / URL" : "Email"}</button>)}
      </div>
      <div className={`input-shell ${mode === "website" ? "url-shell" : ""}`}>
        {mode === "website" && <span className="url-icon"><Icon name="globe" size={18}/></span>}
        {mode === "website" ? (
          <input value={value} onChange={(e) => setValue(e.target.value)} placeholder={placeholders[mode]} />
        ) : (
          <textarea value={value} onChange={(e) => setValue(e.target.value)} placeholder={placeholders[mode]} maxLength={5000}/>
        )}
        <div className="input-foot">
          <span>{value.length.toLocaleString()} / 5,000</span>
          <span>Don’t include passwords or sensitive personal information.</span>
        </div>
      </div>
      <button className="primary-button" onClick={scan}><Icon name="spark" size={18}/> Analyze for threats</button>
    </section>
  );
}

function RiskPanel({ score, clear }: { score: number; clear: () => void }) {
  return (
    <section className="result-card">
      <div className="result-top">
        <div className="risk-ring" style={{ "--risk": `${score * 3.6}deg` } as React.CSSProperties}><div><strong>{score}</strong><small>/ 100</small></div></div>
        <div className="risk-summary"><span className="risk-pill"><Icon name="alert" size={14}/> HIGH RISK</span><h2>This appears to be a phishing attempt</h2><p>The content uses urgency, a suspicious link, and requests personal account details.</p></div>
        <button className="result-close" onClick={clear}><Icon name="x" size={18}/></button>
      </div>
      <div className="signals">
        <h3>Warning signs detected</h3>
        <div className="signal-grid">
          <div><span className="signal-icon"><Icon name="clock"/></span><p><strong>Urgent language</strong><small>Pressures you to act immediately</small></p></div>
          <div><span className="signal-icon"><Icon name="link"/></span><p><strong>Misleading link</strong><small>Domain does not match the sender</small></p></div>
          <div><span className="signal-icon"><Icon name="card"/></span><p><strong>Details requested</strong><small>Asks for sensitive account information</small></p></div>
        </div>
      </div>
      <div className="recommendation"><span><Icon name="shield"/></span><div><h3>What you should do</h3><p>Do not click the link or reply. Delete this message and contact the organization through its official website if you’re concerned.</p></div></div>
    </section>
  );
}

function StatCard({ icon, value, label, meta, tone }: { icon: string; value: string; label: string; meta: string; tone: string }) {
  return <div className="stat-card"><span className={`stat-icon ${tone}`}><Icon name={icon}/></span><div><p>{label}</p><strong>{value}</strong><small>{meta}</small></div></div>;
}

function HistoryList({ full = false }: { full?: boolean }) {
  const rows = full ? history : history.slice(0, 4);
  return (
    <div className="history-list">
      {rows.map((item, i) => <div className="history-row" key={item.source + i}>
        <span className={`type-icon ${item.type.toLowerCase()}`}><Icon name={item.type === "Website" ? "globe" : item.type === "Message" ? "message" : "mail"} size={18}/></span>
        <div className="history-source"><strong>{item.source}</strong><small>{item.type} · {item.time}</small></div>
        <span className={`risk-tag ${item.risk.toLowerCase()}`}><i/>{item.risk}</span>
        <span className="score">{item.score}<small>/100</small></span>
        <button><Icon name="arrow" size={17}/></button>
      </div>)}
    </div>
  );
}

function Overview({ showResult, setShowResult, go }: { showResult: number; setShowResult: (n: number) => void; go: (v: View) => void }) {
  return (
    <>
      <section className="welcome">
        <div className="hero-copy">
          <span className="hero-kicker"><i /> AI DEFENCE NETWORK · ONLINE</span>
          <h2>Know what’s real.<br/><em>Before you act.</em></h2>
          <p>Instant intelligence for suspicious messages, links, and emails—built to make digital safety feel simple.</p>
          <div className="hero-actions">
            <button onClick={() => go("message")}><Icon name="spark" size={16}/> Start a smart scan</button>
            <span><b>12.4M</b><small>threats identified</small></span>
          </div>
        </div>
        <div className="hero-visual">
          <img src={shieldHero} alt="Translucent AI shield protected by security rings"/>
          <span className="hero-float float-top"><i/> Live protection</span>
          <span className="hero-float float-bottom"><Icon name="spark" size={13}/> AI confidence <b>99.8%</b></span>
        </div>
      </section>
      <div className="stats-grid">
        <StatCard icon="search" label="Total scans" value="24" meta="+6 this week" tone="blue"/>
        <StatCard icon="alert" label="Threats blocked" value="7" meta="29% of scans" tone="red"/>
        <StatCard icon="shield" label="Protection score" value="92%" meta="Excellent" tone="green"/>
      </div>
      {showResult > 0 ? <RiskPanel score={showResult} clear={() => setShowResult(0)}/> : <Scanner onResult={setShowResult}/>}
      <div className="content-grid">
        <section className="panel recent">
          <div className="panel-head"><div><h3>Recent scans</h3><p>Your latest security checks</p></div><button onClick={() => go("history")}>View all <Icon name="arrow" size={16}/></button></div>
          <HistoryList/>
        </section>
        <section className="panel tip-panel">
          <span className="tip-label">WEEKLY SAFETY TIP</span>
          <div className="tip-art"><span className="tip-phone"><Icon name="message" size={30}/><i>!</i></span><span className="tip-lock"><Icon name="shield" size={22}/></span></div>
          <h3>Pause before you act</h3>
          <p>Scammers create urgency to stop you thinking clearly. Take a moment and verify the request independently.</p>
          <button onClick={() => go("safety")}>Visit Safety Centre <Icon name="arrow" size={16}/></button>
        </section>
      </div>
    </>
  );
}

function DedicatedScanner({ type }: { type: "message" | "website" | "email" }) {
  const [value, setValue] = useState("");
  const [result, setResult] = useState(0);
  const copy = {
    message: ["Message Scanner", "Check texts, DMs and chat messages for manipulation or fraud.", "Paste the suspicious message here...", "Analyze message"],
    website: ["Website & URL Scanner", "Inspect a link before you visit it. We check reputation, redirects and impersonation.", "https://suspicious-website.com", "Scan website"],
    email: ["Email Analyzer", "Uncover spoofed senders, dangerous links and social-engineering tactics.", "Paste the email subject, sender and full message here...", "Analyze email"],
  }[type];
  if (result) return <RiskPanel score={result} clear={() => setResult(0)}/>;
  return (
    <section className="dedicated">
      <div className="dedicated-intro"><span className={`large-icon ${type}`}><Icon name={type === "message" ? "message" : type === "website" ? "globe" : "mail"} size={28}/></span><h2>{copy[0]}</h2><p>{copy[1]}</p></div>
      <div className="dedicated-card">
        <label>{type === "website" ? "Website address" : `${type[0].toUpperCase() + type.slice(1)} content`}</label>
        {type === "website" ? <input value={value} onChange={e => setValue(e.target.value)} placeholder={copy[2]}/> : <textarea value={value} onChange={e => setValue(e.target.value)} placeholder={copy[2]}/>}
        <div className="dedicated-foot"><span><Icon name="shield" size={15}/> Your content is encrypted and never stored</span><button onClick={() => setResult(87)}><Icon name="spark" size={17}/>{copy[3]}</button></div>
      </div>
      <div className="checks"><h3>What Shield checks</h3><div><span><Icon name="check"/>Manipulative language</span><span><Icon name="check"/>Known malicious links</span><span><Icon name="check"/>Sender impersonation</span><span><Icon name="check"/>Requests for sensitive data</span></div></div>
    </section>
  );
}

function HistoryPage() {
  return <section className="page-panel"><div className="page-title"><div><h2>Your scan history</h2><p>Review the content you’ve checked and the threats we found.</p></div><button className="secondary-button"><Icon name="upload" size={17}/> Export report</button></div><div className="history-tools"><div><Icon name="search" size={18}/><input placeholder="Search scans..."/></div><button>All scan types <Icon name="chevron" size={15}/></button><button>All results <Icon name="chevron" size={15}/></button></div><HistoryList full/></section>;
}

function SafetyPage() {
  return <><section className="safety-hero"><span className="eyebrow">SCAM AWARENESS</span><h2>Knowledge is your strongest shield.</h2><p>Simple, practical guidance to help you recognize online scams and protect the people you care about.</p><div className="safety-search"><Icon name="search"/><input placeholder="Search safety topics..."/></div></section><div className="article-grid">{safetyArticles.map(a => <article key={a.title}><div className={`article-art ${a.color}`}><span><Icon name={a.icon} size={34}/></span></div><div><span>{a.tag}</span><h3>{a.title}</h3><p>{a.read}</p><button>Read guide <Icon name="arrow" size={15}/></button></div></article>)}</div><section className="emergency"><span><Icon name="alert"/></span><div><h3>Think you’ve already been scammed?</h3><p>Act quickly. Follow our step-by-step response guide to limit the damage.</p></div><button>Get immediate help <Icon name="external" size={16}/></button></section></>;
}

export default function App() {
  const [view, setView] = useState<View>("overview");
  const [mobileOpen, setMobileOpen] = useState(false);
  const [result, setResult] = useState(0);
  const title = useMemo(() => navItems.find(n => n.id === view)?.label || "Overview", [view]);
  return (
    <div className="app-shell">
      <Sidebar active={view} onChange={setView} open={mobileOpen} close={() => setMobileOpen(false)}/>
      <main className="main">
        <Header title={title} openMenu={() => setMobileOpen(true)}/>
        <div className="main-content">
          {view === "overview" && <Overview showResult={result} setShowResult={setResult} go={setView}/>}
          {view === "message" && <DedicatedScanner type="message"/>}
          {view === "website" && <DedicatedScanner type="website"/>}
          {view === "email" && <DedicatedScanner type="email"/>}
          {view === "history" && <HistoryPage/>}
          {view === "safety" && <SafetyPage/>}
        </div>
      </main>
    </div>
  );
}
