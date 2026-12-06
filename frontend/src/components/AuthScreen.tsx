import { useState, type FormEvent } from "react";
import shieldHero from "@/assets/ai-shield-hero.jpg";
import { useAuth } from "@/context/AuthContext";
import { getFriendlyErrorMessage } from "@/services/api";
import { Icon } from "./Icon";

function validateClientPassword(pw: string): string | null {
  if (pw.length < 8) return "Password must be at least 8 characters.";
  if (!/[A-Z]/.test(pw)) return "Include at least one uppercase letter.";
  if (!/[a-z]/.test(pw)) return "Include at least one lowercase letter.";
  if (!/\d/.test(pw)) return "Include at least one number.";
  if (!/[^A-Za-z0-9\s]/.test(pw)) return "Include at least one special character.";
  return null;
}

export function AuthScreen({
  initialNotice,
}: {
  initialNotice?: string | null;
}) {
  const { login, register, enterDemoMode, clearSessionNotice } = useAuth();
  const [tab, setTab] = useState<"login" | "register">("login");

  const [fullName, setFullName] = useState("");
  const [email, setEmail] = useState("");
  const [password, setPassword] = useState("");
  const [confirmPassword, setConfirmPassword] = useState("");
  const [showPassword, setShowPassword] = useState(false);
  const [showConfirm, setShowConfirm] = useState(false);

  const [submitting, setSubmitting] = useState(false);
  const [demoLoading, setDemoLoading] = useState(false);
  const [error, setError] = useState<string | null>(null);

  const switchTab = (next: "login" | "register") => {
    if (submitting || demoLoading) return;
    setTab(next);
    setError(null);
    clearSessionNotice();
  };

  const handleSubmit = async (e: FormEvent) => {
    e.preventDefault();
    if (submitting || demoLoading) return;
    setError(null);
    clearSessionNotice();

    const cleanEmail = email.trim();
    if (!cleanEmail || !cleanEmail.includes("@")) {
      setError("Please enter a valid email address.");
      return;
    }

    if (tab === "login") {
      if (!password) {
        setError("Please enter your password.");
        return;
      }
      setSubmitting(true);
      try {
        await login({ email: cleanEmail, password });
      } catch (err) {
        setError(getFriendlyErrorMessage(err));
      } finally {
        setSubmitting(false);
      }
      return;
    }

    // Registration validation
    const cleanName = fullName.trim();
    if (cleanName.length < 2) {
      setError("Full name must be at least 2 characters.");
      return;
    }
    const pwErr = validateClientPassword(password);
    if (pwErr) {
      setError(pwErr);
      return;
    }
    if (password !== confirmPassword) {
      setError("Passwords do not match.");
      return;
    }

    setSubmitting(true);
    try {
      await register({ fullName: cleanName, email: cleanEmail, password });
    } catch (err) {
      setError(getFriendlyErrorMessage(err));
    } finally {
      setSubmitting(false);
    }
  };

  const handleDemo = async () => {
    if (submitting || demoLoading) return;
    setError(null);
    clearSessionNotice();
    setDemoLoading(true);
    try {
      await enterDemoMode();
    } catch (err) {
      setError(getFriendlyErrorMessage(err));
    } finally {
      setDemoLoading(false);
    }
  };

  return (
    <div className="auth-shell">
      <div className="auth-layout">
        <section className="auth-brand-panel">
          <div className="logo-wrap auth-logo">
            <div className="logo-mark">
              <Icon name="shield" size={24} />
            </div>
            <div>
              <div className="logo-name">AI Scam Shield</div>
              <div className="logo-sub">PERSONAL CYBER DEFENCE</div>
            </div>
          </div>

          <span className="hero-kicker">
            <i /> MULTI-USER PROTECTED WORKSPACE
          </span>
          <h1>
            Know what’s real.
            <br />
            <em>Before you act.</em>
          </h1>
          <p>
            Analyze suspicious messages, links, and emails with private per-user
            history, redacted previews, and hybrid AI + rule-based detection.
          </p>

          <div className="auth-hero-art">
            <img
              src={shieldHero}
              alt="Translucent AI shield protected by security rings"
            />
          </div>
        </section>

        <section className="auth-card-panel">
          <div className="scanner-card auth-card">
            <div className="scanner-head">
              <div>
                <span className="eyebrow">
                  <Icon name="shield" size={14} /> SECURE ACCESS
                </span>
                <h2>
                  {tab === "login"
                    ? "Sign in to your shield"
                    : "Create your account"}
                </h2>
                <p>
                  {tab === "login"
                    ? "Access your isolated scans, alerts, and privacy settings."
                    : "Your scan history and settings stay strictly isolated to your account."}
                </p>
              </div>
            </div>

            <div className="scan-tabs auth-tabs" role="tablist">
              <button
                type="button"
                role="tab"
                aria-selected={tab === "login"}
                className={tab === "login" ? "active" : ""}
                onClick={() => switchTab("login")}
              >
                Sign in
              </button>
              <button
                type="button"
                role="tab"
                aria-selected={tab === "register"}
                className={tab === "register" ? "active" : ""}
                onClick={() => switchTab("register")}
              >
                Create account
              </button>
            </div>

            {initialNotice && !error && (
              <div className="inline-alert warn" role="status">
                <Icon name="info" size={15} />
                <span>{initialNotice}</span>
              </div>
            )}

            <form className="auth-form" onSubmit={(e) => void handleSubmit(e)} noValidate>
              {tab === "register" && (
                <div className="auth-field">
                  <label htmlFor="auth-fullname">Full name</label>
                  <input
                    id="auth-fullname"
                    type="text"
                    autoComplete="name"
                    value={fullName}
                    onChange={(e) => setFullName(e.target.value)}
                    placeholder="e.g. Priya Sharma"
                    maxLength={120}
                    disabled={submitting || demoLoading}
                  />
                </div>
              )}

              <div className="auth-field">
                <label htmlFor="auth-email">Email address</label>
                <input
                  id="auth-email"
                  type="email"
                  autoComplete="email"
                  value={email}
                  onChange={(e) => setEmail(e.target.value)}
                  placeholder="you@example.com"
                  maxLength={255}
                  disabled={submitting || demoLoading}
                />
              </div>

              <div className="auth-field">
                <label htmlFor="auth-password">Password</label>
                <div className="password-wrap">
                  <input
                    id="auth-password"
                    type={showPassword ? "text" : "password"}
                    autoComplete={tab === "login" ? "current-password" : "new-password"}
                    value={password}
                    onChange={(e) => setPassword(e.target.value)}
                    placeholder={
                      tab === "login"
                        ? "Enter your password"
                        : "8+ chars, upper, lower, number, symbol"
                    }
                    maxLength={128}
                    disabled={submitting || demoLoading}
                  />
                  <button
                    type="button"
                    className="pw-toggle"
                    onClick={() => setShowPassword((v) => !v)}
                    aria-label={showPassword ? "Hide password" : "Show password"}
                  >
                    <Icon name={showPassword ? "eyeOff" : "eye"} size={16} />
                  </button>
                </div>
              </div>

              {tab === "register" && (
                <div className="auth-field">
                  <label htmlFor="auth-confirm">Confirm password</label>
                  <div className="password-wrap">
                    <input
                      id="auth-confirm"
                      type={showConfirm ? "text" : "password"}
                      autoComplete="new-password"
                      value={confirmPassword}
                      onChange={(e) => setConfirmPassword(e.target.value)}
                      placeholder="Re-enter your password"
                      maxLength={128}
                      disabled={submitting || demoLoading}
                    />
                    <button
                      type="button"
                      className="pw-toggle"
                      onClick={() => setShowConfirm((v) => !v)}
                      aria-label={
                        showConfirm ? "Hide confirmation password" : "Show confirmation password"
                      }
                    >
                      <Icon name={showConfirm ? "eyeOff" : "eye"} size={16} />
                    </button>
                  </div>
                </div>
              )}

              {error && (
                <div className="inline-alert error" role="alert">
                  <Icon name="alert" size={15} />
                  <span>{error}</span>
                </div>
              )}

              <button
                type="submit"
                className="primary-button auth-submit"
                disabled={submitting || demoLoading}
              >
                <Icon
                  name={submitting ? "loader" : "shield"}
                  size={17}
                  className={submitting ? "spin" : undefined}
                />
                {submitting
                  ? tab === "login"
                    ? "Signing in..."
                    : "Creating account..."
                  : tab === "login"
                    ? "Sign in"
                    : "Create account"}
              </button>
            </form>

            <div className="auth-divider">
              <span>or explore without registering</span>
            </div>

            <button
              type="button"
              className="secondary-button demo-entry-btn"
              onClick={() => void handleDemo()}
              disabled={submitting || demoLoading}
            >
              <Icon
                name={demoLoading ? "loader" : "spark"}
                size={16}
                className={demoLoading ? "spin" : undefined}
              />
              {demoLoading
                ? "Starting demo session..."
                : "Continue in Demo Mode (Alex Morgan)"}
            </button>
            <p className="auth-demo-note">
              Demo Mode opens an isolated sample workspace separate from real user accounts.
            </p>
          </div>
        </section>
      </div>
    </div>
  );
}
