import { useState } from "react";
import { PageHeader } from "../components/AppLayout.jsx";
import { API_BASE } from "../services/api.js";

export default function SettingsPage({ theme, setTheme, username, onChangePassword, onLogout }) {
  const [passwordError, setPasswordError] = useState("");
  const [savingPassword, setSavingPassword] = useState(false);

  async function submitPasswordChange(event) {
    event.preventDefault();
    const form = new FormData(event.currentTarget);
    const newPassword = form.get("new_password");
    if (newPassword !== form.get("confirm_password")) {
      setPasswordError("The new passwords do not match.");
      return;
    }

    setPasswordError("");
    setSavingPassword(true);
    try {
      await onChangePassword(form.get("current_password"), newPassword);
    } catch (error) {
      setPasswordError(error.message);
      setSavingPassword(false);
    }
  }

  return (
    <>
      <PageHeader
        eyebrow="WORKSPACE PREFERENCES"
        title="Settings"
        description="Manage your account security, display preferences, and API connection."
      />
      <div className="settings-grid">
        <section className="panel settings-card">
          <div className="panel-heading"><div><h2>Appearance</h2><p>Your theme preference is stored in this browser.</p></div></div>
          <div className="theme-choice-row">
            <div><strong>Color theme</strong><p className="muted">Choose the display mode for this workspace.</p></div>
            <div className="theme-choice" role="group" aria-label="Color theme">
              <button type="button" className={theme === "dark" ? "selected" : ""} aria-pressed={theme === "dark"} onClick={() => setTheme("dark")}>Dark</button>
              <button type="button" className={theme === "light" ? "selected" : ""} aria-pressed={theme === "light"} onClick={() => setTheme("light")}>Light</button>
            </div>
          </div>
        </section>
        <section className="panel settings-card">
          <div className="panel-heading"><div><h2>Account security</h2><p>Change your administrator password.</p></div></div>
          <form className="settings-password-form" onSubmit={submitPasswordChange}>
            <label>Current password<input name="current_password" type="password" autoComplete="current-password" required maxLength={256} /></label>
            <label>New password<input name="new_password" type="password" autoComplete="new-password" required minLength={12} maxLength={256} /></label>
            <label>Confirm new password<input name="confirm_password" type="password" autoComplete="new-password" required minLength={12} maxLength={256} /></label>
            {passwordError && <div className="alert error-alert" role="alert">{passwordError}</div>}
            <p className="fine-print">Use at least 12 characters. Changing your password signs out this browser; other sessions can remain valid until their tokens expire.</p>
            <button className="button primary" disabled={savingPassword}>{savingPassword ? "Updating password…" : "Change password"}</button>
          </form>
        </section>
        <section className="panel settings-card">
          <div className="panel-heading"><div><h2>Session and API</h2><p>Connection details for the current admin session.</p></div></div>
          <dl className="settings-details">
            <div><dt>Signed in as</dt><dd>{username || "Administrator"}</dd></div>
            <div><dt>API endpoint</dt><dd>{API_BASE}</dd></div>
            <div><dt>Authentication</dt><dd>Short-lived bearer token in this tab session</dd></div>
          </dl>
          <p className="fine-print">The access token is not displayed on this page.</p>
          <button className="button secondary settings-sign-out" type="button" onClick={onLogout}>Sign out</button>
        </section>
      </div>
    </>
  );
}
