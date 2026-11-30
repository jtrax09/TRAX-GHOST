import React, { useState } from "react";
import { ArrowRight, Eye, EyeOff, Lock, ShieldAlert } from "lucide-react";
import type { AuthStatus } from "../types/osint";

interface AuthGateProps {
  status: AuthStatus;
  onAuthenticate: (passcode: string) => Promise<void>;
}

export const AuthGate: React.FC<AuthGateProps> = ({ status, onAuthenticate }) => {
  const [passcode, setPasscode] = useState("");
  const [confirmPasscode, setConfirmPasscode] = useState("");
  const [showPasscode, setShowPasscode] = useState(false);
  const [showConfirmPasscode, setShowConfirmPasscode] = useState(false);
  const [error, setError] = useState("");
  const [submitting, setSubmitting] = useState(false);

  const handleSubmit = async (e: React.FormEvent) => {
    e.preventDefault();
    setError("");
    if (passcode.length < 4) {
      setError("Passcode must be at least 4 characters.");
      return;
    }
    if (!status.claimed && passcode !== confirmPasscode) {
      setError("Passcodes do not match.");
      return;
    }
    setSubmitting(true);
    try {
      await onAuthenticate(passcode);
    } catch (err) {
      setError(err instanceof Error ? err.message : "Authentication failed.");
    } finally {
      setSubmitting(false);
    }
  };

  return (
    <div className="min-h-screen bg-[#07090B] text-[#E6EDF3] flex items-center justify-center p-6">
      <div className="w-full max-w-md bg-[#11151A] border border-[#1F2730] rounded-lg p-7">
        <div className="flex items-center justify-between mb-6">
          <div>
            <div className="text-xs font-mono tracking-widest text-[#00FF88] uppercase">
              TRAX TECHNOLOGIES
            </div>
            <h1 className="text-xl font-semibold tracking-tight text-white mt-1">
              {status.app_name} OSINT Console
            </h1>
          </div>
          <div className="w-10 h-10 rounded-md bg-[#00FF88]/10 border border-[#00FF88]/30 flex items-center justify-center text-[#00FF88]">
            <Lock className="w-5 h-5" />
          </div>
        </div>

        <p className="text-sm text-[#94A3B8] leading-relaxed mb-6">
          {status.claimed
            ? "Enter your operator passcode to unlock investigation controls, API key management, and forensic reports."
            : "First-run setup: define an operator passcode to protect this local OSINT workspace. Sessions are kept in memory only."}
        </p>

        <form onSubmit={handleSubmit} className="space-y-4">
          <div>
            <label className="block text-xs font-medium text-[#CBD5E1] uppercase tracking-wider mb-1.5">
              {status.claimed ? "Operator Passcode" : "Create Operator Passcode"}
            </label>
            <div className="relative">
              <input
                type={showPasscode ? "text" : "password"}
                autoFocus
                value={passcode}
                onChange={(e) => setPasscode(e.target.value)}
                placeholder="Minimum 4 characters"
                className="w-full bg-[#07090B] border border-[#24303D] rounded-md pl-3.5 pr-11 py-2.5 text-sm font-mono text-white placeholder-[#475569] focus:outline-none focus:border-[#00FF88]"
              />
              <button
                type="button"
                onClick={() => setShowPasscode((prev) => !prev)}
                aria-label={showPasscode ? "Hide operator passcode" : "Show operator passcode"}
                aria-pressed={showPasscode}
                title={showPasscode ? "Hide passcode" : "Show passcode"}
                className="absolute inset-y-0 right-0 flex items-center px-3 text-[#64748B] hover:text-[#00FF88] transition-colors cursor-pointer"
              >
                {showPasscode ? <EyeOff className="w-4 h-4" /> : <Eye className="w-4 h-4" />}
              </button>
            </div>
          </div>

          {!status.claimed && (
            <div>
              <label className="block text-xs font-medium text-[#CBD5E1] uppercase tracking-wider mb-1.5">
                Confirm Passcode
              </label>
              <div className="relative">
                <input
                  type={showConfirmPasscode ? "text" : "password"}
                  value={confirmPasscode}
                  onChange={(e) => setConfirmPasscode(e.target.value)}
                  placeholder="Re-enter passcode"
                  className="w-full bg-[#07090B] border border-[#24303D] rounded-md pl-3.5 pr-11 py-2.5 text-sm font-mono text-white placeholder-[#475569] focus:outline-none focus:border-[#00FF88]"
                />
                <button
                  type="button"
                  onClick={() => setShowConfirmPasscode((prev) => !prev)}
                  aria-label={
                    showConfirmPasscode ? "Hide confirm passcode" : "Show confirm passcode"
                  }
                  aria-pressed={showConfirmPasscode}
                  title={showConfirmPasscode ? "Hide passcode" : "Show passcode"}
                  className="absolute inset-y-0 right-0 flex items-center px-3 text-[#64748B] hover:text-[#00FF88] transition-colors cursor-pointer"
                >
                  {showConfirmPasscode ? (
                    <EyeOff className="w-4 h-4" />
                  ) : (
                    <Eye className="w-4 h-4" />
                  )}
                </button>
              </div>
            </div>
          )}

          {error && (
            <div className="flex items-start gap-2 bg-[#EF4444]/10 border border-[#EF4444]/30 rounded-md px-3 py-2 text-xs text-[#FCA5A5]">
              <ShieldAlert className="w-4 h-4 shrink-0 mt-0.5 text-[#EF4444]" />
              <span>{error}</span>
            </div>
          )}

          <button
            type="submit"
            disabled={submitting}
            className="w-full flex items-center justify-center gap-2 bg-[#00FF88] hover:bg-[#19FF96] disabled:opacity-50 text-[#05080A] font-semibold text-sm py-2.5 px-4 rounded-md transition-colors cursor-pointer"
          >
            <span>{submitting ? "Verifying..." : status.claimed ? "Unlock Workspace" : "Claim & Unlock"}</span>
            <ArrowRight className="w-4 h-4" />
          </button>
        </form>

        <div className="mt-6 pt-4 border-t border-[#1F2730] text-[11px] text-[#64748B] flex items-center justify-between font-mono">
          <span>SCRYPT AUTH + IN-MEMORY SESSION</span>
          <span>v{status.version}</span>
        </div>
      </div>
    </div>
  );
};
