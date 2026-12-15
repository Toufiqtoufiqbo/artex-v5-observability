const AUTH_MARKER = "artex_auth";
const MOCK = process.env.NEXT_PUBLIC_MOCK === "1";

export interface CurrentUser {
  id: string;
  name: string;
  username: string;
  email: string;
  avatar: string;
  role: string;
}

const DEFAULT_USER: CurrentUser = { id: "1", name: "ARTEX", username: "artex", email: "", avatar: "", role: "operator" };

// The session token lives in an HttpOnly cookie set by the backend, so JS can
// never read or steal it. A non-sensitive marker cookie mirrors "logged in" so
// the statically exported UI can route between /login and the app shell
// without ever seeing the token.
export const auth = {
  hasSession(): boolean {
    if (MOCK) return true;
    if (typeof document === "undefined") return false;
    return document.cookie.split("; ").some((c) => c.startsWith(`${AUTH_MARKER}=`));
  },

  clearSession(): void {
    if (typeof document === "undefined") return;
    document.cookie = `${AUTH_MARKER}=; path=/; max-age=0`;
  },

  // Display-only; there is no client-readable credential to parse anymore.
  getCurrentUser(): CurrentUser | null {
    if (!auth.hasSession()) return null;
    return DEFAULT_USER;
  },
};
