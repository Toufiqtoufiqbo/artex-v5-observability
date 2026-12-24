"use client";

import { useEffect, useState } from "react";

import { api } from "@/lib/api";
import { auth, type CurrentUser } from "@/lib/auth";

const FALLBACK: CurrentUser = { id: "1", name: "ARTEX", username: "ARTEX", email: "", avatar: "", role: "operator" };

// Resolves the signed-in account from /api/auth/me. The readable auth marker
// cookie is not proof of a real session — the server decides.
export function useCurrentUser(): CurrentUser {
  const [user, setUser] = useState<CurrentUser>(FALLBACK);

  useEffect(() => {
    if (!auth.hasSession()) return;
    let alive = true;
    api
      .me()
      .then((me) => {
        if (!alive) return;
        setUser({
          id: me.username,
          name: me.display_name || me.username,
          username: me.username,
          email: "",
          avatar: "",
          role: me.role,
        });
      })
      .catch(() => {
        /* keep the fallback when /me is unavailable */
      });
    return () => {
      alive = false;
    };
  }, []);

  return user;
}
