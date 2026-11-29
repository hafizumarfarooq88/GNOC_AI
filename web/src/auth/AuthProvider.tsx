import {
  createContext,
  useCallback,
  useContext,
  useEffect,
  useMemo,
  useRef,
  useState,
  type ReactNode,
} from "react";
import { useQuery, useQueryClient } from "@tanstack/react-query";
import type { User, UserManager } from "oidc-client-ts";
import { createGaiApiClient, type MeResponse } from "@/api/client";
import { getApiBaseUrl, loadRuntimeConfig, type PortalRuntimeConfig } from "./config";

export type AuthStatus = "loading" | "unauthenticated" | "authenticated" | "error";

interface AuthContextValue {
  status: AuthStatus;
  config: PortalRuntimeConfig | null;
  me: MeResponse | null;
  errorMessage: string | null;
  signIn: () => Promise<void>;
  signOut: () => Promise<void>;
  requestStepUp: () => Promise<void>;
  refreshProfile: () => Promise<void>;
  apiClient: ReturnType<typeof createGaiApiClient> | null;
}

const AuthContext = createContext<AuthContextValue | null>(null);

export function AuthProvider({ children }: { children: ReactNode }) {
  const queryClient = useQueryClient();
  const [config, setConfig] = useState<PortalRuntimeConfig | null>(null);
  const [user, setUser] = useState<User | null>(null);
  const [bootError, setBootError] = useState<string | null>(null);
  const [booting, setBooting] = useState(() => window.location.pathname === "/auth/callback");
  const managerRef = useRef<UserManager | null>(null);
  const managerReadyRef = useRef<Promise<UserManager> | null>(null);
  const tokenRef = useRef<string | null>(null);

  useEffect(() => {
    tokenRef.current = user && !user.expired ? user.access_token : null;
  }, [user]);

  useEffect(() => {
    let cancelled = false;

    const readyPromise = (async () => {
      const [runtimeCfg, { createOidcUserManager }] = await Promise.all([
        loadRuntimeConfig(),
        import("./oidc"),
      ]);
      if (!cancelled) {
        setConfig(runtimeCfg);
      }
      const mgr = createOidcUserManager(runtimeCfg);
      managerRef.current = mgr;

      const onUserLoaded = (loaded: User) => {
        tokenRef.current = loaded.access_token;
        setUser(loaded);
        setBootError(null);
      };
      const onUserUnloaded = () => {
        tokenRef.current = null;
        setUser(null);
        queryClient.clear();
      };
      const onSilentRenewError = () => {
        tokenRef.current = null;
        setUser(null);
        queryClient.clear();
      };

      mgr.events.addUserLoaded(onUserLoaded);
      mgr.events.addUserUnloaded(onUserUnloaded);
      mgr.events.addSilentRenewError(onSilentRenewError);
      mgr.events.addAccessTokenExpired(onUserUnloaded);

      if (window.location.pathname === "/auth/callback") {
        const searchParams = new URLSearchParams(window.location.search);
        if (searchParams.has("code") && searchParams.has("state")) {
          const signedInUser = await mgr.signinRedirectCallback();
          if (!cancelled) {
            tokenRef.current = signedInUser.access_token;
            setUser(signedInUser);
            const stateObj = signedInUser.state as { returnTo?: unknown } | undefined;
            const rawReturnTo =
              typeof stateObj?.returnTo === "string" ? stateObj.returnTo : "/";
            const safeReturnTo =
              rawReturnTo.startsWith("/") &&
              !rawReturnTo.startsWith("//") &&
              !rawReturnTo.startsWith("/auth/callback")
                ? rawReturnTo
                : "/";
            window.history.replaceState({}, document.title, safeReturnTo);
          }
        }
      } else {
        const existing = await mgr.getUser();
        if (!cancelled && existing && !existing.expired) {
          tokenRef.current = existing.access_token;
          setUser(existing);
        }
      }
      return mgr;
    })();

    managerReadyRef.current = readyPromise;
    readyPromise
      .catch((err) => {
        if (!cancelled) {
          setBootError(
            err instanceof Error ? err.message : "Authentication initialization failed",
          );
        }
      })
      .finally(() => {
        if (!cancelled) {
          setBooting(false);
        }
      });

    return () => {
      cancelled = true;
      managerRef.current?.stopSilentRenew();
    };
  }, [queryClient]);

  const accessToken = user && !user.expired ? user.access_token : null;

  const apiClient = useMemo(() => {
    if (!config) {
      return null;
    }
    return createGaiApiClient(getApiBaseUrl(config), () => accessToken);
  }, [config, accessToken]);

  const meQuery = useQuery({
    queryKey: ["gai", "me", user?.profile.sub],
    enabled: Boolean(apiClient && user && !user.expired),
    retry: 1,
    queryFn: async () => {
      if (!apiClient) {
        throw new Error("API client unavailable");
      }
      const { data, error, response } = await apiClient.GET("/api/v1/me");
      if (response.status === 401) {
        tokenRef.current = null;
        setUser(null);
        throw new Error("Session expired. Sign in again.");
      }
      if (error || !data) {
        throw new Error("Could not load user profile from GAI API");
      }
      return data;
    },
  });

  const signIn = useCallback(async () => {
    const mgr = managerRef.current ?? (await managerReadyRef.current);
    if (!mgr) {
      throw new Error("OIDC manager not initialized");
    }
    const returnTo = `${window.location.pathname}${window.location.search}`;
    await mgr.signinRedirect({ state: { returnTo } });
  }, []);

  const signOut = useCallback(async () => {
    const mgr = managerRef.current;
    tokenRef.current = null;
    queryClient.clear();
    if (!mgr) {
      setUser(null);
      return;
    }
    const current = await mgr.getUser();
    const idTokenHint = current?.id_token;
    await mgr.removeUser();
    setUser(null);
    await mgr.signoutRedirect(idTokenHint ? { id_token_hint: idTokenHint } : undefined);
  }, [queryClient]);

  const requestStepUp = useCallback(async () => {
    const mgr = managerRef.current;
    if (!mgr) {
      throw new Error("OIDC manager not initialized");
    }
    const returnTo = `${window.location.pathname}${window.location.search}`;
    await mgr.signinRedirect({
      acr_values: "gai-step-up",
      prompt: "login",
      state: { returnTo },
    });
  }, []);

  const refreshProfile = useCallback(async () => {
    await meQuery.refetch();
  }, [meQuery]);

  const status: AuthStatus = useMemo(() => {
    if (booting) {
      return "loading";
    }
    if (bootError) {
      return "error";
    }
    if (!user || user.expired) {
      return "unauthenticated";
    }
    if (meQuery.isLoading) {
      return "loading";
    }
    if (meQuery.isError) {
      return "error";
    }
    if (meQuery.data) {
      return "authenticated";
    }
    return "unauthenticated";
  }, [booting, bootError, user, meQuery.isLoading, meQuery.isError, meQuery.data]);

  const errorMessage =
    bootError ?? (meQuery.error instanceof Error ? meQuery.error.message : null);

  return (
    <AuthContext.Provider
      value={{
        status,
        config,
        me: meQuery.data ?? null,
        errorMessage,
        signIn,
        signOut,
        requestStepUp,
        refreshProfile,
        apiClient,
      }}
    >
      {children}
    </AuthContext.Provider>
  );
}

export function useAuth(): AuthContextValue {
  const ctx = useContext(AuthContext);
  if (!ctx) {
    throw new Error("useAuth must be used inside AuthProvider");
  }
  return ctx;
}
