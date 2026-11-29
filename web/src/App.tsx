import { Suspense, lazy } from "react";
import { QueryClient, QueryClientProvider } from "@tanstack/react-query";
import { AuthProvider, useAuth } from "@/auth/AuthProvider";
import { ThemeProvider } from "@/auth/theme";
import { LoadingState } from "@/components/StateViews";
import { SignInPage } from "@/pages/SignInPage";
import type { PortalRouter } from "@/routes/router";

const LazyRouterShell = lazy(() =>
  import("@/routes/RouterShell").then((m) => ({ default: m.RouterShell })),
);

const queryClient = new QueryClient({
  defaultOptions: {
    queries: {
      staleTime: 30_000,
      refetchOnWindowFocus: false,
    },
  },
});

function PortalEntry({ appRouter }: { appRouter?: PortalRouter }) {
  const { status, config, signIn } = useAuth();

  if (status === "unauthenticated" && window.location.pathname !== "/auth/callback") {
    return (
      <SignInPage envLabel={config?.envLabel ?? "LAB"} onSignIn={() => void signIn()} />
    );
  }

  return (
    <Suspense
      fallback={
        <div className="min-h-screen bg-background p-8 text-foreground">
          <LoadingState label="Loading GAI Portal..." />
        </div>
      }
    >
      <LazyRouterShell appRouter={appRouter} />
    </Suspense>
  );
}

export function App({ appRouter }: { appRouter?: PortalRouter }) {
  return (
    <ThemeProvider>
      <QueryClientProvider client={queryClient}>
        <AuthProvider>
          <PortalEntry appRouter={appRouter} />
        </AuthProvider>
      </QueryClientProvider>
    </ThemeProvider>
  );
}
