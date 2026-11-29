import { RouterProvider } from "@tanstack/react-router";
import { router, type PortalRouter } from "@/routes/router";

export function RouterShell({ appRouter }: { appRouter?: PortalRouter }) {
  return <RouterProvider router={appRouter ?? router} />;
}
