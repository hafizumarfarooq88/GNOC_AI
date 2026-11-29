import createClient from "openapi-fetch";
import type { components, paths } from "./schema";

export type MeResponse = components["schemas"]["MeResponse"];
export type ReadyResponse = components["schemas"]["ReadyResponse"];
export type HealthResponse = components["schemas"]["HealthResponse"];
export type GaiApiClient = ReturnType<typeof createGaiApiClient>;

export function createGaiApiClient(baseUrl: string, getAccessToken: () => string | null) {
  const cleanBase = baseUrl.replace(/\/+$/, "");
  const client = createClient<paths>({ baseUrl: cleanBase });
  client.use({
    onRequest({ request }) {
      const token = getAccessToken();
      if (token) {
        request.headers.set("Authorization", `Bearer ${token}`);
      }
      return request;
    },
  });
  return client;
}
