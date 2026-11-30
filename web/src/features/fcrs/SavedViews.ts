import type { FcrSortOrder } from "./api";

export interface SavedQueueFilters {
  status?: string;
  source?: "word_upload" | "inbox" | "jira" | "";
  device?: string;
  site?: string;
  requester?: string;
  sort?: FcrSortOrder;
  limit?: number;
}

export interface SavedQueueView {
  id: string;
  name: string;
  filters: SavedQueueFilters;
}

const DB_NAME = "gai-portal-prefs";
const STORE_NAME = "saved_views";
const memoryFallback = new Map<string, SavedQueueView[]>();

function openDb(): Promise<IDBDatabase | null> {
  if (typeof window === "undefined" || typeof window.indexedDB === "undefined") {
    return Promise.resolve(null);
  }
  return new Promise((resolve) => {
    try {
      const req = window.indexedDB.open(DB_NAME, 1);
      req.onupgradeneeded = () => {
        const db = req.result;
        if (!db.objectStoreNames.contains(STORE_NAME)) {
          db.createObjectStore(STORE_NAME);
        }
      };
      req.onsuccess = () => resolve(req.result);
      req.onerror = () => resolve(null);
    } catch {
      resolve(null);
    }
  });
}

export function clearInMemorySavedViews(): void {
  memoryFallback.clear();
}

export async function loadSavedViews(username: string): Promise<SavedQueueView[]> {
  const key = username.trim().toLowerCase() || "anonymous";
  const db = await openDb();
  if (!db) {
    return [...(memoryFallback.get(key) ?? [])];
  }
  return new Promise((resolve) => {
    try {
      const tx = db.transaction(STORE_NAME, "readonly");
      const store = tx.objectStore(STORE_NAME);
      const req = store.get(key);
      req.onsuccess = () => {
        const val = req.result as SavedQueueView[] | undefined;
        resolve(Array.isArray(val) ? val : []);
      };
      req.onerror = () => resolve([...(memoryFallback.get(key) ?? [])]);
    } catch {
      resolve([...(memoryFallback.get(key) ?? [])]);
    }
  });
}

async function persistViews(username: string, views: SavedQueueView[]): Promise<void> {
  const key = username.trim().toLowerCase() || "anonymous";
  memoryFallback.set(key, [...views]);
  const db = await openDb();
  if (!db) {
    return;
  }
  await new Promise<void>((resolve) => {
    try {
      const tx = db.transaction(STORE_NAME, "readwrite");
      const store = tx.objectStore(STORE_NAME);
      store.put(views, key);
      tx.oncomplete = () => resolve();
      tx.onerror = () => resolve();
    } catch {
      resolve();
    }
  });
}

export async function saveView(username: string, view: SavedQueueView): Promise<SavedQueueView[]> {
  const current = await loadSavedViews(username);
  const next = [...current.filter((v) => v.id !== view.id && v.name !== view.name), view];
  await persistViews(username, next);
  return next;
}

export async function deleteSavedView(username: string, id: string): Promise<SavedQueueView[]> {
  const current = await loadSavedViews(username);
  const next = current.filter((v) => v.id !== id);
  await persistViews(username, next);
  return next;
}
